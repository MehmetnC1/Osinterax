"""Osinterax agent - orchestrates collectors into a single OSINT report.

Flow:
    Input validation
        -> Phase 1: category collectors run concurrently (email / username /
           phone / search) with graceful degradation
        -> Phase 2: removal collectors use Phase 1 findings (JustDeleteMe
           account-deletion links + data-broker opt-out links)
        -> Privacy risk assessment + removal guidance
        -> Structured report
"""

import asyncio
import random
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

import httpx

import cache
import throttle
from collectors.base import CollectorResult
from collectors.email import (
    emailrep_collector,
    ghunt_collector,
    gravatar_collector,
    holehe_collector,
    user_scanner_collector,
)
from collectors.username import github_collector, maigret_collector, sherlock_collector
from collectors.phone import gophoner_collector, numverify_collector, phoneinfoga_collector
from collectors.leak import hudsonrock_collector, intelx_collector, leakcheck_collector
from collectors.domain import domain_collector
from collectors.search import searxng_collector, serpapi_collector
from collectors.removal import databroker_collector, justdeleteme_collector
from config import settings
from validators import validate_identifier
from reporter import OSINTReport, generate_summary_report


class OsintAgent:
    """Person-focused OSINT orchestrator."""

    async def process_identifier(
        self,
        identifier: str,
        identifier_type: str = "username",
        client: Optional[httpx.AsyncClient] = None,
        progress: Optional[Callable[[str, CollectorResult], None]] = None,
        include_removal: bool = False,
    ) -> OSINTReport:
        report = OSINTReport(
            identifier=identifier,
            identifier_type=identifier_type,
            status="processing",
            generated_at=datetime.now(),
        )

        validation = validate_identifier(identifier, identifier_type)
        report.confidence = validation.confidence
        report.sources_checked = list(validation.sources)

        if not validation.is_valid:
            report.status = "invalid_input"
            report.findings = {"validation_error": "; ".join(validation.warnings)}
            return report

        own_client = client is None
        client = client or httpx.AsyncClient()
        try:
            # ---- Phase 1: category collectors ----
            phase1 = await asyncio.gather(
                *[self._run_cached(source, category, identifier, factory, progress,
                                   identifier_type)
                  for source, category, factory in
                  self._phase1_tasks(identifier, identifier_type, client)],
                return_exceptions=True,
            )
            results: List[CollectorResult] = []
            for item in phase1:
                if isinstance(item, CollectorResult):
                    results.append(item)
                elif isinstance(item, Exception):
                    results.append(CollectorResult(
                        source="unknown", category="unknown", status="error",
                        error=str(item),
                    ))

            if identifier_type == "email":
                results = await self._maybe_email_fallback(identifier, results, progress)

            # ---- Phase 2: removal collectors (optional, off by default) ----
            if include_removal:
                found_services = self._extract_service_names(results)
                removal_results = await asyncio.gather(
                    self._run("justdeleteme",
                              justdeleteme_collector.collect(found_services, client), progress),
                    self._run("databroker",
                              databroker_collector.collect(), progress),
                    return_exceptions=True,
                )
                for item in removal_results:
                    if isinstance(item, CollectorResult):
                        results.append(item)

            report.findings = self._organize(results)
            report.raw_data = {"collectors": [r.to_dict() for r in results]}
            report.sources_checked += [f"{r.source}:{r.status}" for r in results]
            report.status = "complete"

            ok_sources = [r for r in results if r.status == "ok"]
            report.confidence = min(1.0, validation.confidence + 0.1 * len(ok_sources))

            if include_removal:
                report.privacy_risks = self._assess_privacy_risks(report.findings)
                report.removal_guidance = self._generate_removal_guidance(report.findings)
            return report
        finally:
            if own_client:
                await client.aclose()

    # ------------------------------------------------------------------ #
    # Task selection
    # ------------------------------------------------------------------ #
    @staticmethod
    async def _run(label: str, coro, progress) -> CollectorResult:
        result = await coro
        if progress:
            try:
                progress(label, result)
            except Exception:  # noqa: BLE001
                pass
        return result

    async def _run_cached(self, source: str, category: str, identifier: str,
                          factory, progress, scope: str = "") -> CollectorResult:
        result = await self._execute(source, category, identifier, factory, scope)
        if progress:
            try:
                progress(source, result)
            except Exception:  # noqa: BLE001
                pass
        return result

    async def _execute(self, source: str, category: str, identifier: str, factory,
                       scope: str = "") -> CollectorResult:
        """Run a collector with cache lookup, per-source pacing and retry."""
        key = cache.make_key(source, category, identifier, scope)
        ttl = settings.leak_cache_ttl if category == "leak" else settings.cache_ttl
        hit = cache.get(key, ttl)
        if hit is not None:
            result = CollectorResult(**hit)
            result.cached = True
            return result

        attempts = max(0, settings.max_retries) + 1
        result: Optional[CollectorResult] = None
        for attempt in range(attempts):
            await throttle.pace(source)
            result = await factory()
            if result.status != "error" or attempt >= attempts - 1:
                break
            backoff = settings.retry_backoff * (2 ** attempt)
            backoff += random.uniform(0, settings.delay_jitter)
            await asyncio.sleep(backoff)

        if result is not None and self._cacheable(result):
            cache.put(key, result.to_dict())
        return result

    @staticmethod
    def _cacheable(result: CollectorResult) -> bool:
        if result.status == "ok":
            return True
        if result.status != "no_data":
            return False
        data = result.data if isinstance(result.data, dict) else {}
        # Do not freeze transient failures (rate limits, partial/error results).
        if data.get("rate_limited") or data.get("errors") or data.get("partial"):
            return False
        return True

    def _phase1_tasks(self, identifier: str, identifier_type: str, client):
        tasks = []
        if identifier_type == "email":
            engines = settings.email_reg_engine_list()
            if "user-scanner" in engines:
                tasks.append(("user-scanner", "email",
                              lambda: user_scanner_collector.collect(identifier, "email")))
            if "holehe" in engines:
                tasks.append(("holehe", "email",
                              lambda: holehe_collector.collect(identifier)))
            tasks += [
                ("emailrep", "email", lambda: emailrep_collector.collect(identifier, client)),
                ("gravatar", "email", lambda: gravatar_collector.collect(identifier, client)),
                ("ghunt", "email", lambda: ghunt_collector.collect(identifier)),
                ("leakcheck", "leak",
                 lambda: leakcheck_collector.collect(identifier, "email", client)),
                ("hudsonrock", "leak",
                 lambda: hudsonrock_collector.collect(identifier, "email", client)),
                ("intelx", "leak",
                 lambda: intelx_collector.collect(identifier, "email", client)),
            ]
        elif identifier_type == "username":
            engines = settings.username_engine_list()
            if "maigret" in engines:
                tasks.append(("maigret", "username",
                              lambda: maigret_collector.collect(identifier)))
            if "sherlock" in engines:
                tasks.append(("sherlock", "username",
                              lambda: sherlock_collector.collect(identifier)))
            tasks.append(("github", "username",
                          lambda: github_collector.collect(identifier, client)))
            tasks.append(("leakcheck", "leak",
                          lambda: leakcheck_collector.collect(identifier, "username", client)))
            tasks.append(("hudsonrock", "leak",
                          lambda: hudsonrock_collector.collect(identifier, "username", client)))
        elif identifier_type == "domain":
            tasks.append(("domain", "domain",
                          lambda: domain_collector.collect(identifier, "domain", client)))
        elif identifier_type == "phone":
            engines = settings.phone_reg_engine_list()
            if "gophoner" in engines:
                tasks.append(("gophoner", "phone",
                              lambda: gophoner_collector.collect(identifier, "phone")))
            tasks += [
                ("numverify", "phone", lambda: numverify_collector.collect(identifier, client)),
                ("phoneinfoga", "phone", lambda: phoneinfoga_collector.collect(identifier)),
                ("leakcheck", "leak",
                 lambda: leakcheck_collector.collect(identifier, "phone", client)),
                ("intelx", "leak",
                 lambda: intelx_collector.collect(identifier, "phone", client)),
            ]

        # General web search for every type (each skips itself if not configured).
        tasks.append(("serpapi", "search",
                      lambda: serpapi_collector.collect(identifier, identifier_type, client)))
        tasks.append(("searxng", "search",
                      lambda: searxng_collector.collect(identifier, identifier_type, client)))
        return tasks

    async def _maybe_email_fallback(self, identifier: str,
                                    results: List[CollectorResult],
                                    progress) -> List[CollectorResult]:
        """Run holehe only when the primary email engine is unavailable/failed."""
        engines = settings.email_reg_engine_list()
        if "user-scanner" not in engines or "holehe" in engines:
            return results
        if "holehe" not in settings.email_reg_fallback_list():
            return results
        primary = next((r for r in results if r.source == "user-scanner"), None)
        if primary is None or primary.status not in ("skipped", "error"):
            return results
        fallback = await self._run_cached(
            "holehe", "email", identifier,
            lambda: holehe_collector.collect(identifier),
            progress, "email",
        )
        return results + [fallback]

    # ------------------------------------------------------------------ #
    # Result processing
    # ------------------------------------------------------------------ #
    @staticmethod
    def _extract_service_names(results: List[CollectorResult]) -> List[str]:
        names: List[str] = []
        for r in results:
            if not isinstance(r.data, dict):
                continue
            if r.source in ("maigret", "sherlock"):
                names += [a.get("site") for a in r.data.get("accounts", []) if a.get("site")]
            elif r.source in ("holehe", "user-scanner", "gophoner"):
                names += [
                    h.get("site") if isinstance(h, dict) else str(h)
                    for h in r.data.get("registered_on", [])
                ]
            elif r.source == "github" and r.status == "ok":
                names.append("GitHub")
        # de-dup, keep order
        seen = set()
        out = []
        for n in names:
            if n and n not in seen:
                seen.add(n)
                out.append(n)
        return out

    @staticmethod
    def _organize(results: List[CollectorResult]) -> Dict[str, Any]:
        findings: Dict[str, Any] = {}
        for r in results:
            findings.setdefault(r.category, {})[r.source] = {
                "status": r.status,
                "data": r.data,
                "error": r.error,
                "cached": r.cached,
            }
        return findings

    # ------------------------------------------------------------------ #
    # Analysis
    # ------------------------------------------------------------------ #
    def _assess_privacy_risks(self, findings: Dict[str, Any]) -> List[str]:
        risks: List[str] = []
        username = findings.get("username", {})

        maigret = username.get("maigret", {})
        if maigret.get("status") == "ok":
            count = (maigret.get("data") or {}).get("count", 0)
            if count >= 5:
                risks.append(f"Username found on {count} platforms - increased tracking/linkability")
            if count >= 15:
                risks.append("High username dispersion - consider unique handles per service")

        holehe = findings.get("email", {}).get("holehe", {})
        if holehe.get("status") == "ok":
            count = (holehe.get("data") or {}).get("count", 0)
            if count:
                risks.append(f"Email registered on {count} discovered services (account exposure)")

        emailrep = findings.get("email", {}).get("emailrep", {})
        if emailrep.get("status") == "ok":
            er = emailrep.get("data") or {}
            if er.get("suspicious"):
                risks.append("Email flagged as suspicious by reputation providers")
            if (er.get("details") or {}).get("data_breach"):
                risks.append("Email tied to known data breaches")

        search = findings.get("search", {}).get("serpapi", {})
        if search.get("status") == "ok" and (search.get("data") or {}).get("count", 0) > 0:
            risks.append("Public web search returns results - personal info is indexed by search engines")

        risks.append("Personal data may be listed on people-search / data-broker sites")
        return risks

    def _generate_removal_guidance(self, findings: Dict[str, Any]) -> List[str]:
        guidance: List[str] = []

        jdm = findings.get("removal", {}).get("justdeleteme", {})
        if jdm.get("status") == "ok":
            removal = (jdm.get("data") or {}).get("removal", [])
            if removal:
                guidance.append("Account deletion links for services where you were found:")
                for m in removal:
                    guidance.append(
                        f"  • {m.get('service')} ({m.get('difficulty', '?')}): {m.get('delete_url')}"
                    )

        db = findings.get("removal", {}).get("databroker", {})
        if db.get("status") == "ok":
            guidance.append("Data-broker opt-out links (people-search sites):")
            for _key, info in (db.get("data") or {}).get("brokers", {}).items():
                guidance.append(f"  • {info['name']}: {info['opt_out_url']}")

        emailrep = findings.get("email", {}).get("emailrep", {})
        if emailrep.get("status") == "ok" and (emailrep.get("data") or {}).get("details", {}).get("data_breach"):
            guidance.append("Change passwords for breached accounts and enable 2FA")

        guidance += [
            "Re-run this report periodically to monitor new exposures",
            "Use unique passwords per account and a password manager",
        ]
        return guidance


async def main() -> None:
    """CLI entry point."""
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Osinterax - Person OSINT Agent")
    parser.add_argument("identifier", help="username, email, phone, domain or name to investigate")
    parser.add_argument("--type", "-t", choices=["username", "email", "phone", "domain", "name"],
                        default="username", help="identifier type (default: username)")
    parser.add_argument("--output", "-o", choices=["summary", "json"], default="summary")
    args = parser.parse_args()

    agent = OsintAgent()
    print(f"\nOsinterax v0.2.0 - Analyzing: {args.identifier} ({args.type})\n")
    report = await agent.process_identifier(args.identifier, args.type)

    if args.output == "json":
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(generate_summary_report(report))


if __name__ == "__main__":
    asyncio.run(main())
