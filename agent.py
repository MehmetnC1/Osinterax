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
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

import httpx

from collectors.base import CollectorResult
from collectors.email import emailrep_collector, ghunt_collector, holehe_collector
from collectors.username import github_collector, maigret_collector
from collectors.phone import numverify_collector, phoneinfoga_collector
from collectors.search import serpapi_collector
from collectors.removal import databroker_collector, justdeleteme_collector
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
                *[self._run(label, coro, progress)
                  for label, coro in self._phase1_tasks(identifier, identifier_type, client)],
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

    def _phase1_tasks(self, identifier: str, identifier_type: str, client):
        tasks = []
        if identifier_type == "email":
            tasks += [
                ("holehe", holehe_collector.collect(identifier)),
                ("emailrep", emailrep_collector.collect(identifier, client)),
                ("ghunt", ghunt_collector.collect(identifier)),
            ]
        elif identifier_type == "username":
            tasks += [
                ("maigret", maigret_collector.collect(identifier)),
                ("github", github_collector.collect(identifier, client)),
            ]
        elif identifier_type == "phone":
            tasks += [
                ("numverify", numverify_collector.collect(identifier, client)),
                ("phoneinfoga", phoneinfoga_collector.collect(identifier)),
            ]

        # General web search for every type (skips itself if no API key).
        tasks.append(("serpapi", serpapi_collector.collect(identifier, identifier_type, client)))
        return tasks

    # ------------------------------------------------------------------ #
    # Result processing
    # ------------------------------------------------------------------ #
    @staticmethod
    def _extract_service_names(results: List[CollectorResult]) -> List[str]:
        names: List[str] = []
        for r in results:
            if not isinstance(r.data, dict):
                continue
            if r.source == "maigret":
                names += [a.get("site") for a in r.data.get("accounts", []) if a.get("site")]
            elif r.source == "holehe":
                names += r.data.get("registered_on", [])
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
    parser.add_argument("identifier", help="username, email, phone or name to investigate")
    parser.add_argument("--type", "-t", choices=["username", "email", "phone", "name"],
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
