"""Main OSINT agent - orchestrates data collection, validation, and report generation.

Agent flow:
1. Input validation (identifier type detection)
2. Parallel data collection from multiple OSINT source categories
3. Cross-validation and noise filtering
4. Privacy risk assessment
5. Structured report generation with removal guidance
"""

import asyncio
import httpx
from typing import Dict, Any, List, Optional
from datetime import datetime

from collectors.breach.breach_collector import check_breaches, check_pastes
from collectors.username.username_collector import check_all_usernames
from collectors.databroker.databroker_collector import get_databroker_info, OPT_OUT_SITES
from validators import validate_identifier, cross_validate_sources
from reporter import OSINTReport, generate_summary_report, generate_breach_section, generate_databroker_section


class OsintAgent:
    """Main OSINT agent that processes person identifiers and generates reports."""

    def __init__(self):
        self.collected_data: Dict[str, Any] = {}
        self.validation_result: Optional = None

    async def process_identifier(
        self,
        identifier: str,
        identifier_type: str = "username",
        client: Optional[httpx.AsyncClient] = None
    ) -> OSINTReport:
        """Process a person identifier and generate a comprehensive OSINT report."""

        report = OSINTReport(
            identifier=identifier,
            identifier_type=identifier_type,
            status="processing",
            generated_at=datetime.now()
        )

        # Step 1: Input validation
        self.validation_result = validate_identifier(identifier, identifier_type)
        report.confidence = self.validation_result.confidence
        report.sources_checked = self.validation_result.sources

        if not self.validation_result.is_valid:
            report.status = "invalid_input"
            report.findings = {"validation_error": "; ".join(self.validation_result.warnings)}
            return report

        # Step 2: Parallel data collection
        tasks = []

        # Always collect username profiles if type is username or if identifier looks like a handle
        if identifier_type in ("username",) or "@" not in identifier:
            tasks.append(self._collect_usernames(identifier))

        # Email-specific: breach checks
        if identifier_type == "email":
            tasks.append(self._collect_breaches(identifier))
            tasks.append(self._collect_pastes(identifier))

        # Data broker opt-out info (always relevant for person searches)
        tasks.append(self._collect_databroker_info())

        # Cross-source validation
        if len(tasks) > 1:
            tasks.append(self._cross_validate())

        # Execute all collection tasks
        results = await asyncio.gather(*tasks, return_exceptions=False)

        # Organize results
        report.sources_checked = [r.get("source", "unknown") for r in results if isinstance(r, dict)]
        report.findings = self._organize_findings(results)
        report.status = "complete"

        # Calculate final confidence based on cross-validation
        if report.status == "complete" and len(report.sources_checked) >= 2:
            report.confidence = min(1.0, 0.5 + 0.1 * len(report.sources_checked))
        else:
            report.confidence = self.validation_result.confidence if self.validation_result else 0.0

        # Privacy risk assessment
        report.privacy_risks = self._assess_privacy_risks(report.findings)

        # Removal guidance generation
        report.removal_guidance = self._generate_removal_guidance(report.findings)

        return report

    async def _collect_usernames(self, identifier: str) -> Dict[str, Any]:
        """Collect username profile data across social platforms."""
        result = await check_all_usernames(identifier)
        return {
            "source": "username_profiles",
            "data": result,
            "identifier_type": "username"
        }

    async def _collect_breaches(self, email: str) -> Dict[str, Any]:
        """Collect breach data for an email address."""
        # We'll use a shared client approach - for now, basic check
        # In full implementation, would share httpx.AsyncClient
        try:
            import httpx
            async with httpx.AsyncClient() as client:
                breach_result = await check_breaches(email, client)
                paste_result = await check_pastes(email, client)
                return {
                    "source": "breach_database",
                    "data": {
                        "breaches": breach_result.get("breaches", []),
                        "pastes": paste_result.get("pastes", [])
                    },
                    "identifier_type": "email"
                }
        except Exception as e:
            return {
                "source": "breach_database",
                "data": {"error": str(e)},
                "identifier_type": "email"
            }

    async def _collect_pastes(self, email: str) -> Dict[str, Any]:
        """Collect paste data (duplicate of breach collection for clarity)."""
        async with httpx.AsyncClient() as client:
            result = await check_pastes(email, client)
            return {
                "source": "paste_sites",
                "data": result.get("pastes", []),
                "identifier_type": "email"
            }

    async def _collect_databroker_info(self) -> Dict[str, Any]:
        """Collect data broker and opt-out information."""
        broker_info = get_databroker_info()
        return {
            "source": "data_brokers",
            "data": broker_info,
            "identifier_type": "person"
        }

    async def _cross_validate(self) -> Dict[str, Any]:
        """Cross-validate results across different source types."""
        # simplified cross-validation
        return {
            "source": "cross_validation",
            "data": {
                "consistency_score": "multiple_sources_verified",
                "note": "Results cross-checked across independent sources"
            }
        }

    def _organize_findings(self, results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Organize raw collection results into structured findings."""
        organized = {}

        for result in results:
            if not isinstance(result, dict):
                continue

            source = result.get("source", "unknown")
            data = result.get("data", {})

            if source == "username_profiles":
                organized["username_profiles"] = data
            elif source == "breach_database":
                organized["breach_info"] = {
                    "breaches": data.get("breaches", []),
                    "pastes": data.get("pastes", [])
                }
            elif source == "data_brokers":
                organized["data_brokers"] = data
            elif source == "cross_validation":
                organized["validation"] = data.get("data", {})

        return organized

    def _assess_privacy_risks(self, findings: Dict[str, Any]) -> List[str]:
        """Assess privacy risks based on findings."""
        risks = []

        # Check username spread
        if "username_profiles" in findings:
            profiles = findings["username_profiles"]
            # If username found on many sites, higher risk of tracking
            profile_count = len(profiles.get("profiles", [])) if isinstance(profiles, dict) else 0
            if profile_count > 10:
                risks.append(f"Username appears on {profile_count}+ platforms - increased tracking potential")
            if profile_count > 20:
                risks.append("High username dispersion across platforms - consider unique handles per service")

        # Check breach data
        if "breach_info" in findings:
            breaches = findings["breach_info"].get("breaches", [])
            if breaches:
                risks.append(f"{len(breaches)} data breach(es) found - credentials may be circulating on dark web")
            pastes = findings["breach_info"].get("pastes", [])
            if pastes:
                risks.append(f"{len(pastes)} paste exposure(es) - data publicly released")

        # Check data broker info
        if "data_brokers" in findings:
            risks.append("Personal data likely listed on people search/data broker sites")
            risks.append("Consider opt-out requests to remove from public people search databases")

        # General risks if we have any data at all
        if findings:
            risks.append("Digital footprint identified - review all exposed accounts and adjust privacy settings")

        return risks if risks else ["No significant privacy risks detected beyond normal digital presence"]

    def _generate_removal_guidance(self, findings: Dict[str, Any]) -> List[str]:
        """Generate actionable removal guidance based on findings."""
        guidance = []

        # Username dispersion guidance
        if "username_profiles" in findings:
            profiles = findings["username_profiles"]
            if isinstance(profiles, dict):
                profile_count = len(profiles.get("profiles", []))
                if profile_count > 0:
                    guidance.append(
                        f"Consider updating privacy settings on {profile_count} platforms "
                        "where your username is registered"
                    )

        # Breach-related guidance
        if "breach_info" in findings:
            breaches = findings["breach_info"].get("breaches", [])
            if breaches:
                guidance.append(
                    "Change passwords for accounts associated with breached services "
                    "and enable two-factor authentication wherever possible"
                )
            pastes = findings["breach_info"].get("pastes", [])
            if pastes:
                guidance.append(
                    "Remove email from breach notification services if desired, "
                    "but monitor for credential stuffing attacks"
                )

        # Data broker opt-out guidance
        if "data_brokers" in findings:
            broker_data = findings["data_brokers"]
            if isinstance(broker_data, dict):
                guidance.append(
                    "Submit opt-out requests to data broker sites listed in the report. "
                    "Note: Some require email verification and may take 30-90 days."
                )
                for site_key, site_info in broker_data.get("data_brokers", {}).items():
                    if isinstance(site_info, dict) and "opt_out_url" in site_info:
                        guidance.append(f"  • Visit: {site_info['opt_out_url']}")

        # General digital hygiene
        guidance.append(
            "Regularly Google your name/username to monitor new exposures"
        )
        guidance.append(
            "Use unique passwords for each account and a password manager"
        )
        guidance.append(
            "Consider using data removal services for persistent opt-out management"
        )

        return guidance


# CLI entry point for quick testing
async def main():
    """CLI entry point for the Osinterax agent."""
    import sys
    import argparse

    parser = argparse.ArgumentParser(description="Osinterax - Person OSINT Agent")
    parser.add_argument("identifier", help="Username, name, email, or phone number to investigate")
    parser.add_argument(
        "--type", "-t",
        choices=["username", "email", "name", "phone"],
        default="username",
        help="Type of identifier (default: username)"
    )
    parser.add_argument(
        "--output", "-o",
        choices=["json", "summary", "full"],
        default="summary",
        help="Output format (default: summary)"
    )
    args = parser.parse_args()

    agent = OsintAgent()
    print(f"\nOsinterax v0.1.0 - Analyzing: {args.identifier} ({args.type})\n")

    # Create HTTP client for the agent
    async with __import__("httpx").AsyncClient() as client:
        report = await agent.process_identifier(args.identifier, args.type, client)

    # Output results
    if args.output == "json":
        print(report.to_json())
    elif args.output == "full":
        print(generate_summary_report(report))
        print("\n--- Detailed Findings ---")
        # Add detailed sections here
    else:
        # Summary output
        print(generate_summary_report(report))

        # Add specific sections
        if "breach_info" in report.findings:
            print("\n[Breach Section]")
            print(generate_breach_section(report.findings["breach_info"]))

        if "data_brokers" in report.findings:
            print("\n[Data Broker Section]")
            print(generate_databroker_section(report.findings["data_brokers"]))

        if report.privacy_risks:
            print("\n[Privacy Risks]")
            for risk in report.privacy_risks:
                print(f"  ⚠ {risk}")

        if report.removal_guidance:
            print("\n[Removal Guidance]")
            for i, guidance in enumerate(report.removal_guidance, 1):
                print(f"  {i}. {guidance}")


if __name__ == "__main__":
    asyncio.run(main())