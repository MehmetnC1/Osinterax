"""OSINT report generator - creates structured reports from collected data."""

from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field
import json
from datetime import datetime


@dataclass
class OSINTReport:
    """Structured OSINT report for a person identifier."""
    identifier: str
    identifier_type: str
    generated_at: datetime = field(default_factory=datetime.now)
    status: str = "in_progress"
    sources_checked: List[str] = field(default_factory=list)
    findings: Dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.0
    privacy_risks: List[str] = field(default_factory=list)
    removal_guidance: List[str] = field(default_factory=list)
    raw_data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert report to dictionary for JSON serialization."""
        return {
            "identifier": self.identifier,
            "identifier_type": self.identifier_type,
            "generated_at": self.generated_at.isoformat(),
            "status": self.status,
            "confidence": self.confidence,
            "sources_checked": self.sources_checked,
            "findings": self.findings,
            "privacy_risks": self.privacy_risks,
            "removal_guidance": self.removal_guidance,
        }

    def to_json(self) -> str:
        """Convert report to JSON string."""
        return json.dumps(self.to_dict(), indent=2)


def generate_summary_report(report: OSINTReport) -> str:
    """Generate a human-readable summary of the OSINT report."""
    lines = []
    lines.append("=" * 60)
    lines.append("Osinterax - Person OSINT Report")
    lines.append("=" * 60)
    lines.append("")
    lines.append(f"Identifier: {report.identifier}")
    lines.append(f"Type: {report.identifier_type}")
    lines.append(f"Generated: {report.generated_at.strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"Overall Confidence: {report.confidence:.1%}")
    lines.append("")

    if report.status == "complete":
        lines.append("Sources Checked:")
        for source in report.sources_checked:
            lines.append(f"  - {source}")
        lines.append("")

        lines.append("Key Findings:")
        findings = report.findings
        if isinstance(findings, dict):
            for category, data in findings.items():
                if data:
                    lines.append(f"  {category.replace('_', ' ').title()}: {str(data)[:200]}")
        lines.append("")

        lines.append("Privacy Risks Identified:")
        for risk in report.privacy_risks:
            lines.append(f"  ⚠ {risk}")
        lines.append("")

        lines.append("Removal Guidance:")
        for guidance in report.removal_guidance:
            lines.append(f"  • {guidance}")
    else:
        lines.append("Status: Analysis in progress or incomplete.")
        lines.append("Run full analysis for complete report.")

    lines.append("")
    lines.append("=" * 60)
    return "\n".join(lines)


def generate_breach_section(breach_data: Dict[str, Any]) -> str:
    """Generate breach-related section of the report."""
    if not breach_data:
        return "No breach data available."

    lines = []
    breaches = breach_data.get("breaches", [])
    pastes = breach_data.get("pastes", [])

    lines.append(f"Breaches Found: {len(breaches)}")
    if breaches:
        for breach in breaches[:5]:  # Show first 5
            name = breach.get("Title", "Unknown")
            date = breach.get("BreachDate", "Unknown")
            lines.append(f"- {name} ({date})")

    lines.append(f"Pastes Found: {len(pastes)}")
    if pastes:
        for paste in pastes[:3]:
            site = paste.get("Site", "Unknown")
            date = paste.get("Date", "Unknown")
            lines.append(f"  - {site} ({date})")

    return "\n".join(lines)


def generate_databroker_section(databroker_info: Dict[str, Any]) -> str:
    """Generate data broker/opt-out section."""
    lines = []
    broker_count = databroker_info.get("opt_out_count", 0)
    total_sites = databroker_info.get("total_sites", 0)

    lines.append(f"Data Broker Sites ({broker_count}/{total_sites}):")
    for site_key, site_info in databroker_info.get("data_brokers", {}).items():
        lines.append(f"  • {site_info['name']}: {site_info['description']}")
        lines.append(f"    Opt-out: {site_info['opt_out_url']}")

    return "\n".join(lines)