"""OSINT report generation - dataclass model + human-readable rendering."""

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List


@dataclass
class OSINTReport:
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
        return {
            "identifier": self.identifier,
            "identifier_type": self.identifier_type,
            "generated_at": self.generated_at.isoformat(),
            "status": self.status,
            "confidence": round(self.confidence, 3),
            "sources_checked": self.sources_checked,
            "findings": self.findings,
            "privacy_risks": self.privacy_risks,
            "removal_guidance": self.removal_guidance,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)


_CATEGORY_LABELS = {
    "email": "E-posta",
    "username": "Kullanıcı Adı",
    "phone": "Telefon",
    "search": "Web Araması",
    "removal": "Veri Kaldırma",
}


def _highlight(source: str, data: Any) -> str:
    """One-line summary of a collector's data."""
    data = data or {}
    if source == "maigret":
        sites = [a.get("site") for a in data.get("accounts", [])]
        return f"{data.get('count', 0)} hesap" + (f": {', '.join(sites)}" if sites else "")
    if source == "github":
        return f"{data.get('name') or data.get('login')} ({data.get('public_repos')} repo) - {data.get('profile_url')}"
    if source == "holehe":
        sites = data.get("registered_on", [])
        return f"{data.get('count', 0)} servis" + (f": {', '.join(sites[:10])}" if sites else "")
    if source == "emailrep":
        return f"itibar={data.get('reputation')} supheli={data.get('suspicious')}"
    if source == "ghunt":
        return "Google hesap bilgisi alindi"
    if source == "numverify":
        return f"gecerli={data.get('valid')} ulke={data.get('country_name')} operator={data.get('carrier')}"
    if source == "phoneinfoga":
        return "ham tarama ciktisi mevcut"
    if source == "serpapi":
        return f"{data.get('count', 0)} sonuc"
    if source == "justdeleteme":
        return f"{data.get('count', 0)} silme linki"
    if source == "databroker":
        return f"{data.get('count', 0)} broker opt-out linki"
    return str(data)[:120]


def generate_summary_report(report: OSINTReport) -> str:
    lines = []
    lines.append("=" * 64)
    lines.append(" Osinterax - Kisi OSINT Raporu")
    lines.append("=" * 64)
    lines.append(f"Hedef      : {report.identifier}")
    lines.append(f"Tur        : {report.identifier_type}")
    lines.append(f"Tarih      : {report.generated_at.strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"Durum      : {report.status}")
    lines.append(f"Guvenilirlik: {report.confidence:.0%}")
    lines.append("")

    if report.status == "invalid_input":
        lines.append("Gecersiz girdi. Lutfen hedefi kontrol edin.")
        return "\n".join(lines)

    lines.append("--- Kaynaklar ---")
    for category in ("email", "username", "phone", "search", "removal"):
        sources = report.findings.get(category)
        if not sources:
            continue
        lines.append(f"[{_CATEGORY_LABELS.get(category, category)}]")
        for source, info in sources.items():
            status = info.get("status")
            if status == "ok":
                lines.append(f"  + {source}: {_highlight(source, info.get('data'))}")
            elif status == "no_data":
                lines.append(f"  - {source}: sonuc yok")
            elif status == "skipped":
                lines.append(f"  o {source}: atlandi ({info.get('error')})")
            else:
                lines.append(f"  x {source}: hata ({info.get('error')})")
        lines.append("")

    lines.append("--- Gizlilik Riskleri ---")
    for risk in report.privacy_risks:
        lines.append(f"  ! {risk}")
    lines.append("")

    lines.append("--- Kaldirma Rehberi ---")
    for g in report.removal_guidance:
        lines.append(f"  {g}")
    lines.append("")
    lines.append("=" * 64)
    return "\n".join(lines)


def generate_summary_json(report: OSINTReport) -> str:
    return report.to_json()
