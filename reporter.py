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
    "domain": "Domain",
    "leak": "Sızıntı Verileri",
    "search": "Web Araması",
    "removal": "Veri Kaldırma",
}


def _highlight(source: str, data: Any) -> str:
    """One-line summary of a collector's data."""
    data = data or {}
    if source in ("maigret", "sherlock"):
        sites = [a.get("site") for a in data.get("accounts", [])]
        return f"{data.get('count', 0)} hesap" + (f": {', '.join(sites)}" if sites else "")
    if source == "github":
        return f"{data.get('name') or data.get('login')} ({data.get('public_repos')} repo) - {data.get('profile_url')}"
    if source == "user-scanner":
        count = data.get("count") or 0
        sites = [h.get("site") for h in data.get("registered_on", []) if h.get("site")]
        return f"{count} sitede kayitli" + (f": {', '.join(sites[:10])}" if sites else "")
    if source == "gophoner":
        count = data.get("count") or 0
        sites = [h.get("site") for h in data.get("registered_on", []) if h.get("site")]
        info = f"{count} servis" + (f": {', '.join(sites[:10])}" if sites else "")
        errors = data.get("errors") or []
        if errors:
            info += f" ({len(errors)} modul hatasi)"
        return info
    if source == "holehe":
        sites = data.get("registered_on", [])
        info = f"{data.get('count', 0)} servis" + (f": {', '.join(sites[:10])}" if sites else "")
        rate = data.get("rate_limited")
        if not sites and rate:
            info += f" ({rate} site rate-limit nedeniyle kontrol edilemedi)"
        return info
    if source == "emailrep":
        details = data.get("details") or {}
        bits = [f"itibar={data.get('reputation')}", f"supheli={data.get('suspicious')}"]
        if details.get("data_breach"):
            bits.append("breach")
        if details.get("credentials_leaked"):
            bits.append("credential leak")
        profiles = data.get("profiles") or []
        if profiles:
            bits.append(f"{len(profiles)} profil")
        return " ".join(bits)
    if source == "leakcheck":
        found = data.get("found") or 0
        sources = data.get("sources") or []
        source_count = data.get("source_count") or len(sources)
        names = [s.get("name") for s in sources[:6] if s.get("name")]
        info = f"{found} kayit / {source_count} breach"
        if names:
            info += f": {', '.join(names)}"
        if data.get("method") == "public":
            info += " (public: kaynak ozeti)"
        return info
    if source == "hudsonrock":
        count = data.get("count") or 0
        if count:
            fams = [s.get("stealer_family") for s in data.get("stealers", [])[:5]
                    if s.get("stealer_family")]
            return f"{count} infostealer kaydi" + (f": {', '.join(fams)}" if fams else "")
        return "infostealer kaydi yok"
    if source == "intelx":
        count = data.get("count") or 0
        buckets = data.get("buckets") or {}
        names = [f"{b} ({n})" for b, n in sorted(buckets.items(), key=lambda kv: -kv[1])[:5]]
        info = f"{count} kayit" + (f": {', '.join(names)}" if names else "")
        if data.get("partial"):
            info += " (kismi)"
        return info
    if source == "domain":
        dns = data.get("dns") or {}
        bits = []
        if dns.get("A"):
            bits.append(f"A={', '.join(dns['A'][:2])}")
        if dns.get("MX"):
            bits.append(f"MX={', '.join(dns['MX'][:2])}")
        if dns.get("NS"):
            bits.append(f"NS={len(dns['NS'])}")
        subs = data.get("subdomains") or []
        if subs:
            bits.append(f"{len(subs)} subdomain")
        rdap = data.get("rdap") or {}
        if rdap.get("registrar"):
            bits.append(str(rdap["registrar"]))
        return ", ".join(bits) if bits else "kayit yok"
    if source == "gravatar":
        accounts = data.get("accounts") or []
        who = data.get("display_name") or data.get("preferred_username") or "-"
        if accounts:
            domains = ", ".join(a.get("domain") or "?" for a in accounts[:5])
            return f"{who} ({len(accounts)} bagli hesap: {domains})"
        return who
    if source == "ghunt":
        return "Google hesap bilgisi alindi"
    if source == "numverify":
        return f"gecerli={data.get('valid')} ulke={data.get('country_name')} operator={data.get('carrier')}"
    if source == "phoneinfoga":
        local = data.get("local") or {}
        bits = [b for b in (local.get("local"), local.get("country")) if b]
        total = data.get("dork_total")
        if total:
            bits.append(f"{total} dork linki")
        return " / ".join(bits) if bits else "ham tarama ciktisi mevcut"
    if source in ("serpapi", "searxng"):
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
    for category in ("email", "username", "phone", "domain", "leak", "search"):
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

    lines.append("=" * 64)
    return "\n".join(lines)


def generate_summary_json(report: OSINTReport) -> str:
    return report.to_json()
