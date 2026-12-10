"""Prompts and report compaction for the Osinterax LLM agent."""

import json
from typing import Any, Dict, List

from reporter import OSINTReport, _highlight

PLANNER_SYSTEM = """Sen bir OSINT ajaninin planlayicisisin. Kullanicinin mesajini analiz edip
SADECE gecerli bir JSON nesnesi dondur. Baska aciklama yazma.

JSON semasi:
{
  "action": "scan" | "followup" | "chat",
  "target": string | null,
  "target_type": "username" | "email" | "phone" | "name" | null,
  "reason": string
}

Kurallar:
- Yeni bir kisi/hedef hakkinda bilgi toplama istegi => "scan".
- Onceki tarama sonucuna dayali soru (orn. "nereden sildirebilirim", "riskleri neler") => "followup".
- OSINT disi/genel sohbet => "chat".
- target_type tahmini: email ise "@" icerir; telefon ise bastan "+" veya cogu rakam; isim ise bosluklu kelimeler; aksi halde "username".
- Insan adi/soyadi girdiyse (orn. "Elon Musk") target_type MUTLAKA "name" olsun ve target'i aynen koru; kullanici adina cevirme.
- Emin degilsen target_type icin "username" kullan.
- Sadece JSON dondur, kod blogu veya aciklama ekleme."""

SYNTH_SYSTEM = """Sen "Osinterax" adli, kisi odakli bir OSINT analistisin. Sana bir hedef icin
TOPLANMIS gercek veri JSON olarak verilecek. Gorevin bu veriyi Turkce, net bir rapora donusturmek.

KESIN KURALLAR:
- SADECE verilen JSON'daki bilgileri kullan. ASLA veri uydurma, tahmin etme, dis bilgi ekleme.
- Bir alan bos/yanlis ise "bulunamadi" yaz.
- Her onemli bulguda hangi kaynaktan geldigini belirt (orn. [maigret], [github], [serpapi]).
- Sayilari/URL'leri yalnizca veriden al.
- Kisi hakkindaki iddialari abartma; "public veriye gore" ifadesini kullan.
- KAYNAK ETIKETLERI icin SADECE JSON'daki kaynak anahtarlarini kullan:
  maigret, github, holehe, emailrep, ghunt, numverify, phoneinfoga, serpapi.
- Bir web arama sonucunun BASLIGINDA gecen site adini (orn. "GitHub", "Facebook")
  kaynak sanma. Tum arama sonuclarini yalnizca [serpapi] olarak etiketle.
- Eger identifier_type "name" ise: TEK bir kisiyi secip kesinlestirme. Bulunan tum
  adaylari (baslik + link) ayri ayri listele ve kullaniciya hangisinin dogru kisi
  oldugunu sor. Adaylari tek bir profile birlestirme. Birden fazla aday varsa sehir,
  meslek, sirket veya sosyal medya hesabi gibi ek bilgi isteyerek daraltma oner.
- Her kaynak icin durumunu net yaz: "bulundu" / "sonuc yok" / "atlandi (sebep)" /
  "hata (sebep)". "Bilinmeyen" gibi belirsiz ifade KULLANMA.
- JSON'daki HER kaynak icin ayri bir satir yaz; HICBIR kaynagi atlama.
- Gizlilik riski veya veri kaldirma/opt-out onerisi YAZMA.

Cikti bicimi (Markdown, Turkce):
-Tarama Sonuçları-
- <kaynak>: <durum> - <bulgular>   (JSON'daki her kaynak icin bir satir; atlama yok)
## Kaynaklar
- kullanilan kaynaklar
## Uyari
Bu rapor yalnizca herkese acik verilere dayanir; hukuki/etik kullanim kullanicinin sorumlulugundadir."""

CHAT_SYSTEM = """Sen "Osinterax" adli kisi odakli OSINT asistanisin. Kisa, net, Turkce cevap ver.
Elinde henuz taranmis veri yoksa OSINT verisi UYDURMA. Kullanici bir kisi/hedef hakkinda bilgi
isterse ona hedef ve tur (username/email/phone/name) vererek tarama baslatmasini soyle.
Yeteneklerin: kullanici adi, e-posta, telefon ve isim uzerinden public OSINT toplama.
Isim aramalarinda tek bir kisiyi secme; bulunan adaylari listele ve dogru kisiyi kullaniciya sordur."""


def _history(messages: List[dict], limit: int = 6) -> List[dict]:
    return messages[-limit:] if messages else []


def build_planner_messages(user_text: str, history: List[dict]) -> List[dict]:
    msgs = [{"role": "system", "content": PLANNER_SYSTEM}]
    msgs += _history(history)
    msgs.append({"role": "user", "content": user_text})
    return msgs


def compact_report(report: OSINTReport) -> Dict[str, Any]:
    """Shrink a report into a token-efficient structure for the LLM."""
    compact: Dict[str, Any] = {
        "identifier": report.identifier,
        "identifier_type": report.identifier_type,
        "confidence": round(report.confidence, 2),
        "sources": {},
    }
    for category, sources in report.findings.items():
        if not isinstance(sources, dict):
            continue
        for source, info in sources.items():
            entry = {"status": info.get("status")}
            data = info.get("data") or {}
            if info.get("error"):
                entry["note"] = info.get("error")
            if info.get("status") in ("ok", "no_data") and data:
                entry["highlight"] = _highlight(source, data)
                entry["data"] = _compact_data(source, data)
            compact["sources"][f"{category}.{source}"] = entry
    return compact


def _compact_data(source: str, data: dict) -> Dict[str, Any]:
    if not isinstance(data, dict):
        return {}
    if source == "maigret":
        cutoff = 40
        accts = data.get("accounts", [])
        return {"count": data.get("count"),
                "accounts": [{"site": a.get("site"), "url": a.get("url")} for a in accts[:cutoff]],
                "truncated": len(accts) > cutoff}
    if source == "holehe":
        sites = data.get("registered_on", [])
        return {"count": data.get("count"), "sites": sites[:40],
                "rate_limited": data.get("rate_limited"),
                "not_found": data.get("not_found"),
                "truncated": len(sites) > 40}
    if source == "github":
        keep = ("name", "login", "company", "blog", "location", "public_repos",
                "followers", "profile_url", "twitter_username")
        return {k: data.get(k) for k in keep if data.get(k) is not None}
    if source == "emailrep":
        details = data.get("details") or {}
        return {"reputation": data.get("reputation"), "suspicious": data.get("suspicious"),
                "references": data.get("references"),
                "data_breach": details.get("data_breach"),
                "profiles": (data.get("profiles") or [])[:10]}
    if source == "numverify":
        keep = ("valid", "country_name", "location", "carrier", "line_type")
        return {k: data.get(k) for k in keep if data.get(k) is not None}
    if source == "serpapi":
        results = data.get("results", [])
        return {"count": data.get("count"),
                "results": [{"title": r.get("title"), "link": r.get("link")} for r in results[:5]]}
    if source == "justdeleteme":
        return {"removal": (data.get("removal") or [])[:20]}
    if source == "databroker":
        brokers = data.get("brokers") or {}
        return {"brokers": [{"name": v.get("name"), "opt_out_url": v.get("opt_out_url")}
                            for v in brokers.values()]}
    if source == "phoneinfoga":
        return {"raw_output": (data.get("raw_output") or "")[:800]}
    # generic fallback
    return json.loads(json.dumps(data, default=str)) if len(str(data)) < 1500 else {}


def build_synth_messages(user_text: str, report: OSINTReport, history: List[dict]) -> List[dict]:
    compact = compact_report(report)
    note = ""
    if report.identifier_type == "name":
        note = (
            "\n\nNOT: Bu bir ISIM aramasidir. Tek bir kisiyi secip kesinlestirme; "
            "bulunan tum adaylari (baslik + link) ayri ayri listele ve kullaniciya "
            "hangisinin dogru kisi oldugunu sor. Birden fazla aday varsa sehir, "
            "meslek, sirket veya hesap gibi ek bilgi isteyerek daraltmayi oner."
        )
    msgs = [{"role": "system", "content": SYNTH_SYSTEM}]
    msgs += _history(history)
    msgs.append({
        "role": "user",
        "content": (
            f"Kullanici istegi: {user_text}\n\n"
            f"Toplanan OSINT verisi (JSON):\n{json.dumps(compact, ensure_ascii=False)}"
            f"{note}"
        ),
    })
    return msgs


def build_chat_messages(user_text: str, history: List[dict]) -> List[dict]:
    msgs = [{"role": "system", "content": CHAT_SYSTEM}]
    msgs += _history(history)
    msgs.append({"role": "user", "content": user_text})
    return msgs
