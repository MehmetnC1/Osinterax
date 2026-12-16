"""Prompts and report compaction for the Osinterax LLM agent."""

import json
from typing import Any, Dict, List

from reporter import OSINTReport, _highlight

PLANNER_SYSTEM = """Sen bir OSINT ajaninin planlayicisisin. Kullanicinin mesajini analiz edip
SADECE gecerli bir JSON nesnesi dondur. Baska aciklama yazma.

JSON semasi:
{
  "action": "scan" | "pivot" | "followup" | "chat",
  "target": string | null,
  "target_type": "username" | "email" | "phone" | "domain" | "name" | null,
  "reason": string
}

Kurallar:
- Yeni bir kisi/hedef hakkinda bilgi toplama istegi => "scan".
- "uctan uca", "pivot", "derin tarama", "tum hesaplarini/verilerini bul",
  "iliskili e-posta/telefon/domain" gibi zincirleme kesif istegi => "pivot".
- Onceki tarama sonucuna dayali soru (orn. "nereden sildirebilirim", "riskleri neler") => "followup".
- OSINT disi/genel sohbet => "chat".
- target_type tahmini: email ise "@" icerir; telefon ise bastan "+" veya cogu rakam; domain/URL ise nokta iceren alan adi; isim ise bosluklu kelimeler; aksi halde "username".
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
  maigret, sherlock, github, holehe, emailrep, gravatar, ghunt, numverify,
  phoneinfoga, leakcheck, hudsonrock, intelx, user-scanner, gophoner, domain,
  serpapi, searxng.
- Bir web arama sonucunun BASLIGINDA gecen site adini (orn. "GitHub", "Facebook")
  kaynak sanma. Tum arama sonuclarini yalnizca [serpapi] veya [searxng] olarak etiketle.
- Eger identifier_type "name" ise: TEK bir kisiyi secip kesinlestirme. Bulunan tum
  adaylari (baslik + link) ayri ayri listele ve kullaniciya hangisinin dogru kisi
  oldugunu sor. Adaylari tek bir profile birlestirme. Birden fazla aday varsa sehir,
  meslek, sirket veya sosyal medya hesabi gibi ek bilgi isteyerek daraltma oner.
- Her kaynak icin durumunu net yaz: "bulundu" / "sonuc yok" / "atlandi (sebep)" /
  "hata (sebep)". "Bilinmeyen" gibi belirsiz ifade KULLANMA.
- JSON'daki HER kaynak icin ayri bir satir yaz; HICBIR kaynagi atlama.
- Gizlilik riski veya veri kaldirma/opt-out onerisi YAZMA.
- Bu bir pivot Zinciri ise, sadece tohumla sinirli kalma; JSON'daki ust/alt
  iliskilerini (parent, source, depth) ve bulunan e-posta/telefon/domain/
  kullanici adi varliklarini ayri basliklarda raporla.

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
Yeteneklerin: kullanici adi, e-posta, telefon, alan adi ve isim uzerinden public OSINT toplama.
Uctan uca pivot/derin tarama da yapabilirsin; bulunan yeni e-posta/telefon/domainleri zincirleyerek tararsin.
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
    if source in ("maigret", "sherlock"):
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
    if source == "user-scanner":
        sites = data.get("registered_on", [])
        return {"count": data.get("count"), "sites": sites[:30],
                "truncated": data.get("truncated")}
    if source == "gophoner":
        return {"count": data.get("count"),
                "sites": (data.get("registered_on") or [])[:20],
                "errors": (data.get("errors") or [])[:10]}
    if source == "github":
        keep = ("name", "login", "company", "blog", "location", "public_repos",
                "followers", "profile_url", "twitter_username")
        return {k: data.get(k) for k in keep if data.get(k) is not None}
    if source == "emailrep":
        details = data.get("details") or {}
        return {"reputation": data.get("reputation"), "suspicious": data.get("suspicious"),
                "references": data.get("references"),
                "data_breach": details.get("data_breach"),
                "credentials_leaked": details.get("credentials_leaked"),
                "profiles": (data.get("profiles") or [])[:10]}
    if source == "leakcheck":
        return {"found": data.get("found"), "method": data.get("method"),
                "source_count": data.get("source_count"),
                "sources": (data.get("sources") or [])[:20],
                "fields": (data.get("fields") or [])[:20],
                "records": (data.get("records") or [])[:10],
                "truncated": data.get("truncated")}
    if source == "hudsonrock":
        return {"count": data.get("count"),
                "stealers": (data.get("stealers") or [])[:10],
                "total_corporate_services": data.get("total_corporate_services"),
                "total_user_services": data.get("total_user_services")}
    if source == "intelx":
        return {"count": data.get("count"),
                "buckets": data.get("buckets"),
                "records": (data.get("records") or [])[:10],
                "truncated": data.get("truncated"),
                "partial": data.get("partial")}
    if source == "domain":
        dns = data.get("dns") or {}
        return {"domain": data.get("domain"),
                "dns": {k: (v or [])[:10] for k, v in dns.items()},
                "rdap": data.get("rdap"),
                "subdomains": (data.get("subdomains") or [])[:30],
                "emails": (data.get("emails") or [])[:10],
                "names": (data.get("names") or [])[:10],
                "warnings": (data.get("warnings") or [])[:5]}
    if source == "gravatar":
        keep = ("display_name", "preferred_username", "about_me", "profile_url",
                "name", "location", "account_count")
        out = {k: data.get(k) for k in keep if data.get(k) is not None}
        out["accounts"] = [
            {"domain": a.get("domain"), "username": a.get("username"), "url": a.get("url")}
            for a in (data.get("accounts") or [])[:10]
        ]
        return out
    if source == "numverify":
        keep = ("valid", "country_name", "location", "carrier", "line_type")
        return {k: data.get(k) for k in keep if data.get(k) is not None}
    if source in ("serpapi", "searxng"):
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
        return {"local": data.get("local"), "dorks": data.get("dorks"),
                "scanners": data.get("scanners")}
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


PIVOT_SYNTH_SYSTEM = """Sen "Osinterax" adli, kisi odakli bir OSINT analistisin. Sana bir
tohumdan baslayan UCTAN UCA PIVOT taramasinin gercek JSON sonucu verilecek. Gorevin
bunu Turkce, denetlenebilir bir zincir raporuna donusturmek.

KESIN KURALLAR:
- SADECE verilen JSON'daki bilgileri kullan. Veri uydurma, tahmin etme, dis bilgi ekleme.
- Tohum, taranan dugumler, bulunan e-posta/telefon/domain/kullanici adlari ve
  dork/web arama sonuclarini AYRI basliklarda raporla.
- Her bulguda parent/ust dugumu ve kaynagi belirt (orn. [github], [leakcheck], [domain]).
- Ayni degeri tekrar etme; tekrarlari birlestir. URL'leri tam yaz.
- "Onerilen dork sorgulari" ile "gerceklesen arama sonuclari"ni karistirma;
  onerileri "calistirilmadi" olarak isaretle.
- Tarama butcesi/durma nedeni (stopped_reason), derinlik ve dugum sayisini belirt.
- Bir alan bos ise "bulunamadi" yaz. Gizlilik/kaldirma onerisi YAZMA.
- Cikti Markdown ve Turkce olsun."""


def compact_pivot(result: Any) -> Dict[str, Any]:
    """Token-efficient pivot result for the LLM."""
    data = result.to_dict() if hasattr(result, "to_dict") else result
    nodes = data.get("nodes") or []
    entities = data.get("entities") or []
    return {
        "seed": data.get("seed"),
        "seed_type": data.get("seed_type"),
        "elapsed_ms": data.get("elapsed_ms"),
        "status": data.get("status"),
        "stopped_reason": data.get("stopped_reason"),
        "config": data.get("config"),
        "entity_counts": data.get("entity_counts"),
        "nodes": [
            {"type": n.get("type"), "value": n.get("value"), "depth": n.get("depth"),
             "parent": n.get("parent"), "source": n.get("source"),
             "status": n.get("status"), "error": n.get("error")}
            for n in nodes[:25]
        ],
        "entities": [
            {"type": e.get("type"), "value": e.get("value"), "depth": e.get("depth"),
             "parent": e.get("parent"), "source": e.get("source"),
             "scanned": e.get("scanned")}
            for e in entities[:100]
        ],
        "dorks": (data.get("dorks") or [])[:40],
        "search_results": [
            {"source": r.get("source"), "parent": r.get("parent"),
             "title": r.get("title"), "link": r.get("link")}
            for r in (data.get("search_results") or [])[:25]
        ],
        "errors": (data.get("errors") or [])[:20],
    }


def build_pivot_synth_messages(user_text: str, result: Any,
                               history: List[dict]) -> List[dict]:
    compact = compact_pivot(result)
    msgs = [{"role": "system", "content": PIVOT_SYNTH_SYSTEM}]
    msgs += _history(history)
    msgs.append({
        "role": "user",
        "content": (
            f"Kullanici istegi: {user_text}\n\n"
            f"Pivot tarama sonucu (JSON):\n{json.dumps(compact, ensure_ascii=False)}"
        ),
    })
    return msgs


def build_chat_messages(user_text: str, history: List[dict]) -> List[dict]:
    msgs = [{"role": "system", "content": CHAT_SYSTEM}]
    msgs += _history(history)
    msgs.append({"role": "user", "content": user_text})
    return msgs
