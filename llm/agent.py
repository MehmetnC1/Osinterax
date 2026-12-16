"""Hybrid LLM agent: deterministic data collection + LLM plan/synthesis.

Flow per user turn:
    1. plan()      -> LLM turns the message into a small JSON plan
    2. execute()   -> deterministic OsintAgent runs the real collectors
    3. respond()   -> LLM writes a grounded Turkish report from tool output
"""

import json
import re
from typing import AsyncIterator, Optional

import tldextract

from config import settings
from agent import OsintAgent
from pivot_engine import PivotConfig, PivotEngine
from reporter import OSINTReport
from llm.ollama_client import OllamaClient
from llm.prompts import (
    build_planner_messages,
    build_synth_messages,
    build_pivot_synth_messages,
    build_chat_messages,
)

VALID_TYPES = {"username", "email", "phone", "domain", "name"}

_NAME_HINTS = ("isim", "ismi", "ismini", "adı", "adi", "adını", "adini",
               "adlı", "adli", "isimli", "kişi", "kisi", "kim")
_USERNAME_HINTS = ("kullanici", "kullanıcı", "username", "hesap", "profil", "profile")
_FOLLOWUP_HINTS = ("hakkinda", "hakkında", "daha", "fazla", "risk", "neden",
                   "nasil", "nasıl", "nerede", "peki", "ayrica", "ayrıca",
                   "detay", "baska", "başka", "kim bu")
_PIVOT_HINTS = (
    "pivot", "uctan uca", "uçtan uca", "derin tarama", "zincir", "zincirle",
    "tum hesaplar", "tüm hesaplar", "tum veri", "tüm veri", "iliskili",
    "ilişkili", "baglantili", "bağlantılı", "deep scan",
)
_STOPWORDS = {
    "ismini", "ismi", "isim", "adi", "adı", "adini", "adını", "adlı", "adli",
    "isimli", "arastir", "araştır", "araştir", "bul", "hakkinda", "hakkında",
    "hakkındaki", "hakkindaki", "kisi", "kişi", "kisiye", "kişiye", "kisiyi",
    "kişiyi", "kisinin", "kişinin", "kisiyle", "kişiyle", "bilgi",
    "topla", "toplarmisin", "tara", "incele", "kim", "nedir", "bu", "bir",
    "ve", "icin", "için", "who", "is", "the", "about", "info", "information",
    "search", "bul",
}


def _extract_name_target(text: str) -> Optional[str]:
    parts = []
    for tok in re.split(r"\s+", text.strip()):
        clean = tok.strip(".,!?;:\"'()[]").lower()
        if not clean or clean in _STOPWORDS:
            continue
        if "@" in clean or any(ch.isdigit() for ch in clean):
            continue
        if not any(ch.isalpha() for ch in clean):
            continue
        parts.append(tok.strip(".,!?;:\"'()[]"))
    return " ".join(parts) if len(parts) >= 1 else None


def maybe_name_query(text: str) -> Optional[str]:
    """Detect a person-name search so the planner does not collapse it to a handle."""
    if not text or "@" in text or any(c.isdigit() for c in text):
        return None
    low = text.lower()
    if any(h in low for h in _USERNAME_HINTS):
        return None
    name = _extract_name_target(text)
    if not name:
        return None
    toks = name.split()
    has_hint = any(h in low for h in _NAME_HINTS)
    has_cap = any(t[:1].isupper() for t in toks)
    followupish = any(h in low for h in _FOLLOWUP_HINTS)
    if has_hint and not followupish:
        return name
    if has_cap and len(toks) >= 2:
        return name
    return None


def _is_question(text: str) -> bool:
    t = text.lower()
    return "?" in t or any(h in t for h in _FOLLOWUP_HINTS)


def infer_type(target: str) -> str:
    t = target.strip()
    if "@" in t:
        return "email"
    digits = sum(c.isdigit() for c in t)
    if t.startswith("+") or (digits and digits / max(len(t), 1) >= 0.4):
        return "phone"
    if " " not in t and "." in t:
        ext = tldextract.extract(t)
        if ext.domain and ext.suffix:
            return "domain"
    if " " in t and all(c.isalpha() or c.isspace() for c in t):
        return "name"
    return "username"


class LlmAgent:
    def __init__(self) -> None:
        self.client = OllamaClient()
        self.osint = OsintAgent()
        self.history: list = []
        self.last_report: Optional[OSINTReport] = None
        self.last_pivot = None
        self.name_base: Optional[str] = None
        self.name_clues: list = []

    # ------------------------------------------------------------------ #
    async def plan(self, user_text: str) -> dict:
        raw = await self.client.chat(
            settings.planner_model,
            build_planner_messages(user_text, self.history),
            fmt="json",
            temperature=0.0,
            num_predict=200,
        )
        plan = self._parse_plan(raw)

        if self.name_base and not _is_question(user_text):
            # A non-question message while a name is open is treated as a
            # narrowing clue: combine it with the remembered name.
            clue = user_text.strip()
            plan = {
                "action": "scan",
                "target": " ".join([self.name_base] + self.name_clues + [clue]),
                "target_type": "name",
                "reason": "narrow",
            }
            self.name_clues.append(clue)
        else:
            # Never let the planner collapse a full person name into a handle.
            name_target = maybe_name_query(user_text)
            if name_target:
                plan["action"] = "scan"
                plan["target"] = name_target
                plan["target_type"] = "name"
                plan["reason"] = "name"
            # If the model says "followup" but there is no prior scan yet, and a
            # target is present, promote it to a fresh scan.
            if plan["action"] == "followup" and self.last_report is None and plan.get("target"):
                plan["action"] = "scan"
                if plan.get("target_type") is None:
                    plan["target_type"] = infer_type(plan["target"])
            # Deterministic override: explicit chain/deep-scan language wins.
            low = user_text.lower()
            if plan["action"] == "scan" and plan.get("target") and any(
                hint in low for hint in _PIVOT_HINTS
            ):
                plan["action"] = "pivot"
            # Pivoting from an ambiguous name is unsafe; list candidates first.
            if plan["action"] == "pivot" and plan.get("target_type") == "name":
                plan["action"] = "scan"
                plan["reason"] = "name"
        return plan

    @staticmethod
    def _parse_plan(raw: str) -> dict:
        obj = {}
        try:
            obj = json.loads(raw)
        except Exception:  # noqa: BLE001
            match = re.search(r"\{.*\}", raw, re.S)
            if match:
                try:
                    obj = json.loads(match.group(0))
                except Exception:  # noqa: BLE001
                    obj = {}

        action = str(obj.get("action", "")).strip().lower()
        if action not in ("scan", "pivot", "followup", "chat"):
            if any(k in action for k in ("pivot", "deep", "derin", "zincir")):
                action = "pivot"
            elif any(k in action for k in ("osint", "scan", "tarama", "topla", "araştır", "arastir")):
                action = "scan"
            else:
                action = "chat"

        target = obj.get("target")
        target = target.strip() if isinstance(target, str) and target.strip() else None

        ttype = obj.get("target_type")
        if ttype not in VALID_TYPES:
            ttype = None
        if action in ("scan", "pivot") and target and ttype is None:
            ttype = infer_type(target)
        if action == "pivot" and ttype == "name":
            action = "scan"

        return {"action": action, "target": target, "target_type": ttype,
                "reason": obj.get("reason", "")}

    # ------------------------------------------------------------------ #
    async def execute(self, plan: dict):
        """Run the deterministic OSINT pipeline or a bounded pivot scan."""
        action = plan.get("action")
        if action not in ("scan", "pivot") or not plan.get("target"):
            return None
        ttype = plan.get("target_type") or infer_type(plan["target"])
        if ttype == "name":
            if plan.get("reason") != "narrow":
                self.name_base = plan["target"]
                self.name_clues = []
        else:
            self.name_base = None
            self.name_clues = []

        if action == "pivot":
            config = PivotConfig(
                max_depth=settings.pivot_max_depth,
                max_nodes=settings.pivot_max_nodes,
                max_seconds=settings.pivot_max_seconds,
                max_usernames=settings.pivot_max_usernames,
                max_emails=settings.pivot_max_emails,
                max_phones=settings.pivot_max_phones,
                max_domains=settings.pivot_max_domains,
            )
            pivot = await PivotEngine(agent=self.osint, config=config).run(
                plan["target"], ttype,
            )
            self.last_pivot = pivot
            self.last_report = None
            return pivot

        report = await self.osint.process_identifier(plan["target"], ttype)
        self.last_report = report
        self.last_pivot = None
        return report

    # ------------------------------------------------------------------ #
    async def respond(self, user_text: str, plan: dict) -> AsyncIterator[str]:
        """Stream the grounded Turkish answer."""
        if self.last_pivot is not None and plan.get("action") in ("pivot", "followup"):
            messages = build_pivot_synth_messages(user_text, self.last_pivot, self.history)
        elif self.last_report is not None and plan.get("action") in ("scan", "followup"):
            messages = build_synth_messages(user_text, self.last_report, self.history)
        else:
            messages = build_chat_messages(user_text, self.history)

        collected = []
        async for chunk in self.client.chat_stream(settings.synth_model, messages):
            collected.append(chunk)
            yield chunk
        self.history.append({"role": "user", "content": user_text})
        self.history.append({"role": "assistant", "content": "".join(collected)})

    # ------------------------------------------------------------------ #
    def reset(self) -> None:
        self.history = []
        self.last_report = None
        self.last_pivot = None
        self.name_base = None
        self.name_clues = []

    def save_last_report(self, path: str) -> bool:
        if self.last_pivot is not None:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(self.last_pivot.to_json())
            return True
        if self.last_report is None:
            return False
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(self.last_report.to_json())
        return True
