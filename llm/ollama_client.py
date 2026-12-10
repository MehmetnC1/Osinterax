"""Minimal async client for a local Ollama server.

Talks the native /api/chat endpoint. Supports JSON mode and token streaming.
Optionally auto-starts a user-scoped `ollama serve` if the server is down.
"""

import asyncio
import json
import os
import shutil
import subprocess
from typing import AsyncIterator, List, Optional

import httpx

from config import settings


class LLMError(RuntimeError):
    pass


class OllamaClient:
    def __init__(self, host: Optional[str] = None, timeout: Optional[float] = None):
        self.host = (host or settings.ollama_host).rstrip("/")
        self.timeout = timeout or settings.llm_timeout
        self._server_checked = False

    # ------------------------------------------------------------------ #
    # Server lifecycle
    # ------------------------------------------------------------------ #
    async def _is_up(self) -> bool:
        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                resp = await client.get(f"{self.host}/api/tags")
                return resp.status_code == 200
        except Exception:  # noqa: BLE001
            return False

    async def ensure_server(self) -> None:
        if self._server_checked:
            return
        if await self._is_up():
            self._server_checked = True
            return
        if not settings.ollama_autostart:
            raise LLMError(
                f"Ollama sunucusuna ulaşılamadı: {self.host}. "
                "`OLLAMA_HOST=<host:port> ollama serve` ile başlatın."
            )
        self._spawn_server()
        for _ in range(40):
            await asyncio.sleep(0.5)
            if await self._is_up():
                self._server_checked = True
                return
        raise LLMError(f"Ollama sunucusu başlatılamadı: {self.host}")

    def _spawn_server(self) -> None:
        binary = shutil.which("ollama")
        if not binary:
            raise LLMError("`ollama` bulunamadı (PATH).")
        hostport = self.host.split("://", 1)[-1]
        env = dict(os.environ)
        env["OLLAMA_HOST"] = hostport
        subprocess.Popen(  # noqa: S603
            [binary, "serve"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )

    # ------------------------------------------------------------------ #
    # Chat
    # ------------------------------------------------------------------ #
    def _payload(self, model: str, messages: List[dict], fmt: Optional[str],
                 stream: bool, temperature: Optional[float], num_predict: Optional[int]) -> dict:
        options = {"num_ctx": settings.llm_num_ctx,
                   "temperature": settings.llm_temperature if temperature is None else temperature}
        if num_predict is not None:
            options["num_predict"] = num_predict
        payload = {"model": model, "messages": messages, "stream": stream, "options": options}
        if fmt:
            payload["format"] = fmt
        return payload

    async def chat(
        self,
        model: str,
        messages: List[dict],
        fmt: Optional[str] = None,
        temperature: Optional[float] = None,
        num_predict: Optional[int] = None,
    ) -> str:
        await self.ensure_server()
        payload = self._payload(model, messages, fmt, False, temperature, num_predict)
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.post(f"{self.host}/api/chat", json=payload)
        except Exception as exc:  # noqa: BLE001
            raise LLMError(f"Ollama isteği başarısız: {exc}") from exc
        if resp.status_code != 200:
            raise LLMError(f"Ollama HTTP {resp.status_code}: {resp.text[:200]}")
        data = resp.json()
        if "error" in data:
            raise LLMError(f"Ollama hatası: {data['error']}")
        return (data.get("message") or {}).get("content", "")

    async def chat_stream(
        self,
        model: str,
        messages: List[dict],
        fmt: Optional[str] = None,
        temperature: Optional[float] = None,
    ) -> AsyncIterator[str]:
        await self.ensure_server()
        payload = self._payload(model, messages, fmt, True, temperature, None)
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                async with client.stream("POST", f"{self.host}/api/chat", json=payload) as resp:
                    if resp.status_code != 200:
                        body = (await resp.aread()).decode(errors="replace")
                        raise LLMError(f"Ollama HTTP {resp.status_code}: {body[:200]}")
                    async for line in resp.aiter_lines():
                        if not line.strip():
                            continue
                        try:
                            obj = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if obj.get("error"):
                            raise LLMError(f"Ollama hatası: {obj['error']}")
                        chunk = (obj.get("message") or {}).get("content", "")
                        if chunk:
                            yield chunk
                        if obj.get("done"):
                            break
        except LLMError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise LLMError(f"Ollama akış hatası: {exc}") from exc
