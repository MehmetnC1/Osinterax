"""Osinterax HTTP API (FastAPI)."""

from typing import Literal

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from agent import OsintAgent
from config import settings
from pivot_engine import PivotConfig, PivotEngine

app = FastAPI(title="Osinterax - Person OSINT", version="0.2.0")
agent = OsintAgent()


class PersonIdentifier(BaseModel):
    value: str
    identifier_type: Literal["username", "email", "phone", "domain", "name"] = "username"


@app.get("/")
async def root():
    return {"service": "Osinterax Person OSINT", "version": "0.2.0"}


@app.get("/health")
async def health():
    return {"status": "ok"}


class PivotRequest(PersonIdentifier):
    max_depth: int = 2
    max_nodes: int = 10
    max_seconds: float = 240.0


@app.post("/pivot/")
async def pivot(payload: PivotRequest):
    value = payload.value.strip()
    if not value:
        raise HTTPException(status_code=400, detail="identifier value cannot be empty")
    config = PivotConfig(
        max_depth=max(0, payload.max_depth),
        max_nodes=max(1, payload.max_nodes),
        max_seconds=max(1.0, payload.max_seconds),
        max_usernames=settings.pivot_max_usernames,
        max_emails=settings.pivot_max_emails,
        max_phones=settings.pivot_max_phones,
        max_domains=settings.pivot_max_domains,
    )
    try:
        result = await PivotEngine(agent=agent, config=config).run(
            value, payload.identifier_type,
        )
        return JSONResponse(content=result.to_dict())
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"pivot error: {exc}")


@app.post("/analyze/")
async def analyze(payload: PersonIdentifier):
    value = payload.value.strip()
    if not value:
        raise HTTPException(status_code=400, detail="identifier value cannot be empty")
    try:
        report = await agent.process_identifier(value, payload.identifier_type)
        return JSONResponse(content=report.to_dict())
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"analysis error: {exc}")


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
