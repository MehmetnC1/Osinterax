"""Osinterax HTTP API (FastAPI)."""

from typing import Literal

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from agent import OsintAgent

app = FastAPI(title="Osinterax - Person OSINT", version="0.2.0")
agent = OsintAgent()


class PersonIdentifier(BaseModel):
    value: str
    identifier_type: Literal["username", "email", "phone", "name"] = "username"


@app.get("/")
async def root():
    return {"service": "Osinterax Person OSINT", "version": "0.2.0"}


@app.get("/health")
async def health():
    return {"status": "ok"}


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
