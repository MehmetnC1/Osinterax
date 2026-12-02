from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, validator
from typing import Literal
from agent import OsintAgent
import httpx

app = FastAPI(title="Osinterax - Person OSINT", version="0.1.0")
agent = OsintAgent()


class PersonIdentifier(BaseModel):
    value: str
    identifier_type: Literal["username", "email", "name", "phone"] = "username"

    @validator("value")
    def validate_value(cls, v: str):
        v = v.strip()
        if not v:
            raise ValueError("Identifier cannot be empty")
        return v

    model_config = {"protected_namespaces": ()}


@app.get("/")
async def root():
    return {"message": "Osinterax Person OSINT API", "version": "0.1.0"}


@app.post("/analyze/")
async def analyze(payload: PersonIdentifier):
    """Analyze a personal identifier and generate OSINT report."""
    try:
        async with httpx.AsyncClient() as client:
            report = await agent.process_identifier(
                identifier=payload.value,
                identifier_type=payload.identifier_type,
                client=client
            )

        return JSONResponse(content={
            "status": report.status,
            "identifier": report.identifier,
            "identifier_type": report.identifier_type,
            "confidence": report.confidence,
            "sources_checked": report.sources_checked,
            "findings_summary": {
                "breaches": len(report.findings.get("breach_info", {}).get("breaches", []))
                if "breach_info" in report.findings else 0,
                "username_profiles": len(
                    report.findings.get("username_profiles", {}).get("profiles", [])
                    if isinstance(report.findings.get("username_profiles"), dict) else 0
                ),
                "data_brokers_checked": True,
            },
            "privacy_risks_count": len(report.privacy_risks),
            "removal_guidance_count": len(report.removal_guidance),
        })

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Analysis error: {str(e)}")


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)