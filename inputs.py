from pydantic import BaseModel, validator
from typing import Literal


class OsinteraxInput(BaseModel):
    value: str
    input_type: Literal["domain"] = "domain"

    @validator("value")
    def validate_value(cls, v: str, values=None):
        v = v.strip()
        if not v:
            raise ValueError("Input value cannot be empty")
        # Basic domain validation: must contain at least one dot and alpha chars
        if input_type := (values or {}).get("input_type", "domain"):
            if input_type == "domain":
                if "." not in v or not any(c.isalpha() for c in v):
                    raise ValueError("Invalid domain format")
        return v

    model_config = {"protected_namespaces": ()}