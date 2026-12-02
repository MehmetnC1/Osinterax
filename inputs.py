from pydantic import BaseModel, validator
from typing import Literal


class PersonIdentifier(BaseModel):
    value: str
    id_type: Literal["username", "name", "email", "phone", "url"] = "username"

    @validator("value")
    def validate_value(cls, v: str):
        v = v.strip()
        if not v:
            raise ValueError("Identifier value cannot be empty")
        return v

    model_config = {"protected_namespaces": ()}