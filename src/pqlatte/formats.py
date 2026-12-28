"""What the JSON files that PQLatte writes have in common.

Each file carries the version of its format. A program that meets a version it
does not know cannot tell what the file says, so it has to stop there: a field it
overlooks may be the one that says the target is broken.
"""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

SCHEMA_VERSION: Literal["1"] = "1"


class UnknownVersion(ValueError):
    """The file has a format version that this PQLatte cannot read."""


class Document(BaseModel):
    """A JSON file for other programs."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: Literal["1"] = Field(
        default=SCHEMA_VERSION,
        description="Version of this format. Do not read a file whose version you do not know.",
    )

    @model_validator(mode="before")
    @classmethod
    def _known_version(cls, data: Any) -> Any:
        if isinstance(data, dict) and "schema_version" in data:
            version = data["schema_version"]
            if version != SCHEMA_VERSION:
                by = data.get("tool_version")
                made = f", written by PQLatte {by}" if isinstance(by, str) else ""
                raise UnknownVersion(
                    f"format version {version!r}{made}; this version reads {SCHEMA_VERSION!r}"
                )
        return data

    def to_json(self) -> str:
        return self.model_dump_json(indent=2) + "\n"


def explain(exc: Exception) -> str:
    """Why a file cannot be read, in one line."""
    if not isinstance(exc, ValidationError):
        return str(exc)
    first = exc.errors()[0]
    where = ".".join(map(str, first["loc"]))
    more = f" (and {n} more)" if (n := exc.error_count() - 1) else ""
    message = first["msg"].removeprefix("Value error, ")
    return (f"{where}: " if where else "") + message + more
