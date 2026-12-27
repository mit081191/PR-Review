"""The one shape every finding has, whichever check produced it."""
from typing import Literal

from pydantic import BaseModel, Field


class Finding(BaseModel):
    file: str = Field(min_length=1)
    line: int = Field(ge=1)
    rule: str = Field(pattern=r"^(SEC|STD|ADR)-\d{3}$")
    severity: Literal["critical", "high", "medium", "low"]
    message: str = Field(min_length=1)
    origin: str  # which check found it
    guidance: str = ""  # what the knowledge base says
    sources: list[str] = []  # knowledge base ids behind the guidance

    def comment(self) -> str:
        text = f"**{self.severity.capitalize()} ({self.rule})**: {self.message}"
        if self.guidance:
            text += f"\n\nTeam guidance: {self.guidance}\n\nSources: {', '.join(self.sources)}"
        return text
