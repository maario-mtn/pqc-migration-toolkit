"""Data model shared by the scanners, the rules and the reports."""

from dataclasses import dataclass
from enum import StrEnum


class Usage(StrEnum):
    """What an algorithm is being used for."""

    KEY_ESTABLISHMENT = "key-establishment"
    ENCRYPTION = "encryption"
    SIGNATURE = "signature"
    HASH = "hash"
    UNKNOWN = "unknown"


class Threat(StrEnum):
    """Which kind of attack makes the algorithm a problem."""

    QUANTUM = "quantum"
    CLASSICAL = "classical"


class Priority(StrEnum):
    """How soon a finding should be addressed."""

    HIGH = "high"
    MEDIUM = "medium"
    REVIEW = "review"  # The usage is unknown, so a person has to decide.
    NOTICE = "notice"  # Classical weakness, reported apart from quantum risk.


@dataclass(frozen=True, slots=True)
class CodeLocation:
    path: str
    line: int

    def __str__(self) -> str:
        return f"{self.path}:{self.line}"


@dataclass(frozen=True, slots=True)
class EndpointLocation:
    host: str
    port: int

    def __str__(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass(frozen=True, slots=True)
class Assessment:
    """The verdict of the rules on one use of an algorithm."""

    threat: Threat
    priority: Priority
    reason: str
    recommendation: str


@dataclass(frozen=True, slots=True)
class Finding:
    """One use of a vulnerable algorithm, and where it was seen."""

    algorithm: str
    usage: Usage
    location: CodeLocation | EndpointLocation
    evidence: str
    assessment: Assessment
