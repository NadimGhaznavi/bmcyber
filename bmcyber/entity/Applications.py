"""Application-owned requests for shared infrastructure."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Endpoint:
    method: str
    path: str


@dataclass(frozen=True)
class Route:
    application: str
    hostname: str
    node_port: int
    public: bool = False


@dataclass(frozen=True)
class JournalRule:
    jail: str
    unit: str
    event: str
    find_time: int
    max_retry: int
    verified: bool


@dataclass(frozen=True)
class Applications:
    routes: tuple[Route, ...] = ()
    rules: tuple[JournalRule, ...] = ()
