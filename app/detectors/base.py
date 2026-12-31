"""
Common interface every detector implements.

Keeping this tiny on purpose: a detector is just something that looks at
one event and, if it finds something, returns a list of Alert objects.
This keeps the engine (engine.py) completely generic -- it doesn't know
or care how many detectors exist or what they look for.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List

from app.models import Alert


class BaseDetector(ABC):
    name: str = "base-detector"
    #: which event_type values this detector should ever be run against.
    #: engine.py uses this as a cheap pre-filter before calling analyze().
    applies_to_event_types: tuple = ()

    def applies_to(self, event: dict) -> bool:
        return event.get("event_type") in self.applies_to_event_types

    @abstractmethod
    def analyze(self, event: dict) -> List[Alert]:
        """Return zero or more Alert objects for this single event."""
        raise NotImplementedError

    @staticmethod
    def snippet(text: str, length: int = 160) -> str:
        """Trim raw evidence so alerts stay readable in the dashboard/API."""
        if text is None:
            return ""
        text = " ".join(str(text).split())
        return text if len(text) <= length else text[: length - 1] + "…"
