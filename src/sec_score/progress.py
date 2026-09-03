"""Assessment progress events for CLI and streaming API clients."""

from __future__ import annotations

import sys
from dataclasses import asdict, dataclass
from typing import Callable, Optional

ProgressCallback = Callable[["ProgressEvent"], None]


@dataclass(frozen=True)
class ProgressEvent:
    phase: str
    message: str
    current: int = 0
    total: int = 0

    @property
    def percent(self) -> float | None:
        if self.total <= 0:
            return None
        return min(100.0, max(0.0, (self.current / self.total) * 100.0))

    def to_dict(self) -> dict[str, object]:
        payload = asdict(self)
        if self.percent is not None:
            payload["percent"] = round(self.percent, 1)
        return payload


def emit_progress(
    callback: ProgressCallback | None,
    phase: str,
    message: str,
    *,
    current: int = 0,
    total: int = 0,
) -> None:
    if callback is None:
        return
    callback(ProgressEvent(phase=phase, message=message, current=current, total=total))


class CliProgressBar:
    """Simple stderr progress bar for terminal runs."""

    def __init__(self, width: int = 36) -> None:
        self.width = width
        self._last_line = ""

    def __call__(self, event: ProgressEvent) -> None:
        if event.total > 0:
            pct = event.percent or 0.0
            filled = int(self.width * (pct / 100.0))
            bar = "█" * filled + "░" * (self.width - filled)
            line = f"{event.message} [{bar}] {event.current}/{event.total} ({pct:.0f}%)"
        else:
            line = f"{event.message}…"
        self._last_line = line
        print(f"\r{line}", end="", file=sys.stderr, flush=True)

    def finish(self, message: str = "Done.") -> None:
        if self._last_line:
            print(file=sys.stderr)
        print(message, file=sys.stderr)
