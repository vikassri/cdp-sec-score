"""Server-sent progress streaming for long-running assessments."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

from sec_score.api.schemas import AssessRequest
from sec_score.api.service import run_security_assessment
from sec_score.api.store import ReportStore
from sec_score.progress import ProgressCallback, ProgressEvent


async def assessment_event_stream(
    request: AssessRequest,
    store: ReportStore,
    *,
    base_url: str = "",
) -> AsyncIterator[str]:
    queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue(maxsize=512)
    loop = asyncio.get_running_loop()

    def on_progress(event: ProgressEvent) -> None:
        loop.call_soon_threadsafe(
            queue.put_nowait,
            {"type": "progress", **event.to_dict()},
        )

    async def worker(on_progress: ProgressCallback) -> None:
        try:
            result = await asyncio.to_thread(
                run_security_assessment,
                request,
                store,
                base_url=base_url,
                on_progress=on_progress,
            )
            await queue.put(
                {
                    "type": "complete",
                    "payload": result.model_dump(mode="json"),
                }
            )
        except ValueError as exc:
            await queue.put({"type": "error", "message": str(exc)})
        except Exception as exc:
            await queue.put({"type": "error", "message": str(exc)})
        finally:
            await queue.put(None)

    task = asyncio.create_task(worker(on_progress))

    while True:
        item = await queue.get()
        if item is None:
            break
        yield f"data: {json.dumps(item)}\n\n"

    await task
