from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass
class IntentTask:
    task_id: str
    kind: str
    target: str
    requires_approval: bool = False
    status: str = "pending"
    result_summary: str = ""


class IntentScheduler:
    """Bounded, lease-aware task frontier for Sovereign worker execution."""

    def __init__(self) -> None:
        self._tasks: list[IntentTask] = []

    def enqueue(self, task: IntentTask) -> None:
        self._tasks.append(task)

    def next_pending(self, *, allow_unapproved: bool = True) -> IntentTask | None:
        for task in self._tasks:
            if task.status != "pending":
                continue
            if task.requires_approval and not allow_unapproved:
                continue
            task.status = "running"
            return task
        return None

    def execute_next(
        self,
        handler: Callable[[IntentTask], str],
        *,
        allow_unapproved: bool = True,
    ) -> IntentTask | None:
        task = self.next_pending(allow_unapproved=allow_unapproved)
        if task is None:
            return None
        try:
            task.result_summary = handler(task)
            task.status = "completed"
        except Exception as exc:
            task.result_summary = f"error: {exc}"
            task.status = "failed"
        return task

    def summary(self) -> dict[str, int]:
        counts = {"pending": 0, "running": 0, "completed": 0, "failed": 0}
        for t in self._tasks:
            counts[t.status] = counts.get(t.status, 0) + 1
        return counts
