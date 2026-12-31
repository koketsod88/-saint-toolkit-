from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from pathlib import Path

from core.graph.scheduler import IntentScheduler, IntentTask
from core.workers.base import BaseWorker, WorkerContext, WorkerResult


class SovereignWorkerRunner:
    """Executes scheduled intent tasks against registered Sovereign workers with timeouts."""

    def __init__(self, workers: dict[str, BaseWorker], ctx: WorkerContext):
        self.workers = dict(workers)
        self.ctx = ctx
        self.results: list[WorkerResult] = []

    def drain(self, scheduler: IntentScheduler, *, allow_unapproved: bool = False) -> list[WorkerResult]:
        while True:
            task = scheduler.next_pending(allow_unapproved=allow_unapproved)
            if task is None:
                break
            res = self._run_task(task)
            self.results.append(res)
        return list(self.results)

    def _run_task(self, task: IntentTask) -> WorkerResult:
        worker = self.workers.get(task.kind)
        if worker is None:
            task.status = "failed"
            task.result_summary = f"unknown worker: {task.kind}"
            return WorkerResult(worker_name=task.kind, target=task.target, ok=False, error=task.result_summary)

        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                fut = pool.submit(worker.run, task.task_id, task.target, self.ctx)
                res = fut.result(timeout=self.ctx.timeout_s)
            task.status = "completed" if res.ok else "failed"
            task.result_summary = f"status={res.status_code} findings={len(res.findings)}"
            return res
        except FuturesTimeoutError:
            task.status = "failed"
            task.result_summary = f"timeout after {self.ctx.timeout_s}s"
            return WorkerResult(worker_name=worker.name, target=task.target, ok=False, error=task.result_summary)
        except Exception as exc:
            task.status = "failed"
            task.result_summary = f"error: {exc}"
            return WorkerResult(worker_name=worker.name, target=task.target, ok=False, error=str(exc))

    def finalize_manifest(self) -> Path:
        return self.ctx.proof_writer.write_manifest(self.ctx.engagement_id)
