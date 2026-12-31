from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.request import Request, urlopen

from core.proof.bundle import ProofBundleWriter
from policy.roe import RoEGuard


Fetcher = Callable[[str, str, dict[str, str], float], tuple[int, dict[str, str], str]]


def default_http_fetcher(url: str, method: str, headers: dict[str, str], timeout: float) -> tuple[int, dict[str, str], str]:
    req = Request(url=url, method=method.upper(), headers=headers)
    with urlopen(req, timeout=timeout) as resp:  # nosec B310 - gated by RoEGuard prior to call
        body = resp.read(4096).decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        return int(resp.status), resp_headers, body


@dataclass
class WorkerContext:
    engagement_id: str
    guard: RoEGuard
    proof_writer: ProofBundleWriter
    timeout_s: float = 8.0
    fetcher: Fetcher = default_http_fetcher
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class WorkerResult:
    worker_name: str
    target: str
    ok: bool
    status_code: int = 0
    findings: list[dict[str, Any]] = field(default_factory=list)
    error: str = ""


class BaseWorker(ABC):
    name: str = "base"
    requires_approval: bool = False
    active_probe: bool = False

    @abstractmethod
    def run(self, task_id: str, target: str, ctx: WorkerContext) -> WorkerResult:
        raise NotImplementedError
