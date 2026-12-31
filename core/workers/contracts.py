from __future__ import annotations

from urllib.parse import urlparse

from core.workers.base import BaseWorker, WorkerContext, WorkerResult

_REQUIRED_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
)


def _format_raw_request(method: str, url: str, headers: dict[str, str]) -> str:
    parsed = urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    host = parsed.netloc or "localhost"
    lines = [f"{method.upper()} {path} HTTP/1.1", f"Host: {host}"]
    for k, v in headers.items():
        lines.append(f"{k}: {v}")
    return "\r\n".join(lines) + "\r\n\r\n"


def _format_raw_response(status: int, headers: dict[str, str], body: str) -> str:
    lines = [f"HTTP/1.1 {status}"]
    for k, v in headers.items():
        lines.append(f"{k}: {v}")
    return "\r\n".join(lines) + "\r\n\r\n" + body[:1024]


class HeadersTlsWorker(BaseWorker):
    name = "headers_tls"
    requires_approval = False
    active_probe = False

    def run(self, task_id: str, target: str, ctx: WorkerContext) -> WorkerResult:
        ctx.guard.check_url(target, active_probe=self.active_probe)
        ctx.guard.pace()

        req_headers = {"User-Agent": "SAINT-Sovereign/1.0", "Accept": "text/html,application/json"}
        status, resp_headers, body = ctx.fetcher(target, "GET", req_headers, ctx.timeout_s)

        ctx.proof_writer.record_exchange(
            finding_id=task_id,
            endpoint=target,
            method="GET",
            status_code=status,
            request_raw=_format_raw_request("GET", target, req_headers),
            response_raw=_format_raw_response(status, resp_headers, body),
        )

        missing = [h for h in _REQUIRED_HEADERS if h not in resp_headers]
        findings = []
        if missing:
            findings.append(
                {
                    "title": "Missing HTTP Security Headers",
                    "endpoint": target,
                    "status": "Verified",
                    "severity": "Low",
                    "cwe": "CWE-693",
                    "evidence": f"missing={','.join(missing)} http={status}",
                }
            )
        return WorkerResult(worker_name=self.name, target=target, ok=True, status_code=status, findings=findings)


class ApiGraphqlWorker(BaseWorker):
    name = "api_graphql"
    requires_approval = False
    active_probe = False

    def run(self, task_id: str, target: str, ctx: WorkerContext) -> WorkerResult:
        ctx.guard.check_url(target, active_probe=self.active_probe)
        ctx.guard.pace()

        req_headers = {"User-Agent": "SAINT-Sovereign/1.0", "Accept": "application/json"}
        status, resp_headers, body = ctx.fetcher(target, "GET", req_headers, ctx.timeout_s)

        ctx.proof_writer.record_exchange(
            finding_id=task_id,
            endpoint=target,
            method="GET",
            status_code=status,
            request_raw=_format_raw_request("GET", target, req_headers),
            response_raw=_format_raw_response(status, resp_headers, body),
        )

        findings = []
        lowered = body.lower()
        if "__schema" in lowered or " introspection" in lowered.replace("__", " "):
            findings.append(
                {
                    "title": "GraphQL Introspection Enabled",
                    "endpoint": target,
                    "status": "Verified",
                    "severity": "Medium",
                    "cwe": "CWE-200",
                    "evidence": f"schema_marker_observed http={status}",
                }
            )
        return WorkerResult(worker_name=self.name, target=target, ok=True, status_code=status, findings=findings)


class AuthzDiffWorker(BaseWorker):
    name = "authz_diff"
    requires_approval = True
    active_probe = True

    def run(self, task_id: str, target: str, ctx: WorkerContext) -> WorkerResult:
        ctx.guard.check_url(target, active_probe=self.active_probe, action_id=task_id)
        ctx.guard.pace()

        base_headers = {"User-Agent": "SAINT-Sovereign/1.0"}
        alt_headers = {"User-Agent": "SAINT-Sovereign/1.0", "X-Auth-Context": "secondary"}

        s1, h1, b1 = ctx.fetcher(target, "GET", base_headers, ctx.timeout_s)
        ctx.guard.pace()
        s2, h2, b2 = ctx.fetcher(target, "GET", alt_headers, ctx.timeout_s)

        ctx.proof_writer.record_exchange(
            finding_id=f"{task_id}-BASE",
            endpoint=target,
            method="GET",
            status_code=s1,
            request_raw=_format_raw_request("GET", target, base_headers),
            response_raw=_format_raw_response(s1, h1, b1),
        )
        ctx.proof_writer.record_exchange(
            finding_id=f"{task_id}-ALT",
            endpoint=target,
            method="GET",
            status_code=s2,
            request_raw=_format_raw_request("GET", target, alt_headers),
            response_raw=_format_raw_response(s2, h2, b2),
        )

        findings = []
        if s1 == 200 and s2 == 200 and b1 == b2 and b1:
            findings.append(
                {
                    "title": "Potential Authorization Differential Parity",
                    "endpoint": target,
                    "status": "Hypothesis",
                    "severity": "Medium",
                    "cwe": "CWE-862",
                    "evidence": f"parity_200_len={len(b1)}",
                }
            )
        return WorkerResult(worker_name=self.name, target=target, ok=True, status_code=s2, findings=findings)
