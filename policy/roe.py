from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse


@dataclass(frozen=True)
class RoEManifest:
    engagement_id: str
    allowed_hosts: tuple[str, ...]
    allowed_path_prefixes: tuple[str, ...] = ("/",)
    denied_path_prefixes: tuple[str, ...] = ("/logout", "/delete", "/admin/reset")
    max_rps: float = 2.0
    allow_active_probes: bool = False
    require_approval_for_authz: bool = True
    hmac_key_id: str = "local-dev"
    signature: str = ""

    def payload_bytes(self) -> bytes:
        data = {
            "engagement_id": self.engagement_id,
            "allowed_hosts": list(self.allowed_hosts),
            "allowed_path_prefixes": list(self.allowed_path_prefixes),
            "denied_path_prefixes": list(self.denied_path_prefixes),
            "max_rps": self.max_rps,
            "allow_active_probes": self.allow_active_probes,
            "require_approval_for_authz": self.require_approval_for_authz,
            "hmac_key_id": self.hmac_key_id,
        }
        return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sign(self, secret: str) -> str:
        return hmac.new(secret.encode("utf-8"), self.payload_bytes(), hashlib.sha256).hexdigest()

    def verify_signature(self, secret: str) -> bool:
        if not self.signature:
            return False
        expected = self.sign(secret)
        return hmac.compare_digest(self.signature, expected)


class ScopeViolationError(PermissionError):
    """Raised when a target URL or action violates the signed RoE manifest."""


class RoEGuard:
    def __init__(self, manifest: RoEManifest, secret: str | None = None, require_sig: bool = False):
        self.manifest = manifest
        if require_sig:
            if not secret or not manifest.verify_signature(secret):
                raise ScopeViolationError("Invalid or missing RoE HMAC signature.")
        self._last_request_ts = 0.0
        self._approved_tokens: set[str] = field(default_factory=set) if False else set()

    def approve(self, action_id: str) -> None:
        self._approved_tokens.add(action_id)

    def check_url(self, url: str, *, active_probe: bool = False, action_id: str | None = None) -> None:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"

        allowed_hosts = {h.lower() for h in self.manifest.allowed_hosts}
        if host not in allowed_hosts:
            raise ScopeViolationError(f"Host '{host}' is outside RoE allowlist.")

        if any(path.startswith(p) for p in self.manifest.denied_path_prefixes):
            raise ScopeViolationError(f"Path '{path}' matches RoE denylist.")

        if not any(path.startswith(p) for p in self.manifest.allowed_path_prefixes):
            raise ScopeViolationError(f"Path '{path}' is outside RoE allowed prefixes.")

        if active_probe and not self.manifest.allow_active_probes:
            raise ScopeViolationError("Active probes are disabled by RoE manifest.")

        if self.manifest.require_approval_for_authz and action_id and action_id not in self._approved_tokens:
            raise ScopeViolationError(f"Operator approval required for action '{action_id}'.")

    def pace(self) -> None:
        if self.manifest.max_rps <= 0:
            return
        min_interval = 1.0 / self.manifest.max_rps
        now = time.monotonic()
        elapsed = now - self._last_request_ts
        if elapsed < min_interval:
            time.sleep(min_interval - elapsed)
        self._last_request_ts = time.monotonic()
