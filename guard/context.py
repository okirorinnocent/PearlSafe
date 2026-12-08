"""Shared state passed to every check."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ScanContext:
    host: str
    https_port: int = 443
    http_port: int = 80
    ips: list = field(default_factory=list)
    authorized: bool = False       # written client permission recorded -> active checks allowed
    lab: bool = False              # scanning your own lab machine (localhost / private IP)
    online: bool = True            # allow calls to OSV / NVD for vulnerability lookups
    timeout: float = 8.0
    ip_override: Optional[str] = None   # scan this origin IP for ports (when site is behind a CDN)
    session: object = None
    homepage: Optional[dict] = None
    has_login: bool = False
    tech: dict = field(default_factory=dict)
    components: list = field(default_factory=list)   # [{"name","version","kind"}]
    passed: list = field(default_factory=list)

    @property
    def base_https(self) -> str:
        return f"https://{self.host}" + ("" if self.https_port == 443 else f":{self.https_port}")

    @property
    def base_http(self) -> str:
        return f"http://{self.host}" + ("" if self.http_port == 80 else f":{self.http_port}")
