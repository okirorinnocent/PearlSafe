"""Written-authorization gate.

Passive checks only look at what any visitor can see (one page view, public DNS records,
the TLS certificate). ACTIVE checks (port checks, probing for exposed files, legacy-TLS tests)
only run when an Authorization for that domain is on record.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import date, datetime

from .target import apex_domain


@dataclass
class Authorization:
    client_name: str = ""
    authorized_by: str = ""          # name of the owner/director who signed
    role: str = ""                   # e.g. Headmaster, Manager, Director
    reference: str = ""              # signed form number / email reference / file name
    date: str = ""                   # YYYY-MM-DD the permission was signed
    domains: list = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


def is_valid(auth, host: str):
    """Return (ok, reason)."""
    if auth is None:
        return False, "No written authorization on record."
    for fld in ("client_name", "authorized_by", "reference", "date"):
        if not getattr(auth, fld, "").strip():
            return False, f"Authorization is missing '{fld}'."
    try:
        signed = datetime.strptime(auth.date.strip(), "%Y-%m-%d").date()
    except ValueError:
        return False, "Authorization date must look like 2026-12-07."
    if signed > date.today():
        return False, "Authorization date is in the future."
    if (date.today() - signed).days > 365:
        return False, "Authorization is older than 12 months - get it renewed."
    scope = {d.strip().lower() for d in auth.domains if d.strip()}
    h = host.lower()
    if not any(h == d or h.endswith("." + d) or apex_domain(h) == d for d in scope):
        return False, f"{host} is not listed in the authorized domains."
    return True, "Authorized."
