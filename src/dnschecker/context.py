"""Per-run and per-domain state handed to every check."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

from .config import Settings
from .dns import DNS
from .http import Http
from .models import CheckResult, DomainReport, new_check


@dataclass
class RunState:
    """Shared across all domains in one run."""

    settings: Settings
    dns: DNS
    http: Http
    # Network capabilities, probed once: {"udp": ok|blocked|intercepted, "tcp": ..., "ipv6": ...}
    network: dict[str, str] | None = None
    network_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    resolver_note: str = ""
    dnssec_source: str = ""  # where raw DNSSEC data comes from: resolver | doh
    asn: dict[str, Any] = field(default_factory=dict)  # ip -> (asn, prefix, cc) cache
    asn_names: dict[str, str] = field(default_factory=dict)
    rdap_ip: dict[str, Any] = field(default_factory=dict)
    registered: dict[str, Any] = field(default_factory=dict)  # registrable domain -> registered? cache
    whois: Any = None
    propagation_health: dict[str, tuple[bool, str]] | None = None
    propagation_lock: asyncio.Lock = field(default_factory=asyncio.Lock)


@dataclass
class Ctx:
    run: RunState
    domain: str
    report: DomainReport
    # Shared per-domain facts filled in by earlier checks.
    facts: dict[str, Any] = field(default_factory=dict)

    @property
    def settings(self) -> Settings:
        return self.run.settings

    @property
    def dns(self) -> DNS:
        return self.run.dns

    @property
    def http(self) -> Http:
        return self.run.http

    @property
    def direct(self) -> bool:
        """Direct queries to authoritative servers are possible and allowed."""
        if self.settings.direct == "off":
            return False
        if self.settings.direct == "on":
            return True
        net = self.run.network or {}
        return net.get("udp") == "ok"

    @property
    def tcp(self) -> bool:
        if self.settings.direct == "on":
            return True
        return self.direct and (self.run.network or {}).get("tcp") == "ok"

    @property
    def ipv6(self) -> bool:
        if self.settings.ipv6 == "off":
            return False
        if self.settings.ipv6 == "on":
            return True
        return self.direct and (self.run.network or {}).get("ipv6") == "ok"

    @property
    def active(self) -> bool:
        """Direct queries to the domain's own servers are allowed (not --passive)."""
        return self.direct and not self.settings.passive

    def direct_unavailable_reason(self) -> str:
        if self.settings.passive:
            return "--passive"
        if self.settings.direct == "off":
            return "--no-direct"
        net = self.run.network or {}
        if net.get("udp") == "intercepted":
            return "this network intercepts DNS on port 53"
        return "outbound DNS (port 53) is blocked from this host"

    def check(self, name: str) -> CheckResult:
        c = self.report.checks.get(name)
        if c is None:
            c = new_check(name)
            self.report.checks[name] = c
        return c

    def data(self, name: str) -> dict[str, Any]:
        c = self.report.checks.get(name)
        return c.data if c else {}
