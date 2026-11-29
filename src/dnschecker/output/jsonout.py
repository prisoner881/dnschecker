"""JSON: everything, including per-check data."""

from __future__ import annotations

import datetime as dt
import json
from typing import TextIO

from .. import BANNER
from ..config import Settings
from ..models import DomainReport


def document(reports: list[DomainReport], settings: Settings | None = None, network: dict | None = None,
             dnssec_source: str = "") -> dict:
    doc = {
        "tool": BANNER,
        "generated_utc": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "domains": [r.to_dict() for r in reports],
    }
    if settings is not None:
        doc["settings"] = {
            "dns_mode": settings.dns_mode, "resolvers": settings.resolvers, "direct": settings.direct,
            "passive": settings.passive, "rdap": settings.rdap, "ct": settings.ct, "wordlist": settings.wordlist,
            "nsec_walk": settings.nsec_walk, "max_hostnames": settings.max_hostnames,
            "http_fingerprints": settings.http_fingerprints, "propagation": settings.propagation,
        }
    if network is not None:
        doc["network"] = network
    if dnssec_source:
        doc["dnssec_source"] = dnssec_source
    return doc


def write(fh: TextIO, reports: list[DomainReport], settings: Settings | None = None, network: dict | None = None,
          dnssec_source: str = "") -> None:
    json.dump(document(reports, settings, network, dnssec_source), fh, indent=2, default=str)
    fh.write("\n")
