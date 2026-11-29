"""Domain name handling and input loading."""

from __future__ import annotations

import csv
import io
import re
import sys
from pathlib import Path

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_HEADERS = {"domain", "domain name", "domains", "domain_name"}


def normalize(domain: str) -> str:
    """Lower-case, strip scheme/path/port/trailing dot; IDNs to ASCII (punycode)."""
    d = domain.strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)
    d = d.split("/", 1)[0].split("?", 1)[0]
    if "@" in d:  # an email address: keep the domain part
        d = d.rsplit("@", 1)[1]
    if d.count(":") == 1:
        d = d.split(":", 1)[0]
    d = d.strip(".")
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    return d


def is_valid(domain: str) -> bool:
    if not domain or len(domain) > 253 or "." not in domain:
        return False
    labels = domain.split(".")
    if labels[-1].isdigit():
        return False
    return all(_LABEL.match(lbl) for lbl in labels)


_extract = None


def _extractor():
    global _extract
    if _extract is None:
        import tldextract

        # The bundled public suffix list snapshot: no network fetch at runtime.
        _extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
    return _extract


def org_domain(domain: str) -> str:
    """Organizational (registrable) domain, per the public suffix list."""
    ext = _extractor()(domain)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return domain


def parse_list(text: str) -> list[str]:
    """Domains from CSV or plain text: first column, '#' comments, optional
    header row ("Domain" / "Domain Name"), commas or newlines."""
    out: list[str] = []
    reader = csv.reader(io.StringIO(text))
    first = True
    for row in reader:
        if not row:
            continue
        cell = row[0].strip()
        if first:
            first = False
            if cell.lower() in _HEADERS:
                continue
        if not cell or cell.startswith("#"):
            continue
        if len(row) == 1 and " " in cell:  # space-separated on one line
            out.extend(x for x in cell.split() if x)
        else:
            out.append(cell)
    return out


def load_file(path: str) -> list[str]:
    if path == "-":
        return parse_list(sys.stdin.read())
    return parse_list(Path(path).read_text(encoding="utf-8-sig"))


def prepare(raw: list[str]) -> tuple[list[str], list[str]]:
    """Normalize and de-duplicate, keeping order. Returns (valid, rejected)."""
    seen, good, bad = set(), [], []
    for item in raw:
        for part in item.split(","):
            if not part.strip():
                continue
            d = normalize(part)
            if not is_valid(d):
                bad.append(part.strip())
                continue
            if d not in seen:
                seen.add(d)
                good.append(d)
    return good, bad


_HOST_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$", re.IGNORECASE)
_LDH_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$", re.IGNORECASE)


def is_hostname(name: str, allow_underscore: bool = False) -> bool:
    """A syntactically valid host name (RFC 952/1123 LDH labels)."""
    name = name.rstrip(".")
    if not name or len(name) > 253:
        return False
    pat = _HOST_LABEL if allow_underscore else _LDH_LABEL
    return all(pat.match(lbl) for lbl in name.split("."))


def in_domain(name: str, domain: str) -> bool:
    """``name`` is ``domain`` or below it."""
    return name == domain or name.endswith("." + domain)


def parent_of(name: str) -> str:
    return name.split(".", 1)[1] if "." in name else ""
