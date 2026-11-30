"""Console report (rich)."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..models import CHECK_ORDER, DomainReport, Status
from . import summary

STYLE = {
    Status.PASS: "green",
    Status.INFO: "cyan",
    Status.WARN: "yellow",
    Status.FAIL: "bold red",
    Status.ERROR: "magenta",
    Status.SKIP: "dim",
}

# INFO findings worth showing without -v.
_KEY_INFO = {
    "zone", "direct_skipped", "wildcard", "compact_denial", "minimal_nsec", "nsec_walkable", "nsec_enumerated",
    "insecure_parent", "single_provider", "parent_also_child", "cds_delete", "cds_bootstrap", "hidden_primary",
    "mname_internal", "identity_disclosed", "verification_txt", "ct_unavailable", "truncated", "a_varies",
    "aaaa_varies", "nsec3_opt_out", "rdap_unavailable", "not_registrable", "no_mx", "dnskey_large", "any_full",
    "serials_per_provider", "apex_differs_a", "apex_differs_aaaa", "inherited", "ipv6_skipped", "partial_locks",
}


def badge(s: Status, short: bool = False) -> Text:
    text = ("ERR" if s == Status.ERROR else s.value) if short else s.value
    return Text(text, style=STYLE[s])


def domain_panel(rep: DomainReport, verbose: bool = False) -> Panel:
    t = Table(show_header=True, header_style="bold", expand=True, box=None, padding=(0, 1))
    t.add_column("Check", no_wrap=True, width=12)
    t.add_column("Status", no_wrap=True, width=6)
    t.add_column("Details", ratio=1)
    for c in rep.ordered_checks():
        body = Text()
        key = summary.line(rep, c.name)
        if key:
            body.append(key, style="dim")
        shown = [f for f in c.findings if verbose or f.status != Status.PASS]
        if not verbose:
            shown = [f for f in shown if f.status != Status.INFO or f.id.split(".", 1)[1] in _KEY_INFO]
        for f in shown:
            if body:
                body.append("\n")
            body.append(f"{f.status.value:<5} ", style=STYLE[f.status])
            body.append(f.message)
            if verbose and f.detail:
                body.append(f"\n      {f.detail}", style="dim")
        if c.confidence != "high" and c.status != Status.SKIP:
            body.append(f"\n      confidence: {c.confidence}", style="dim")
        t.add_row(c.title, badge(c.status), body)
    counts = rep.counts()
    title = Text()
    title.append(rep.domain, style="bold")
    title.append("  ")
    title.append(rep.overall_status.value, style=STYLE[rep.overall_status])
    dnssec = (rep.checks.get("dnssec").data.get("status") if "dnssec" in rep.checks else None) or "?"
    sub = (f"zone: {rep.zone or rep.domain} · DNSSEC: {dnssec} · FAIL {counts['FAIL']} · WARN {counts['WARN']} · "
           f"ERROR {counts['ERROR']} · confidence: {rep.confidence}")
    content = t
    if rep.notes:
        from rich.console import Group

        content = Group(t, Text("\n".join(rep.notes), style="dim italic"))
    return Panel(content, title=title, subtitle=sub, title_align="left", subtitle_align="left",
                 border_style=STYLE[rep.overall_status].replace("bold ", ""))


def summary_table(reports: list[DomainReport]) -> Table:
    cols = ["delegation", "nameservers", "servers", "dnssec", "records", "caa", "mail", "takeover", "propagation"]
    from rich import box

    t = Table(title="Summary", header_style="bold", box=box.SIMPLE_HEAD, pad_edge=False, padding=(0, 1),
              collapse_padding=True)
    t.add_column("Domain", overflow="fold", min_width=10, ratio=1)
    t.add_column("All", no_wrap=True, width=5)
    t.add_column("F/W", justify="right", no_wrap=True)
    short = {"delegation": "Dlg", "nameservers": "NS", "servers": "Srv", "dnssec": "DSEC", "records": "Recs",
             "caa": "CAA", "mail": "Mail", "takeover": "Tkov", "propagation": "Prop"}
    for c in cols:
        t.add_column(short.get(c, dict(CHECK_ORDER)[c]), no_wrap=True, width=4)
    for rep in reports:
        counts = rep.counts()
        row = [rep.domain, badge(rep.overall_status), f"{counts['FAIL']}/{counts['WARN']}"]
        for c in cols:
            row.append(badge(rep.checks[c].status, short=True) if c in rep.checks else Text("-", style="dim"))
        t.add_row(*row)
    return t


def render(console: Console, reports: list[DomainReport], verbose: bool = False, quiet: bool = False) -> None:
    if not quiet:
        for rep in reports:
            console.print(domain_panel(rep, verbose))
    if len(reports) > 1 or quiet:
        console.print(summary_table(reports))
