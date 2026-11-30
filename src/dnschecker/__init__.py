"""dnschecker: evaluate the DNS configuration and security of a domain."""

__version__ = "0.1.4"
NAME = "dnschecker"
BANNER = f"{NAME} {__version__}"
TAGLINE = "Checks a domain's delegation, nameservers, DNSSEC, records, hostnames and takeover risks."
METHOD = "Recursive and direct DNS queries, RDAP and Certificate Transparency; read-only, nothing is changed."
USER_AGENT = f"dnschecker/{__version__} (DNS security assessment)"
