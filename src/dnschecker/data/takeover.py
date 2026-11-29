"""Hosting services where a dangling DNS record can be claimed by someone
else (subdomain takeover).

Compiled from the public community research on takeover-prone services.
Each entry: service name, CNAME target suffixes, how a dangling record shows
(``nxdomain``: the target name no longer exists; ``http``: the target still
resolves but the service answers with an "unclaimed" page), the HTTP body
fingerprint, and the status: ``vulnerable`` (claiming has been demonstrated)
or ``edge`` (possible only in some configurations; confirm by hand).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Service:
    name: str
    suffixes: tuple[str, ...]
    nxdomain: bool  # a dangling CNAME to this service means the name can be claimed
    fingerprint: str = ""  # text in the HTTP body of an unclaimed resource
    status: str = "vulnerable"  # vulnerable | edge
    regex: str = ""  # alternative to suffixes


SERVICES: tuple[Service, ...] = (
    Service("AWS S3", (), False, "NoSuchBucket", regex=r"(^|\.)s3([.-][a-z0-9-]+)*\.amazonaws\.com$"),
    Service("AWS Elastic Beanstalk", (".elasticbeanstalk.com",), True),
    Service("Azure", (".cloudapp.net", ".cloudapp.azure.com", ".azurewebsites.net", ".blob.core.windows.net",
                      ".azure-api.net", ".azurehdinsight.net", ".azureedge.net", ".azurecontainer.io",
                      ".database.windows.net", ".azuredatalakestore.net", ".search.windows.net", ".azurecr.io",
                      ".redis.cache.windows.net", ".servicebus.windows.net", ".visualstudio.com",
                      ".trafficmanager.net", ".azurestaticapps.net", ".azurefd.net"), True),
    Service("GitHub Pages", (".github.io",), False, "There isn't a GitHub Pages site here", "edge"),
    Service("Heroku", (".herokuapp.com", ".herokudns.com", ".herokussl.com"), False, "no-such-app.html", "edge"),
    Service("Shopify", (".myshopify.com",), False, "Sorry, this shop is currently unavailable", "edge"),
    Service("Fastly", (".fastly.net",), False, "Fastly error: unknown domain", "edge"),
    Service("Pantheon", (".pantheonsite.io",), False, "The gods are wise, but do not know of the site which you seek"),
    Service("Tumblr", ("domains.tumblr.com",), False, "Whatever you were looking for doesn't currently exist at this "
            "address", "edge"),
    Service("WordPress.com", (".wordpress.com",), False, "Do you want to register"),
    Service("Ghost", (".ghost.io",), False, "Failed to resolve DNS path for this host"),
    Service("Surge.sh", (".surge.sh",), False, "project not found"),
    Service("Bitbucket", (".bitbucket.io",), False, "Repository not found"),
    Service("Help Scout", (".helpscoutdocs.com",), False, "No settings were found for this company"),
    Service("Helpjuice", (".helpjuice.com",), False, "We could not find what you're looking for"),
    Service("ReadMe", (".readme.io",), False, "Project doesnt exist... yet!"),
    Service("Agile CRM", (".agilecrm.com",), False, "Sorry, this page is no longer available"),
    Service("Kinsta", (".kinsta.cloud",), False, "No Site For Domain"),
    Service("LaunchRock", (".launchrock.com",), False, "It looks like you may have taken a wrong turn somewhere"),
    Service("Ngrok", (".ngrok.io", ".ngrok.app"), False, "not found"),
    Service("Pingdom", ("stats.pingdom.com",), False, "Sorry, couldn't find the status page"),
    Service("Strikingly", (".strikinglydns.com", ".s.strikinglydns.com"), False, "PAGE NOT FOUND"),
    Service("UptimeRobot", ("stats.uptimerobot.com",), False, "page not found"),
    Service("Uberflip", (".uberflip.com",), False, "The URL you've accessed does not provide a hub"),
    Service("Worksites", (".worksites.net",), False, "Hello! Sorry, but the website you"),
    Service("Cargo Collective", (".cargocollective.com",), False, "404 Not Found"),
    Service("Canny", (".canny.io",), False, "There is no such company"),
    Service("Gemfury", (".furyns.com",), False, "This page could not be found"),
    Service("Hatena Blog", (".hatenablog.com",), False, "404 Blog is not found"),
    Service("JetBrains YouTrack", (".myjetbrains.com",), False, "is not a registered InCloud YouTrack"),
    Service("SmugMug", ("domains.smugmug.com",), True),
    Service("Campaign Monitor", (".createsend.com",), False, "Trying to access your account?"),
    Service("Anima", (".animaapp.io",), False, "The page you were looking for does not exist"),
    Service("Netlify", (".netlify.app", ".netlify.com"), False, "Not Found - Request ID", "edge"),
    Service("Webflow", (".proxy.webflow.com", ".proxy-ssl.webflow.com"), False,
            "The page you are looking for doesn't exist or has been moved", "edge"),
    Service("Fly.io", (".fly.dev",), False, "404 Not Found", "edge"),
    Service("Unbounce", (".unbouncepages.com",), False, "The requested URL was not found on this server", "edge"),
    Service("Tilda", (".tilda.ws",), False, "Please renew your subscription", "edge"),
    Service("Discourse", (".trydiscourse.com",), True, "", "edge"),
    Service("Intercom", (".custom.intercom.help",), False, "This page is reserved for artistic dogs", "edge"),
    Service("Short.io", (".short.io",), False, "Link does not exist"),
    Service("Wix", (".wixdns.net",), False, "", "edge"),
    Service("Vercel", (".vercel.app", ".now.sh"), False, "The deployment could not be found", "edge"),
    Service("Render", (".onrender.com",), True, "", "edge"),
    Service("Google Cloud Storage", ("c.storage.googleapis.com",), False, "NoSuchBucket", "edge"),
    Service("Zendesk", (".zendesk.com",), False, "Help Center Closed", "edge"),
    Service("Freshdesk", (".freshdesk.com",), False, "There is no helpdesk here!", "edge"),
    Service("Airee.ru", (".airee.ru",), False, "Ошибка 402"),
)

# DNS hosting providers where anyone can create a zone for any name on the
# same nameservers: a delegation to them that no longer exists there can be
# claimed by creating the zone.
DNS_PROVIDERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("AWS Route 53", (".awsdns-",)),
    ("Azure DNS", (".azure-dns.com", ".azure-dns.net", ".azure-dns.org", ".azure-dns.info")),
    ("Google Cloud DNS", (".googledomains.com",)),
    ("DigitalOcean", (".digitalocean.com",)),
    ("Linode", (".linode.com",)),
    ("Vultr", (".vultr.com",)),
    ("Hetzner", (".hetzner.com", ".hetzner.de", ".your-server.de")),
    ("DNSimple", (".dnsimple.com", ".dnsimple-edge.net", ".dnsimple-edge.org")),
    ("NS1", (".nsone.net",)),
    ("Gandi", (".gandi.net",)),
    ("DNS Made Easy", (".dnsmadeeasy.com",)),
    ("Hurricane Electric", (".he.net",)),
    ("Bizland", (".bizland.com",)),
    ("Domain.com", (".domain.com",)),
    ("Name.com", (".name.com",)),
    ("Yahoo Small Business", (".yahoo.com",)),
    ("Dyn", (".dynect.net",)),
    ("Cloudflare", (".ns.cloudflare.com",)),
)


def match_service(target: str) -> Service | None:
    t = target.lower().rstrip(".")
    import re

    for s in SERVICES:
        if s.regex and re.search(s.regex, t):
            return s
        for suf in s.suffixes:
            if suf.startswith(".") and t.endswith(suf):
                return s
            if not suf.startswith(".") and (t == suf or t.endswith("." + suf)):
                return s
    return None


def match_dns_provider(ns_host: str) -> str:
    h = "." + ns_host.lower().rstrip(".")
    for name, pats in DNS_PROVIDERS:
        if any(p in h for p in pats):
            return name
    return ""
