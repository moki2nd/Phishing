"""
Subdomain brute force module (part B, active discovery).

CT logs only show subdomains that had a public certificate. This module
also tries common names (dev, staging, vpn...) directly in the DNS.
It first detects wildcard DNS (*.domain resolving everything), otherwise
every guess would look like a real subdomain.
"""

import secrets

from dns_checker import query
from utils import run_parallel

WORDLIST = [
    "www", "mail", "webmail", "smtp", "pop", "imap", "mx", "ftp", "sftp",
    "vpn", "remote", "rdp", "citrix", "owa", "exchange", "autodiscover",
    "admin", "administrator", "portal", "intranet", "extranet", "login",
    "sso", "auth", "id", "accounts", "secure", "my", "app", "apps", "api",
    "dev", "development", "test", "testing", "qa", "uat", "stage", "staging",
    "preprod", "prod", "demo", "beta", "alpha", "sandbox", "old", "new",
    "legacy", "backup", "bak", "archive", "temp", "tmp", "blog", "shop",
    "store", "cdn", "static", "assets", "media", "img", "images", "files",
    "docs", "wiki", "help", "support", "status", "monitor", "grafana",
    "kibana", "jenkins", "git", "gitlab", "jira", "confluence", "ci",
    "db", "mysql", "sql", "ns1", "ns2", "dns", "cloud", "m", "mobile",
    "crm", "erp", "hr", "payroll", "billing", "pay", "payments", "partner",
    "partners", "b2b", "office", "web", "server", "host", "gateway", "proxy",
    "firewall", "mdm", "moodle", "elearning", "helpdesk", "ticket", "news",
]


def detect_wildcard(registrable):
    """
    Check whether random, surely non-existent subdomains resolve. If they
    do, the domain has wildcard DNS. Three random names are tested because
    a wildcard behind a load balancer may return different IPs each time;
    the wildcard CNAME target is also recorded.

    Args:
        registrable (str): legitimate registrable domain.

    Returns:
        tuple: (set of wildcard IP addresses, wildcard CNAME target or None)
    """
    ips, cname = set(), None
    for _ in range(3):
        name = f"wc-{secrets.token_hex(8)}.{registrable}"
        status, records, _ = query(name, "A")
        if status == "ok":
            ips.update(records)
        status_c, cnames, _ = query(name, "CNAME")
        if status_c == "ok" and cnames:
            cname = cnames[0]
    return ips, cname


def bruteforce(registrable, workers=30):
    """
    Try every word of the wordlist as subdomain and keep the ones that
    resolve, ignoring the answers produced by the wildcard.

    Args:
        registrable (str): legitimate registrable domain.
        workers (int): parallel threads.

    Returns:
        dict: {"found": [hostnames], "wildcard_ips": [ips]}
    """
    wildcard_ips, wildcard_cname = detect_wildcard(registrable)
    candidates = [f"{word}.{registrable}" for word in WORDLIST]

    def probe(host):
        """
        Resolve one candidate subdomain.

        Args:
            host (str): candidate subdomain.

        Returns:
            bool: True if it exists and is not just the wildcard answering.
        """
        status_c, cname, _ = query(host, "CNAME")
        if wildcard_cname and status_c == "ok" and cname == [wildcard_cname]:
            return False
        status, records, _ = query(host, "A")
        if status == "ok":
            return not (set(records) & wildcard_ips)
        return status_c == "ok" and bool(cname) and wildcard_cname is None

    results = run_parallel(probe, candidates, workers)
    found = sorted(h for h, ok in results.items() if ok is True)
    wildcard = sorted(wildcard_ips) + ([wildcard_cname] if wildcard_cname else [])
    return {"found": found, "wildcard_ips": wildcard}
