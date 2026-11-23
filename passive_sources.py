"""
Passive subdomain discovery from public Internet sources (part B).

These sources already collected the information (DNS datasets, web
archives): the target organization is never contacted, unlike the DNS
brute force. Used together with the Certificate Transparency logs
(ct_discovery.py). Every source is optional: if it is down or rate
limited, its error is reported and the others are still used.

Sources (free, no account needed):
  - HackerTarget host search (DNS datasets; ~50 free queries per day)
  - Anubis subdomain database
  - Wayback Machine CDX API (hostnames of archived URLs)
"""

from urllib.parse import urlparse

import requests

from utils import http_get, run_parallel

TIMEOUT = 40


def _get(url, params=None):
    """
    HTTP GET with the project user agent, timeout and retry policy
    (utils.http_get: timeouts and 429/5xx are retried).

    Args:
        url (str): URL.
        params (dict | None): query string parameters.

    Returns:
        requests.Response: the response.

    Raises:
        RuntimeError: on network errors or non-200 status codes.
    """
    try:
        resp = http_get(url, params=params, timeout=TIMEOUT)
    except requests.RequestException as exc:
        raise RuntimeError(f"non raggiungibile ({exc.__class__.__name__})") from exc
    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code}")
    return resp


def query_hackertarget(domain):
    """
    HackerTarget host search: CSV lines "hostname,ip".

    Args:
        domain (str): registrable domain.

    Returns:
        set[str]: hostnames found.

    Raises:
        RuntimeError: if the service fails or the daily limit is reached.
    """
    text = _get("https://api.hackertarget.com/hostsearch/", {"q": domain}).text
    if "API count exceeded" in text or text.startswith("error"):
        raise RuntimeError(text.strip()[:80])
    return {line.split(",", 1)[0].strip().lower()
            for line in text.splitlines() if "," in line}


def query_anubis(domain):
    """
    Anubis subdomain database: JSON list of hostnames.

    Args:
        domain (str): registrable domain.

    Returns:
        set[str]: hostnames found.

    Raises:
        RuntimeError: if the service fails or returns invalid data.
    """
    resp = _get(f"https://anubisdb.com/anubis/subdomains/{domain}")
    try:
        data = resp.json()
    except ValueError as exc:
        raise RuntimeError("risposta non valida") from exc
    if not isinstance(data, list):
        raise RuntimeError("risposta non valida")
    return {str(h).strip().lower() for h in data}


def query_wayback(domain):
    """
    Wayback Machine CDX API: hostnames of the archived URLs of the domain.

    Args:
        domain (str): registrable domain.

    Returns:
        set[str]: hostnames found.

    Raises:
        RuntimeError: if the archive is offline or returns invalid data.
    """
    resp = _get("https://web.archive.org/cdx/search/cdx",
                {"url": f"*.{domain}", "output": "json", "fl": "original",
                 "collapse": "urlkey", "limit": "5000"})
    try:
        rows = resp.json()
    except ValueError as exc:
        raise RuntimeError("archivio non disponibile") from exc
    hosts = set()
    for row in rows[1:] if rows else []:  # first row is the header
        url = row[0] if isinstance(row, list) and row else ""
        try:
            host = urlparse(url if "://" in url else "http://" + url).hostname
        except ValueError:
            continue
        if host:
            hosts.add(host.lower())
    return hosts


SOURCES = {
    "HackerTarget": query_hackertarget,
    "Anubis": query_anubis,
    "Wayback Machine": query_wayback,
}


def collect_subdomains(target):
    """
    Query every passive source in parallel and merge the subdomains of the
    legitimate domain.

    Args:
        target (dict): parsed legitimate domain.

    Returns:
        dict: {"subdomains": {hostname: [source names]},
               "counts": {source: int}, "errors": {source: str}}
    """
    reg = target["registrable"]
    results = run_parallel(lambda name: SOURCES[name](reg), SOURCES.keys(), len(SOURCES))
    subdomains, counts, errors = {}, {}, {}
    for name, value in results.items():
        if isinstance(value, Exception):
            errors[name] = str(value) or value.__class__.__name__
            continue
        valid = {h.lstrip("*.") for h in value
                 if h.lstrip("*.").endswith("." + reg) and h.lstrip("*.") != reg}
        counts[name] = len(valid)
        for host in valid:
            subdomains.setdefault(host, []).append(name)
    return {"subdomains": subdomains, "counts": counts, "errors": errors}
