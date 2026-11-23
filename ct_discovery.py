"""
Certificate Transparency discovery module.

Every public TLS certificate is written in public CT logs. Searching them
reveals:
  - part B: the subdomains of the legitimate domain (even forgotten ones);
  - part A: certificates of OTHER domains containing the brand name or a
    variant (e.g. paypal.com.verify-account.xyz), which cannot be
    generated: see lookalike_subdomains.find_ct_variants().

Sources: crt.sh (main) and CertSpotter (fallback for subdomains).
crt.sh is free but often slow or overloaded, so every request has
retries and the report states when a source was not available.
"""

import time

import requests

import utils
from utils import USER_AGENT, http_get, new_result

CRTSH_URL = "https://crt.sh/"
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"


def query_crtsh(query, timeout=60, retries=None):
    """
    Search crt.sh and return every DNS name found in the certificates.
    "%" is the crt.sh wildcard (e.g. "%.example.com").

    Args:
        query (str): crt.sh search string.
        timeout (int): seconds per attempt.
        retries (int | None): attempts before giving up (crt.sh often
            returns 502); default 1 + utils.RETRIES.

    Returns:
        set[str]: lower-case names, without the "*." wildcard prefix.

    Raises:
        RuntimeError: if crt.sh never answered correctly.
    """
    params = {"q": query, "output": "json", "exclude": "expired"}
    last_error = None
    retries = retries or utils.RETRIES + 1
    for attempt in range(retries):
        try:
            resp = requests.get(CRTSH_URL, params=params, timeout=timeout,
                                headers={"User-Agent": USER_AGENT})
            if resp.status_code == 200:
                names = set()
                for cert in resp.json():
                    for name in cert.get("name_value", "").split("\n"):
                        name = name.strip().lower().lstrip("*.")
                        if name:
                            names.add(name)
                return names
            last_error = f"HTTP {resp.status_code}"
        except (requests.RequestException, ValueError) as exc:
            last_error = exc.__class__.__name__
        if attempt < retries - 1:
            time.sleep(3 * (attempt + 1))
    raise RuntimeError(f"crt.sh non disponibile ({last_error})")


def query_certspotter(domain, max_pages=5):
    """
    Fallback: list the names in certificates issued for a domain and its
    subdomains using the CertSpotter API (free tier, no key, rate limited).

    Args:
        domain (str): registrable domain.
        max_pages (int): maximum result pages to read.

    Returns:
        set[str]: lower-case names.

    Raises:
        RuntimeError: if CertSpotter is not available.
    """
    names, after = set(), None
    for _ in range(max_pages):
        params = {"domain": domain, "include_subdomains": "true",
                  "expand": "dns_names"}
        if after:
            params["after"] = after
        try:
            resp = http_get(CERTSPOTTER_URL, params=params, timeout=30)
        except requests.RequestException as exc:
            raise RuntimeError(f"CertSpotter non disponibile ({exc.__class__.__name__})")
        if resp.status_code != 200:
            if names:
                break
            raise RuntimeError(f"CertSpotter non disponibile (HTTP {resp.status_code})")
        try:
            page = resp.json()
        except ValueError:
            if names:
                break
            raise RuntimeError("CertSpotter: risposta non valida")
        if not isinstance(page, list) or not page:
            break
        for cert in page:
            if not isinstance(cert, dict):
                continue
            for name in cert.get("dns_names", []):
                names.add(name.lower().lstrip("*."))
        after = page[-1].get("id") if isinstance(page[-1], dict) else None
        if after is None:
            break
    return names


def find_subdomains(target):
    """
    Part B: find the subdomains of the legitimate domain in the CT logs.

    Args:
        target (dict): parsed legitimate domain.

    Returns:
        dict: common result; data = {"subdomains": [sorted names],
              "source": "crt.sh"|"certspotter"|None}
    """
    result = new_result("ct_subdomains")
    reg = target["registrable"]
    names, source = set(), None
    try:
        names = query_crtsh(f"%.{reg}")
        source = "crt.sh"
    except RuntimeError as exc:
        result["errors"].append(str(exc))
        try:
            names = query_certspotter(reg)
            source = "certspotter"
        except RuntimeError as exc2:
            result["errors"].append(str(exc2))
    subdomains = sorted(n for n in names if n.endswith("." + reg) and n != reg)
    result["data"] = {"subdomains": subdomains, "source": source}
    return result
