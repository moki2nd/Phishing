"""
Lookalike subdomains module (part A): finds hostnames that look like the
brand but live UNDER SOMEONE ELSE'S DOMAIN, so they cannot be found by
generating registrable domains:

  1. sites on free hosting platforms whose name is the brand or a
     variant of it (unipd.netlify.app, unipd-login.pages.dev,
     un1pd.github.io): free to create, with a valid HTTPS certificate,
     on a trusted domain;
  2. hostnames found in the Certificate Transparency logs that contain
     the brand or one of its variants (homoglyphs, typos) in their
     subdomain part (unipd.it.verify-account.xyz, xn--unpd-....example.com).

Many platforms answer for ANY name (wildcard DNS): there the site exists
only if the page answers with a success code on its own hostname; a
missing site gives 404 or a redirect to the platform home page. The
behaviour is detected at run time with a random name, so no hard-coded
fingerprint is needed.
"""

import random
import string
from urllib.parse import urlparse

import requests

from ct_discovery import query_crtsh
from dns_checker import exists
from domain_parser import parse_domain, to_ascii, to_unicode
from permutations import LABEL_TECHNIQUES, _is_valid_label
from utils import http_get, run_parallel

# Free hosting platforms where anyone can create "<name>.<platform>".
PLATFORMS = [
    "pages.dev", "vercel.app", "netlify.app", "github.io", "web.app",
    "firebaseapp.com", "herokuapp.com", "onrender.com", "azurewebsites.net",
    "blogspot.com", "weebly.com", "webflow.io", "surge.sh",
    "godaddysites.com", "framer.website", "square.site", "carrd.co",
    "glitch.me", "duckdns.org", "wordpress.com", "myshopify.com",
    "wixsite.com", "webnode.it", "replit.app", "altervista.org",
]

# Keywords attached to the brand for platform sites (subset of the
# combosquatting keywords: the most used for credential phishing).
PLATFORM_KEYWORDS = ["login", "secure", "account", "verify", "portal", "sso",
                     "auth", "accesso", "servizi", "area", "webmail", "support"]
PLATFORM_PREFIXES = ["login", "my", "secure", "area"]

# Techniques whose labels are used to recognize variants of the brand
# inside third-party hostnames (combosquatting already contains the brand).
VARIANT_TECHNIQUES = ["homoglyph-unicode", "homoglyph-ascii", "omission",
                      "repetition", "transposition", "replacement",
                      "insertion", "vowel-swap", "hyphenation", "bitsquatting"]
# Variants searched one by one in the CT logs (each search is slow).
CT_VARIANT_TECHNIQUES = ["homoglyph-unicode", "homoglyph-ascii"]
MAX_CT_VARIANT_QUERIES = 10
MIN_VARIANT_LENGTH = 4


def brand_variants(name):
    """
    Labels that look like the brand, with the technique producing them.

    Args:
        name (str): brand label (e.g. "unipd").

    Returns:
        dict: {unicode_label: technique}, the brand itself excluded.
    """
    variants = {}
    for technique in VARIANT_TECHNIQUES:
        for label in LABEL_TECHNIQUES[technique](name):
            if label != name and len(label) >= MIN_VARIANT_LENGTH:
                variants.setdefault(label, technique)
    return variants


def match_brand(hostname, name, variants, ignore_labels=0):
    """
    Check whether a hostname contains the brand or a variant of it.

    Args:
        hostname (str): hostname (ASCII/punycode or Unicode).
        name (str): brand label.
        variants (dict): output of brand_variants().
        ignore_labels (int): labels at the right to ignore (the registrable
            domain or the platform, which are not chosen by the attacker).

    Returns:
        tuple | None: ("brand", label) or (technique, variant) or None.
    """
    labels = to_unicode(hostname).lower().split(".")
    if ignore_labels:
        labels = labels[:-ignore_labels]
    for label in labels:
        if name in label:
            return "brand", label
    for label in labels:
        # whole label equal to a variant, or variant as a "word" of the label
        words = [label] + label.split("-")
        for word in words:
            if word in variants:
                return variants[word], word
    return None


def platform_labels(name, suffix):
    """
    Site names an attacker would create on a hosting platform.

    Args:
        name (str): brand label.
        suffix (str): brand public suffix (e.g. "it").

    Returns:
        dict: {ascii_label: [techniques]}
    """
    labels = {name: ["brand"], f"{name}-{suffix.replace('.', '-')}": ["combosquatting"],
              f"{name}{suffix.replace('.', '')}": ["combosquatting"]}
    for kw in PLATFORM_KEYWORDS:
        labels[f"{name}-{kw}"] = ["combosquatting"]
    for kw in PLATFORM_PREFIXES:
        labels[f"{kw}-{name}"] = ["combosquatting"]
    for label in LABEL_TECHNIQUES["homoglyph-ascii"](name):
        labels.setdefault(label, ["homoglyph-ascii"])
    return {label: tech for label, tech in labels.items() if _is_valid_label(label)}


def _random_label():
    """
    Random name that certainly does not exist, to test wildcard DNS.

    Returns:
        str: 14 random lowercase characters.
    """
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=14))


def platform_is_wildcard(platform):
    """
    Does the platform resolve ANY name (wildcard DNS)? Then the DNS alone
    cannot tell whether a site exists.

    Args:
        platform (str): platform domain (e.g. "netlify.app").

    Returns:
        bool: True if a random name resolves.
    """
    return exists(f"{_random_label()}.{platform}") == "yes"


def site_is_live(hostname):
    """
    On a wildcard platform, a site exists if its page answers with a
    success code (< 400) without leaving its own hostname (missing sites
    give 404 or redirect to the platform home/login page).

    Args:
        hostname (str): candidate site.

    Returns:
        bool | None: True/False, None if no answer after the retries.
    """
    try:
        resp = http_get(f"https://{hostname}/", timeout=(5, 10), allow_redirects=True)
    except requests.RequestException:
        return None
    final_host = (urlparse(resp.url).hostname or "").lower()
    stays = final_host == hostname or final_host.endswith("." + hostname)
    return resp.status_code < 400 and stays


def find_platform_sites(target, workers):
    """
    Check every brand-like name on every hosting platform.

    Args:
        target (dict): parsed legitimate domain.
        workers (int): parallel threads.

    Returns:
        dict: {"sites": {hostname: {"techniques", "platform"}},
               "checked": int, "uncertain": int}
    """
    labels = platform_labels(target["name"], target["suffix"])
    wildcard = run_parallel(platform_is_wildcard, PLATFORMS, workers)

    def check(hostname):
        """
        Does this site exist on its platform?

        Args:
            hostname (str): "<label>.<platform>".

        Returns:
            bool | None: True if it exists, None if uncertain.
        """
        platform = hostname.split(".", 1)[1]
        if wildcard.get(platform) is True:
            return site_is_live(hostname)
        state = exists(hostname)
        return {"yes": True, "no": False}.get(state)

    candidates = {f"{label}.{p}": (techniques, p)
                  for label, techniques in labels.items() for p in PLATFORMS}
    states = run_parallel(check, candidates.keys(), workers, "piattaforme di hosting")
    sites = {h: {"techniques": candidates[h][0] + ["platform"], "platform": candidates[h][1]}
             for h, state in states.items() if state is True}
    return {"sites": sites, "checked": len(candidates),
            "uncertain": sum(1 for s in states.values() if s is None or isinstance(s, Exception))}


def find_ct_variants(target, workers):
    """
    Search the CT logs for hostnames of OTHER domains containing the brand
    or one of its homoglyph variants (myunipd-login.com,
    unipd.it.verify-account.xyz, un1pd.example.com). The brand search runs
    first: if crt.sh does not answer even after the retries, the variant
    searches are skipped (the service is down).

    Args:
        target (dict): parsed legitimate domain.
        workers (int): parallel threads for the variant searches.

    Returns:
        dict: {"domains": {owner: {"hosts": [str], "techniques": [str],
               "variants": [str]}}, "queries": int, "errors": [str]}
              owner is the registrable domain, or the site on a platform.
    """
    name, reg = target["name"], target["registrable"]
    variants = brand_variants(name)
    result = {"domains": {}, "queries": 0, "errors": []}
    if len(name) < MIN_VARIANT_LENGTH:
        result["errors"].append("nome del marchio troppo corto per la ricerca nei log CT")
        return result

    patterns = [name]
    for label, technique in variants.items():
        if technique in CT_VARIANT_TECHNIQUES and len(patterns) <= MAX_CT_VARIANT_QUERIES:
            try:
                patterns.append(to_ascii(label))
            except ValueError:
                continue
    names = set()
    try:
        names |= query_crtsh(f"%{patterns[0]}%", timeout=90)
        result["queries"] += 1
    except RuntimeError as exc:
        result["errors"].append(f"ricerca del marchio nei log CT: {exc}")
        return result
    found = run_parallel(lambda p: query_crtsh(f"%{p}%", timeout=60), patterns[1:],
                         min(workers, 3))
    for pattern, value in found.items():
        if isinstance(value, Exception):
            result["errors"].append(f"log CT ({to_unicode(pattern)}): {value}")
        else:
            names |= value
            result["queries"] += 1

    for host in names:
        try:
            parsed = parse_domain(host)
        except ValueError:
            continue
        if parsed["registrable"] == reg:
            continue  # own subdomains: part B
        # Only the labels chosen by whoever registered the name count: not
        # the public suffix and not the platform (".netlify.app").
        fixed = parsed["platform"] or parsed["suffix"]
        match = match_brand(host, name, variants, ignore_labels=len(fixed.split(".")))
        if not match:
            continue
        owner = parsed["site"] or parsed["registrable"]
        entry = result["domains"].setdefault(
            owner, {"hosts": [], "techniques": ["ct-brand"], "variants": []})
        entry["hosts"].append(host)
        if match[0] != "brand":
            if match[0] not in entry["techniques"]:
                entry["techniques"].append(match[0])
            if match[1] not in entry["variants"]:
                entry["variants"].append(match[1])
    return result


def official_links(hostname):
    """
    Hostnames linked from the home page of the legitimate site. A lookalike
    linked from the official site is very likely run by the brand itself
    (e.g. the university blog on wordpress.com).

    Args:
        hostname (str): legitimate hostname.

    Returns:
        set[str]: linked hostnames (lower case).
    """
    from bs4 import BeautifulSoup
    hosts = set()
    for host in (hostname, f"www.{hostname}"):
        try:
            resp = http_get(f"https://{host}/", timeout=(5, 15))
        except requests.RequestException:
            continue
        soup = BeautifulSoup(resp.text, "html.parser")
        for tag in soup.find_all(["a", "link", "script", "iframe", "img"]):
            value = tag.get("href") or tag.get("src") or ""
            if "://" in value:
                found = urlparse(value).hostname
                if found:
                    hosts.add(found.lower())
    return hosts
