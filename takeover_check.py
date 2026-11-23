"""
Subdomain takeover module (part B).

A subdomain with a CNAME pointing to a cloud service that was deleted
(S3 bucket, Heroku app, GitHub Pages site...) is "dangling": anyone can
create a resource with that name on the service and publish content on
the company's own subdomain. Fingerprints are taken from the public
community project "can-i-take-over-xyz" (EdOverflow).

The check is passive: it only reads DNS and the HTTP error page.
A positive result must always be verified manually.
"""

import requests
import urllib3

from dns_checker import exists, query
from domain_parser import parse_domain
from utils import add_signal, http_get, new_result

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# service, CNAME suffixes, text shown when the resource does not exist.
FINGERPRINTS = [
    {"service": "AWS S3", "cname": ["s3.amazonaws.com", "s3-website"],
     "body": ["NoSuchBucket", "The specified bucket does not exist"]},
    {"service": "GitHub Pages", "cname": ["github.io"],
     "body": ["There isn't a GitHub Pages site here"]},
    {"service": "Heroku", "cname": ["herokuapp.com", "herokudns.com"],
     "body": ["No such app", "herokucdn.com/error-pages/no-such-app"]},
    {"service": "Azure", "cname": ["azurewebsites.net", "cloudapp.net",
                                   "cloudapp.azure.com", "trafficmanager.net",
                                   "blob.core.windows.net", "azureedge.net"],
     "body": []},  # Azure: vulnerable when the CNAME target is NXDOMAIN
    {"service": "Shopify", "cname": ["myshopify.com"],
     "body": ["Sorry, this shop is currently unavailable"]},
    {"service": "Fastly", "cname": ["fastly.net"],
     "body": ["Fastly error: unknown domain"]},
    {"service": "Pantheon", "cname": ["pantheonsite.io"],
     "body": ["The gods are wise"]},
    {"service": "Tumblr", "cname": ["domains.tumblr.com"],
     "body": ["Whatever you were looking for doesn't currently exist at this address"]},
    {"service": "Bitbucket", "cname": ["bitbucket.io"],
     "body": ["Repository not found"]},
    {"service": "Zendesk", "cname": ["zendesk.com"],
     "body": ["Help Center Closed"]},
    {"service": "Ghost", "cname": ["ghost.io"],
     "body": ["Domain error", "Failed to resolve DNS path for this host"]},
    {"service": "Surge.sh", "cname": ["surge.sh"],
     "body": ["project not found"]},
]


def resolve_cname_chain(hostname, max_depth=8):
    """
    Follow the CNAME chain of a hostname (a -> b -> c...).

    Args:
        hostname (str): subdomain to inspect.
        max_depth (int): maximum chain length (loop protection).

    Returns:
        list[str]: CNAME targets in order (empty if no CNAME).
    """
    chain, current = [], hostname
    for _ in range(max_depth):
        status, records, _ = query(current, "CNAME")
        if status != "ok" or not records:
            break
        current = records[0].rstrip(".").lower()
        chain.append(current)
    return chain


def match_service(chain):
    """
    Find which known cloud service the CNAME chain points to.

    Args:
        chain (list[str]): output of resolve_cname_chain().

    Returns:
        dict | None: the matching FINGERPRINTS entry, or None.
    """
    for target in chain:
        for fp in FINGERPRINTS:
            if any(target.endswith(suffix) or suffix in target for suffix in fp["cname"]):
                return fp
    return None


def fetch_body(hostname):
    """
    Download the page of the subdomain to look for the service error text.

    Args:
        hostname (str): subdomain.

    Returns:
        str: page body ("" if unreachable).
    """
    for scheme in ("https", "http"):
        try:
            resp = http_get(f"{scheme}://{hostname}", timeout=8, verify=False)
            return resp.text[:200000]
        except requests.RequestException:
            continue
    return ""


def check(target):
    """
    Look for a possible subdomain takeover. A CNAME to a name that no
    longer exists is dangerous only if an attacker can create that name:
    a deleted resource on a cloud service, or a domain that is free to
    register. If the target is inside the legitimate domain or inside a
    domain that is still registered, only its owner can recreate it: the
    record is obsolete (DNS hygiene), not exploitable.

    Args:
        target (dict): parsed subdomain.

    Returns:
        dict: common result; data = {"cname_chain", "service"}; signals
              takeover_possible (exploitable), stale_cname_internal
              (target inside the legitimate domain) or stale_cname_external
              (target inside another registered domain).
    """
    result = new_result("takeover")
    host = target["hostname"]
    chain = resolve_cname_chain(host)
    service = match_service(chain)
    result["data"] = {"cname_chain": chain,
                      "service": service["service"] if service else None}
    if not chain:
        return result

    final = chain[-1]
    final_status, _, _ = query(final, "A")
    final_missing = final_status == "nxdomain"

    if service:
        body = "" if final_missing else fetch_body(host)
        if final_missing or any(text in body for text in service["body"]):
            add_signal(result, "takeover_possible",
                       f"CNAME verso {service['service']} ({final}) che risulta "
                       "inesistente: possibile subdomain takeover (verificare a mano)")
            return result

    if final_missing:
        try:
            final_reg = parse_domain(final)["registrable"]
        except ValueError:
            final_reg = None
        reg_state = exists(final_reg) if final_reg else "unknown"
        if reg_state == "no":
            add_signal(result, "takeover_possible",
                       f"CNAME verso {final}, il cui dominio {final_reg} non è registrato: "
                       "chiunque può comprarlo e controllare questo sottodominio")
            return result
        if final_reg == target["registrable"]:
            add_signal(result, "stale_cname_internal",
                       f"Record DNS obsoleto: punta a {final}, che non esiste più. È "
                       f"dentro {final_reg}, quindi solo l'organizzazione può ricrearlo: "
                       "non sfruttabile, da ripulire")
        else:
            add_signal(result, "stale_cname_external",
                       f"Record DNS obsoleto: punta a {final}, che non esiste più. Il "
                       f"dominio {final_reg or final} "
                       + ("è registrato, quindi un attaccante non può ricrearlo; "
                          if reg_state == "yes" else "ha uno stato di registrazione incerto; ")
                       + "verificare che appartenga all'organizzazione")
    return result
