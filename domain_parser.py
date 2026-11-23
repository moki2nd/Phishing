"""
Domain parsing module: cleans the user input and splits it into its parts
using the Public Suffix List (via tldextract), so every other module works
on the right part of the name.
"""

import ipaddress
import re

import idna
import tldextract

# One shared extractor: it downloads the Public Suffix List once and caches it.
_EXTRACTOR = tldextract.TLDExtract()
# Second extractor that also knows "private" suffixes: shared platforms
# where anyone can create a site (pages.dev, github.io, herokuapp.com...).
_PRIVATE_EXTRACTOR = tldextract.TLDExtract(include_psl_private_domains=True)

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def normalize_input(raw):
    """
    Turn whatever the user typed (a domain or a full URL) into a bare,
    lower-case hostname.
    Examples: "https://user@Www.Example.com:8443/path?x=1" -> "www.example.com"

    Args:
        raw (str): text typed on the command line.

    Returns:
        str: bare hostname (may still be invalid, see parse_domain()).
    """
    value = raw.strip().lower()
    value = re.sub(r"^[a-z][a-z0-9+.-]*://", "", value)   # scheme
    value = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    value = value.rsplit("@", 1)[-1]                      # user:pass@
    if value.count(":") == 1:                             # port
        value = value.split(":", 1)[0]
    return value.rstrip(".")


def is_ip_address(value):
    """
    Tell whether the value is an IP address, including the obfuscated forms
    used in phishing links (decimal "3232235777", hex "0xc0a80101").

    Args:
        value (str): normalized input.

    Returns:
        bool: True if the value is an IP address in any of those forms.
    """
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    if value.isdigit() and int(value) < 2 ** 32:
        return True
    if re.fullmatch(r"0x[0-9a-f]{1,8}", value):
        return True
    return False


def to_ascii(hostname):
    """
    Convert a hostname with Unicode characters into its ASCII (punycode)
    form, label by label. ASCII hostnames are returned unchanged.
    Example: "аррӏе.com" -> "xn--80ak6aa92e.com"

    Args:
        hostname (str): hostname, possibly with Unicode characters.

    Returns:
        str: ASCII hostname.

    Raises:
        ValueError: if a label cannot be encoded.
    """
    labels = []
    for label in hostname.split("."):
        if label.isascii():
            labels.append(label)
            continue
        try:
            # IDNA 2008 (the standard used by registries): the built-in
            # "idna" codec is IDNA 2003 and turns "straße" into "strasse".
            labels.append(idna.encode(label, uts46=True).decode("ascii"))
        except (idna.IDNAError, UnicodeError) as exc:
            raise ValueError(f"invalid label '{label}': {exc}") from exc
    return ".".join(labels)


def to_unicode(hostname):
    """
    Convert an ASCII hostname with punycode labels (xn--) into its readable
    Unicode form. Labels that cannot be decoded are left as they are.
    Example: "xn--80ak6aa92e.com" -> "аррӏе.com"

    Args:
        hostname (str): ASCII hostname.

    Returns:
        str: Unicode hostname.
    """
    labels = []
    for label in hostname.split("."):
        if label.startswith("xn--"):
            try:
                label = idna.decode(label)
            except (idna.IDNAError, UnicodeError):
                pass
        labels.append(label)
    return ".".join(labels)


def parse_domain(raw):
    """
    Validate the input and split it into hostname / registrable domain /
    subdomain using the Public Suffix List.
    Example: "login.paypal.com.verify-account.co.uk" ->
        registrable "verify-account.co.uk", subdomain "login.paypal.com",
        name "verify-account", suffix "co.uk"

    Args:
        raw (str): domain or URL typed by the user.

    Returns:
        dict: {"input", "hostname", "unicode", "registrable", "subdomain",
               "name", "suffix", "platform", "site"} - hostname and
               registrable are ASCII; platform is the shared hosting suffix
               (e.g. "pages.dev") or None; site is the user site on that
               platform (e.g. "paypal-login.pages.dev") or None.

    Raises:
        ValueError: if the input is empty, an IP address or not a valid
        domain under a known public suffix.
    """
    hostname = normalize_input(raw)
    if not hostname:
        raise ValueError("empty input")
    if is_ip_address(hostname):
        raise ValueError(
            f"'{hostname}' is an IP address (possibly obfuscated), not a domain")
    hostname = to_ascii(hostname)
    if len(hostname) > 253:
        raise ValueError("hostname longer than 253 characters")
    for label in hostname.split("."):
        if not _LABEL_RE.match(label):
            raise ValueError(f"invalid label '{label}'")

    parts = _EXTRACTOR(hostname)
    if not parts.suffix or not parts.domain:
        raise ValueError(f"'{hostname}' has no valid public suffix (TLD)")
    private = _PRIVATE_EXTRACTOR(hostname)
    platform = private.suffix if private.is_private else None
    site = f"{private.domain}.{private.suffix}" if platform and private.domain else None

    return {
        "platform": platform,
        "site": site,
        "input": raw,
        "hostname": hostname,
        "unicode": to_unicode(hostname),
        "registrable": f"{parts.domain}.{parts.suffix}",
        "subdomain": parts.subdomain,
        "name": parts.domain,
        "suffix": parts.suffix,
    }
