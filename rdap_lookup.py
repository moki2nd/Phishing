"""
Registration data module: RDAP lookup with WHOIS fallback.

RDAP is "WHOIS in JSON". Each TLD has its own RDAP server; the IANA
bootstrap file maps every TLD to its server. TLDs missing from the bootstrap
have no RDAP service, so the module falls back to classic WHOIS.

The module is deliberately NOT called whois.py: it imports the "whois"
library, and a file with the same name would import itself.
"""

import json
import os
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
import whois  # python-whois

from utils import USER_AGENT, add_signal, http_get, new_result, with_retries

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "data", "rdap_bootstrap.json")
BOOTSTRAP_MAX_AGE = 7 * 24 * 3600  # seconds

# Registrars that manage domains for big brands (defensive registrations).
BRAND_PROTECTION_REGISTRARS = [
    "markmonitor", "csc corporate", "corporation service company",
    "cscdbs", "com laude", "safenames", "brandsight", "gandi corporate",
    "nom-iq", "clarivate", "authentic web",
]

# Compared without spaces: RDAP says "client hold", WHOIS says "clientHold".
SUSPENDED_STATUSES = {"clienthold", "serverhold"}
DELETION_STATUSES = {"pendingdelete", "redemptionperiod"}

_bootstrap = None
_bootstrap_failed = False
_bootstrap_lock = threading.Lock()
# Max parallel requests to the same RDAP server, to avoid rate limiting.
_server_semaphores = {}
_semaphores_lock = threading.Lock()


def load_bootstrap():
    """
    Load the IANA RDAP bootstrap file, from the local cache if it is less
    than 7 days old, otherwise from IANA (and refresh the cache).
    Thread-safe: it is downloaded only once even with many threads.

    Returns:
        dict: {tld: [rdap_base_url, ...]}
    """
    global _bootstrap, _bootstrap_failed
    with _bootstrap_lock:
        if _bootstrap is not None:
            return _bootstrap
        if _bootstrap_failed:
            # Already failed once: do not make every thread wait again.
            raise requests.RequestException("bootstrap RDAP non disponibile")
        raw = None
        if (os.path.exists(BOOTSTRAP_CACHE)
                and time.time() - os.path.getmtime(BOOTSTRAP_CACHE) < BOOTSTRAP_MAX_AGE):
            try:
                with open(BOOTSTRAP_CACHE, encoding="utf-8") as fh:
                    raw = json.load(fh)
            except (ValueError, OSError):
                raw = None  # corrupted cache: download it again
        if raw is None:
            try:
                resp = http_get(BOOTSTRAP_URL, timeout=20)
                resp.raise_for_status()
                raw = resp.json()
            except (requests.RequestException, ValueError) as exc:
                _bootstrap_failed = True
                raise requests.RequestException(str(exc)) from exc
            os.makedirs(os.path.dirname(BOOTSTRAP_CACHE), exist_ok=True)
            with open(BOOTSTRAP_CACHE, "w", encoding="utf-8") as fh:
                json.dump(raw, fh)
        mapping = {}
        # Structure: "services": [ [ [tld, tld...], [url, url...] ], ... ]
        for tlds, urls in raw.get("services", []):
            for tld in tlds:
                mapping[tld.lower()] = urls
        _bootstrap = mapping
        return _bootstrap


def find_rdap_server(suffix):
    """
    Find the RDAP server of a TLD. For multi-level suffixes (co.uk) the last
    label is the TLD that appears in the bootstrap.

    Args:
        suffix (str): public suffix of the domain (e.g. "com", "co.uk").

    Returns:
        str | None: base URL ending with "/", or None if the TLD has no RDAP.
    """
    tld = suffix.rsplit(".", 1)[-1].lower()
    urls = load_bootstrap().get(tld)
    if not urls:
        return None
    url = next((u for u in urls if u.startswith("https://")), urls[0])
    return url if url.endswith("/") else url + "/"


def _semaphore_for(server):
    """
    Return the semaphore limiting parallel requests to one RDAP server.

    Args:
        server (str): RDAP base URL.

    Returns:
        threading.Semaphore: shared semaphore for that host.
    """
    host = urlparse(server).netloc
    with _semaphores_lock:
        return _server_semaphores.setdefault(host, threading.Semaphore(4))


def query_rdap(server, domain):
    """
    Query the RDAP server for a domain. Timeouts, network errors, rate
    limiting (HTTP 429) and server errors (5xx) are retried with backoff
    (utils.http_get) before giving up.

    Args:
        server (str): RDAP base URL from find_rdap_server().
        domain (str): registrable domain (ASCII / punycode).

    Returns:
        tuple: (status_code, json_dict_or_None). 404 means "not registered".

    Raises:
        requests.RequestException: on network errors.
    """
    url = f"{server}domain/{domain}"
    with _semaphore_for(server):
        resp = http_get(url, timeout=15, headers={
            "User-Agent": USER_AGENT, "Accept": "application/rdap+json"})
    if resp.status_code != 200:
        return resp.status_code, None
    try:
        return 200, resp.json()
    except ValueError:
        return resp.status_code, None


def _parse_date(value):
    """
    Parse an RDAP/WHOIS date into a timezone-aware datetime.

    Args:
        value (str | datetime | list | None): raw date.

    Returns:
        datetime | None: parsed date in UTC, or None.
    """
    if isinstance(value, list):
        dates = [d for d in (_parse_date(v) for v in value) if d]
        return min(dates) if dates else None
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def parse_status(rdap_json):
    """
    Read the status list (e.g. "client hold", "client transfer prohibited").

    Args:
        rdap_json (dict): RDAP domain object.

    Returns:
        list[str]: lower-case statuses.
    """
    return [s.lower() for s in rdap_json.get("status", [])]


def parse_events(rdap_json):
    """
    Read the events (registration, expiration, last changed, transfer,
    reregistration...).

    Args:
        rdap_json (dict): RDAP domain object.

    Returns:
        dict: {eventAction: datetime}
    """
    events = {}
    for event in rdap_json.get("events", []):
        date = _parse_date(event.get("eventDate"))
        if event.get("eventAction") and date:
            events[event["eventAction"].lower()] = date
    return events


def parse_nameservers(rdap_json):
    """
    Read the nameservers of the domain.

    Args:
        rdap_json (dict): RDAP domain object.

    Returns:
        list[str]: lower-case nameserver names.
    """
    return sorted(ns.get("ldhName", "").lower().rstrip(".")
                  for ns in rdap_json.get("nameservers", []) if ns.get("ldhName"))


# Values that WHOIS/RDAP servers print instead of the hidden owner (GDPR).
REDACTED_WORDS = ("redacted", "privacy", "not disclosed", "data protected",
                  "withheld", "gdpr", "statutory masking", "contact privacy")
# Company forms ignored when comparing organization names.
COMPANY_FORMS = {"srl", "spa", "snc", "sas", "srls", "ltd", "inc", "llc", "gmbh",
                 "sa", "bv", "corp", "limited", "plc"}


def clean_registrant(value):
    """
    Normalize a registrant organization; None if it is hidden for privacy.

    Args:
        value (str | list | None): raw value.

    Returns:
        str | None: organization name as written, or None.
    """
    if isinstance(value, list):
        value = next((v for v in value if v), None)
    if not value or not isinstance(value, str):
        return None
    value = " ".join(value.split())
    if any(word in value.lower() for word in REDACTED_WORDS):
        return None
    return value


def normalize_org(name):
    """
    Comparable form of an organization name: lower case, no accents, no
    punctuation, no company form ("Exämple S.r.l." -> "example").

    Args:
        name (str): organization name.

    Returns:
        str: normalized name.
    """
    import re
    import unicodedata
    text = unicodedata.normalize("NFKD", name.lower())
    text = "".join(c for c in text if not unicodedata.combining(c))
    # "s.r.l." -> "srl", "universita'" -> "universita"
    words = [re.sub(r"[^\w]", "", w) for w in text.split()]
    return " ".join(w for w in words if w and w not in COMPANY_FORMS)


def same_org(registrant, orgs):
    """
    Does the registrant match one of the organization names of the brand?
    Same name after normalization, or a name of at least two words
    contained in the registrant ("studi di padova" in "universita degli
    studi di padova"). A single word must match exactly: "padova" alone
    would also match "Comune di Padova".

    Args:
        registrant (str | None): registrant organization of a domain.
        orgs (list[str]): names of the legitimate organization.

    Returns:
        str | None: the matching organization name, or None.
    """
    if not registrant:
        return None
    reg = normalize_org(registrant)
    for org in orgs or []:
        norm = normalize_org(org)
        if not norm:
            continue
        if norm == reg or (" " in norm and f" {norm} " in f" {reg} "):
            return org
    return None


def parse_registrant(rdap_json):
    """
    Organization (or name) of the entity with role "registrant", if the
    registry publishes it (often hidden for privacy).

    Args:
        rdap_json (dict): RDAP domain object.

    Returns:
        str | None: registrant organization.
    """
    for entity in rdap_json.get("entities", []) or []:
        if "registrant" not in entity.get("roles", []):
            continue
        vcard = entity.get("vcardArray", [None, []])
        fields = {f[0]: f[3] for f in (vcard[1] if len(vcard) > 1 else [])
                  if isinstance(f, list) and len(f) > 3}
        return clean_registrant(fields.get("org") or fields.get("fn"))
    return None


def registrant_from_text(text):
    """
    Registrant organization from a raw WHOIS answer: python-whois does not
    parse it for every TLD (e.g. .it prints it in a "Registrant" block).

    Args:
        text (str): raw WHOIS text.

    Returns:
        str | None: registrant organization.
    """
    import re
    patterns = [r"^Registrant\s*\n(?:[ \t]+.*\n)*?[ \t]+Organization:\s*(.+)$",  # .it
                r"^Registrant Organi[sz]ation:\s*(.+)$"]                            # gTLD
    for pattern in patterns:
        match = re.search(pattern, text or "", re.MULTILINE | re.IGNORECASE)
        if match:
            found = clean_registrant(match.group(1))
            if found:
                return found
    return None


def parse_registrar(rdap_json):
    """
    Find the registrar name in the entities (role "registrar"), reading the
    "fn" (full name) field of its vCard.

    Args:
        rdap_json (dict): RDAP domain object.

    Returns:
        str | None: registrar name.
    """
    def walk(entities):
        """
        Recursively search the entities (and their nested entities) for
        the one with role "registrar".

        Args:
            entities (list | None): RDAP entity objects.

        Returns:
            str | None: registrar name or handle.
        """
        for entity in entities or []:
            if "registrar" in entity.get("roles", []):
                vcard = entity.get("vcardArray", [None, []])
                for field in (vcard[1] if len(vcard) > 1 else []):
                    if field and field[0] == "fn":
                        return field[3]
                return entity.get("handle")
            found = walk(entity.get("entities"))
            if found:
                return found
        return None
    return walk(rdap_json.get("entities"))


def is_brand_protection(registrar):
    """
    Tell whether the registrar is a brand protection registrar
    (MarkMonitor, CSC...), which suggests a defensive registration made by
    the brand itself.

    Args:
        registrar (str | None): registrar name.

    Returns:
        bool: True if it matches a known brand protection registrar.
    """
    if not registrar:
        return False
    low = registrar.lower()
    return any(name in low for name in BRAND_PROTECTION_REGISTRARS)


def query_whois(domain):
    """
    Fallback lookup via classic WHOIS (python-whois), used when the TLD has
    no RDAP server or RDAP fails.

    Args:
        domain (str): registrable domain.

    Returns:
        dict: {"registered": bool, "creation_date": datetime|None,
               "registrar": str|None, "registrant": str|None,
               "nameservers": [str], "status": [str]}
    """
    # Network errors / timeouts of the WHOIS server are retried; a WHOIS
    # error about the domain itself is an answer and is not repeated.
    info = with_retries(lambda: whois.whois(domain), retry_on=(OSError,))
    creation = _parse_date(info.get("creation_date"))
    registrar = info.get("registrar")
    nameservers = info.get("name_servers") or []
    if isinstance(nameservers, str):
        nameservers = [nameservers]
    status = info.get("status") or []
    if isinstance(status, str):
        status = [status]
    # Some ccTLD WHOIS servers (.ch, .es...) hide everything: no data
    # means "unknown", not "free".
    registered = True if (info.get("domain_name") or creation or registrar) else None
    return {
        "registered": registered,
        "creation_date": creation,
        "registrar": registrar if isinstance(registrar, str) else None,
        "registrant": (clean_registrant(info.get("org"))
                       or registrant_from_text(getattr(info, "text", ""))),
        # Some WHOIS servers (e.g. .it) put several names in one field.
        "nameservers": sorted({part.lower().rstrip(".") for n in nameservers
                               for part in str(n).split()}),
        "status": [s.split()[0].lower() for s in status if s],
    }


def lookup(target):
    """
    Get the registration data of the registrable domain: RDAP first,
    WHOIS as fallback.

    Args:
        target (dict): parsed domain from domain_parser.parse_domain().

    Returns:
        dict: {"source": "rdap"|"whois"|None, "registered": bool|None,
               "creation_date", "registrar", "registrant", "nameservers",
               "status", "events", "unicode_name", "errors": [str]}
    """
    domain = target["registrable"]
    data = {"source": None, "registered": None, "creation_date": None,
            "registrar": None, "registrant": None, "nameservers": [], "status": [],
            "events": {},
            "unicode_name": None, "errors": []}
    try:
        server = find_rdap_server(target["suffix"])
    except (requests.RequestException, ValueError, OSError) as exc:
        server = None
        data["errors"].append(f"bootstrap RDAP non disponibile: {exc}")

    if server:
        try:
            code, body = query_rdap(server, domain)
            if code == 404:
                data.update(source="rdap", registered=False)
                return data
            if body:
                events = parse_events(body)
                data.update(
                    source="rdap", registered=True,
                    creation_date=events.get("registration"),
                    registrar=parse_registrar(body),
                    registrant=parse_registrant(body),
                    nameservers=parse_nameservers(body),
                    status=parse_status(body), events=events,
                    unicode_name=body.get("unicodeName"))
                return data
            data["errors"].append(f"RDAP ha risposto con HTTP {code}")
        except requests.RequestException as exc:
            data["errors"].append(f"RDAP non raggiungibile: {exc.__class__.__name__}")
    else:
        data["errors"].append(f"TLD .{target['suffix']} senza server RDAP")

    try:
        info = query_whois(domain)
        data.update(source="whois", **{k: v for k, v in info.items()})
    except Exception as exc:  # python-whois raises many different errors
        if exc.__class__.__name__ == "WhoisDomainNotFoundError":
            # The WHOIS server answered "not found" (e.g. .it "AVAILABLE").
            data.update(source="whois", registered=False)
            return data
        data["errors"].append(f"WHOIS fallito: {exc.__class__.__name__}")
    return data


def check(target, reference=None):
    """
    Registration analysis of a domain (age, status, transfers, registrar),
    compared with the legitimate domain to spot defensive registrations.

    Args:
        target (dict): parsed domain to analyze.
        reference (dict | None): {"registrable": legitimate domain,
            "orgs": [organization names]}; used to recognize domains whose
            nameservers or registrant belong to the brand itself.

    Returns:
        dict: common result; data = lookup() output + "age_days"; signals
              such as domain_very_recent, domain_recent, domain_suspended,
              recent_transfer, brand_protection, same_nameservers_as_brand,
              registrant_is_brand, not_registered.
    """
    result = new_result("rdap")
    data = lookup(target)
    result["errors"].extend(data.pop("errors"))
    now = datetime.now(timezone.utc)
    age = (now - data["creation_date"]).days if data["creation_date"] else None
    data["age_days"] = age
    result["data"] = data

    if data["registered"] is False:
        add_signal(result, "not_registered",
                   "Dominio non registrato (libero): nessuna minaccia attiva, "
                   "ma chiunque potrebbe registrarlo")
        return result

    if age is not None:
        if age <= 30:
            add_signal(result, "domain_very_recent",
                       f"Dominio registrato {age} giorni fa")
        elif age <= 180:
            add_signal(result, "domain_recent",
                       f"Dominio registrato di recente ({age} giorni fa)")
        elif age >= 5 * 365:
            # Informational (0 points): an old domain without imitation is
            # usually a legitimate business with a similar name.
            add_signal(result, "domain_established",
                       f"Dominio registrato da {age // 365} anni: se non imita il marchio "
                       "è probabilmente un'attività legittima con un nome simile")

    statuses = {s.replace(" ", "") for s in data["status"]}
    if statuses & SUSPENDED_STATUSES:
        add_signal(result, "domain_suspended",
                   "Dominio sospeso dal registrar/registry (hold): non risolve "
                   "(cause possibili: abuso, contenzioso, mancato pagamento)")
    if statuses & DELETION_STATUSES:
        add_signal(result, "domain_deleting", "Dominio in fase di cancellazione")

    for action in ("transfer", "reregistration"):
        when = data["events"].get(action)
        if when and (now - when).days <= 90:
            add_signal(result, "recent_transfer",
                       f"Evento '{action}' {(now - when).days} giorni fa: possibile "
                       "cambio di proprietario (dominio vecchio riacquistato)")

    owner = same_org(data["registrant"], (reference or {}).get("orgs"))
    if owner:
        # "Old domain = probably another company" does not apply: it is ours.
        result["signals"] = [s for s in result["signals"] if s["id"] != "domain_established"]
        add_signal(result, "registrant_is_brand",
                   f"Registrante: {data['registrant']}, cioè l'organizzazione stessa "
                   f"({owner}): il dominio è suo")

    if is_brand_protection(data["registrar"]):
        add_signal(result, "brand_protection",
                   f"Registrar di brand protection ({data['registrar']}): "
                   "probabile registrazione difensiva del marchio")

    # Nameservers inside the brand's own domain (ns1.google.com for
    # gooogle.com) mean the brand manages it. Shared hosting nameservers
    # (Cloudflare, registrars) prove nothing, so they are not compared.
    if reference and reference.get("registrable"):
        brand = reference["registrable"]
        if any(ns == brand or ns.endswith("." + brand) for ns in data["nameservers"]):
            add_signal(result, "same_nameservers_as_brand",
                       f"Nameserver gestiti dal dominio legittimo ({brand}): "
                       "appartiene al marchio")
    return result
