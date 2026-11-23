"""
DNS module: does the domain exist and resolve, can it send/receive email
(MX, SPF), is the legitimate domain protected against spoofing (DMARC),
are there fast flux indicators?

Uses dnspython. Every public check returns the common result dictionary
(see utils.new_result()).
"""

import dns.exception
import dns.resolver

import utils
from utils import add_signal, new_result

_RESOLVER = dns.resolver.Resolver()
_RESOLVER.timeout = 3
_RESOLVER.lifetime = 5

FAST_FLUX_MIN_IPS = 5
FAST_FLUX_MAX_TTL = 300


def query(name, rtype):
    """
    Run a single DNS query and hide dnspython exceptions behind a simple
    status string. A timeout or a server failure (SERVFAIL) is not an
    answer: the query is repeated (utils.RETRIES times, short backoff)
    before giving up. NXDOMAIN and empty answers are real answers.

    Args:
        name (str): name to query.
        rtype (str): record type ("A", "AAAA", "MX", "TXT", "CNAME", "NS").

    Returns:
        tuple: (status, records, ttl) where status is "ok", "nxdomain",
               "noanswer" or "error"; records is a list of strings;
               ttl is an int or None.
    """
    def attempt():
        """
        One resolution attempt.

        Returns:
            tuple: same format as query().

        Raises:
            dns.exception.Timeout, dns.resolver.NoNameservers: no answer.
        """
        try:
            answer = _RESOLVER.resolve(name, rtype)
        except dns.resolver.NXDOMAIN:
            return "nxdomain", [], None
        except dns.resolver.NoAnswer:
            return "noanswer", [], None
        records = [r.to_text().strip('"') if rtype != "TXT"
                   else b"".join(r.strings).decode(errors="replace")
                   for r in answer]
        return "ok", records, answer.rrset.ttl

    try:
        return utils.with_retries(attempt, delay=0.5,
                                  retry_on=(dns.exception.Timeout,
                                            dns.resolver.NoNameservers))
    except dns.resolver.NoNameservers:
        # Every nameserver kept failing (SERVFAIL): the name exists in the
        # parent zone but cannot be resolved.
        return "noanswer", [], None
    except dns.exception.DNSException:
        return "error", [], None


def exists(hostname):
    """
    Quick filter: does this name exist in the DNS? Used to reduce thousands
    of generated candidates to the few that are actually registered.
    NXDOMAIN means "does not exist"; an empty answer still means the name
    exists (e.g. registered but without a website).

    Args:
        hostname (str): name to test.

    Returns:
        str: "yes", "no" or "unknown" (timeout / server error).
    """
    status, _, _ = query(hostname, "A")
    if status in ("ok", "noanswer"):
        return "yes"
    if status == "nxdomain":
        return "no"
    return "unknown"


def resolve_records(target):
    """
    Resolve A/AAAA/CNAME on the full hostname and MX/NS on the registrable
    domain (mail is usually configured on the main domain).

    Args:
        target (dict): parsed domain from domain_parser.parse_domain().

    Returns:
        dict: {"A": [...], "A_ttl": int|None, "AAAA": [...], "CNAME": [...],
               "MX": [...], "NS": [...]}
    """
    host, reg = target["hostname"], target["registrable"]
    records = {}
    _, records["A"], records["A_ttl"] = query(host, "A")
    _, records["AAAA"], _ = query(host, "AAAA")
    _, records["CNAME"], _ = query(host, "CNAME")
    _, records["MX"], _ = query(reg, "MX")
    _, records["NS"], _ = query(reg, "NS")
    return records


def check_spf(domain):
    """
    Read the SPF record (TXT starting with "v=spf1") and its final policy.

    Args:
        domain (str): registrable domain.

    Returns:
        dict: {"record": str|None, "all": "-all"|"~all"|"?all"|"+all"|None}
    """
    _, txts, _ = query(domain, "TXT")
    for txt in txts:
        if txt.lower().startswith("v=spf1"):
            policy = None
            for term in txt.split():
                if term.lower().endswith("all") and term[0] in "-~?+a":
                    policy = term if term[0] in "-~?+" else "+all"
            return {"record": txt, "all": policy}
    return {"record": None, "all": None}


def check_dmarc(domain):
    """
    Read the DMARC record (_dmarc.<domain>) and its policies:
    p = policy for the domain, sp = policy for its subdomains.

    Args:
        domain (str): registrable domain.

    Returns:
        dict: {"record": str|None, "p": str|None, "sp": str|None}
    """
    _, txts, _ = query(f"_dmarc.{domain}", "TXT")
    for txt in txts:
        if txt.lower().startswith("v=dmarc1"):
            tags = {}
            for part in txt.split(";"):
                if "=" in part:
                    key, value = part.split("=", 1)
                    tags[key.strip().lower()] = value.strip().lower()
            return {"record": txt, "p": tags.get("p"), "sp": tags.get("sp")}
    return {"record": None, "p": None, "sp": None}


def detect_fast_flux(records):
    """
    Fast flux: many IP addresses with a very low TTL, so the infrastructure
    changes every few minutes and is hard to block.

    Args:
        records (dict): output of resolve_records().

    Returns:
        bool: True if the pattern is present.
    """
    ttl = records.get("A_ttl")
    return (len(records.get("A", [])) >= FAST_FLUX_MIN_IPS
            and ttl is not None and ttl < FAST_FLUX_MAX_TTL)


def _under(host, domain):
    """
    Tell whether a DNS name belongs to a domain (is the domain or below it).

    Args:
        host (str): DNS name, possibly ending with a dot.
        domain (str): registrable domain.

    Returns:
        bool: True if host == domain or host ends with ".domain".
    """
    host = host.rstrip(".").lower()
    return host == domain or host.endswith("." + domain)


def check(target, brand=None):
    """
    DNS analysis of a lookalike domain or of a subdomain.

    Args:
        target (dict): parsed domain from domain_parser.parse_domain().
        brand (str | None): legitimate registrable domain; MX/NS pointing
            to it mean the lookalike is managed by the brand itself.

    Returns:
        dict: common result; data = records + "spf"; signals such as
              mx_present, spf_configured, fast_flux, null_mx,
              infrastructure_of_brand.
    """
    result = new_result("dns")
    records = resolve_records(target)
    spf = check_spf(target["registrable"])
    result["data"] = {**records, "spf": spf}

    # Null MX (RFC 7505): "0 ." declares that the domain accepts no email.
    mx_hosts = [mx.split()[-1] for mx in records["MX"]]
    # "localhost" as MX is equivalent: mail cannot be delivered anywhere.
    null_mx = bool(mx_hosts) and all(h.rstrip(".").lower() in ("", "localhost")
                                     for h in mx_hosts)
    brand_infra = brand and any(_under(h, brand) for h in mx_hosts + records["NS"])
    if brand_infra:
        add_signal(result, "infrastructure_of_brand",
                   f"MX/nameserver gestiti da {brand}: il dominio appartiene al marchio")
    elif null_mx:
        add_signal(result, "null_mx",
                   "Null MX (0 .): il dominio dichiara di non ricevere email")
    elif records["MX"]:
        add_signal(result, "mx_present",
                   f"Record MX presente ({', '.join(records['MX'][:2])}): "
                   "il dominio può ricevere e inviare email")
    # "v=spf1 -all" alone means "this domain sends no email" (defensive).
    sends_mail = spf["record"] and spf["record"].split() != ["v=spf1", "-all"]
    if sends_mail and not brand_infra:
        add_signal(result, "spf_configured",
                   "SPF configurato: il dominio è predisposto per spedire email")
    if detect_fast_flux(records):
        add_signal(result, "fast_flux",
                   f"{len(records['A'])} indirizzi IP con TTL {records['A_ttl']}s: "
                   "possibile fast flux")
    if not records["A"] and not records["AAAA"] and not records["CNAME"]:
        result["data"]["no_address"] = True
    return result


def check_original(target):
    """
    Email anti-spoofing posture of the legitimate domain: if SPF/DMARC are
    missing or permissive, attackers can send email that appears to come
    from the real domain, without registering any lookalike.

    Args:
        target (dict): parsed original domain.

    Returns:
        dict: common result; data = records + "spf" + "dmarc"; signals such
              as dmarc_missing, dmarc_none, dmarc_sp_none, spf_missing,
              spf_permissive.
    """
    result = new_result("dns")
    reg = target["registrable"]
    records = resolve_records(target)
    spf = check_spf(reg)
    dmarc = check_dmarc(reg)
    result["data"] = {**records, "spf": spf, "dmarc": dmarc}

    if not spf["record"]:
        add_signal(result, "spf_missing",
                   "Nessun record SPF: chiunque può dichiarare di spedire per questo dominio")
    elif spf["all"] in ("+all", "?all"):
        add_signal(result, "spf_permissive",
                   f"SPF permissivo ({spf['all']}): non blocca i server non autorizzati")

    if not dmarc["record"]:
        add_signal(result, "dmarc_missing",
                   "Nessun record DMARC: le email falsificate con questo mittente "
                   "non vengono rifiutate")
    else:
        if dmarc["p"] == "none":
            add_signal(result, "dmarc_none",
                       "DMARC in sola osservazione (p=none): le email falsificate "
                       "vengono comunque consegnate")
        if dmarc["sp"] == "none" or (dmarc["sp"] is None and dmarc["p"] == "none"):
            add_signal(result, "dmarc_sp_none",
                       "Policy DMARC dei sottodomini permissiva: si possono falsificare "
                       "email da qualsiasi sottodominio")
    return result
