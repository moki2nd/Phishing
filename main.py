"""
Phishing Domain Analyzer - entry point.

Usage:
    python main.py <legitimate domain or URL> [options]

Starting from the domain to PROTECT, the tool:
  1. analyzes the legitimate domain itself (registration, SPF/DMARC);
  2. part A - generates the lookalike domains an attacker could register,
     looks for lookalike SUBDOMAINS under other domains (sites on free
     hosting platforms, hostnames in the Certificate Transparency logs
     containing the brand or a homoglyph/typo variant), keeps only those
     that exist and rates how dangerous each one is (0-10);
  3. part B - finds the subdomains of the legitimate domain (CT logs +
     DNS brute force) and checks which ones cannot be trusted
     (takeover, unknown, forgotten, invalid certificates);
  4. scores every finding and writes a PDF report (plus raw JSON data).
All network checks run in parallel threads.
"""

import argparse
import json
import logging
import os
import re
import sys
import time
from datetime import datetime

import cert_checker
import console
import ct_discovery
import dns_checker
import domain_parser
import http_checker
import lookalike_subdomains
import passive_sources
import permutations
import rdap_lookup
import report
import scoring
import subdomain_enum
import takeover_check
import utils
from utils import add_signal, new_result, run_parallel

# python-whois prints connection errors on its own: keep the terminal clean.
logging.getLogger("whois").setLevel(logging.CRITICAL)
logging.getLogger("whois.whois").setLevel(logging.CRITICAL)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# Order in which existing lookalikes are analyzed when there are too many.
PRIORITY = {"ct-brand": 0, "platform": 0, "homoglyph-unicode": 1,
            "homoglyph-ascii": 2, "combosquatting": 3, "dot-omission": 4}
# DNS/registration signals that describe the hosting platform (netlify.app,
# wordpress.com...), not the site created on it: ignored for platform sites.
PLATFORM_IGNORED = {"mx_present", "spf_configured", "null_mx",
                    "infrastructure_of_brand", "fast_flux"}

FORGOTTEN_WORDS = ["old", "test", "dev", "staging", "stage", "backup", "bak",
                   "legacy", "temp", "tmp", "demo", "beta", "uat", "preprod", "qa"]


def parse_args():
    """
    Read the single domain (or URL) to protect and the optional settings.

    Returns:
        argparse.Namespace: domain, workers, max_domains, max_subdomains,
        skip_http, bruteforce, known_subdomains, org, retries, output.
    """
    parser = argparse.ArgumentParser(
        description="Analizza un dominio legittimo: domini sosia (phishing) e sottodomini a rischio.")
    parser.add_argument("domain", help="dominio o URL da proteggere (es. example.com)")
    parser.add_argument("--workers", type=int, default=30,
                        help="thread paralleli (default 30)")
    parser.add_argument("--max-domains", type=int, default=150,
                        help="massimo di domini sosia esistenti da analizzare a fondo (default 150)")
    parser.add_argument("--max-subdomains", type=int, default=150,
                        help="massimo di sottodomini da analizzare a fondo (default 150)")
    parser.add_argument("--skip-http", action="store_true",
                        help="non visitare le pagine web (solo DNS/RDAP/certificati)")
    parser.add_argument("--bruteforce", action="store_true",
                        help="attiva anche il brute force DNS dei sottodomini comuni "
                             "(ricognizione attiva: usarlo solo con autorizzazione)")
    parser.add_argument("--known-subdomains",
                        default=os.path.join(BASE_DIR, "data", "known_subdomains.txt"),
                        help="file con l'inventario dei sottodomini noti dell'azienda")
    parser.add_argument("--org", action="append", default=[], metavar="NOME",
                        help="nome dell'organizzazione titolare come appare nel WHOIS "
                             "(es. \"Example Srl\"); ripetibile. Serve a riconoscere i domini "
                             "sosia registrati dall'organizzazione stessa")
    parser.add_argument("--retries", type=int, default=3,
                        help="nuovi tentativi per una richiesta senza risposta prima di "
                             "considerarla fallita (default 3)")
    parser.add_argument("--no-platforms", action="store_true",
                        help="non cercare i siti sosia sulle piattaforme di hosting gratuite")
    parser.add_argument("--output", default=os.path.join(BASE_DIR, "reports"),
                        help="cartella dei report")
    return parser.parse_args()


def validate_domain(raw):
    """
    Validate the input and parse it; exit with a clear message if invalid.

    Args:
        raw (str): domain or URL typed by the user.

    Returns:
        dict: parsed domain (see domain_parser.parse_domain()).
    """
    try:
        return domain_parser.parse_domain(raw)
    except ValueError as exc:
        sys.exit(f"Input non valido: {exc}")


def load_known_subdomains(path, registrable):
    """
    Load the company inventory of known subdomains (one per line, "#" for
    comments). Lines without the domain are completed ("www" -> "www.<domain>").

    Args:
        path (str): inventory file.
        registrable (str): legitimate registrable domain.

    Returns:
        set[str]: known hostnames (empty if the file is missing or empty).
    """
    known = set()
    if not os.path.exists(path):
        return known
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.split("#", 1)[0].strip().lower()
            if not line:
                continue
            known.add(line if line.endswith(registrable) else f"{line}.{registrable}")
    return known


def _missing(results):
    """
    Collect the errors of several module results (data that could not be
    collected), to show them as notes next to the score.

    Args:
        results (list[dict]): module results.

    Returns:
        list[str]: "module: error" strings.
    """
    return [f"{r['module']}: {e}" for r in results for e in r["errors"]]


def analyze_original(target, args):
    """
    Analyze the legitimate domain: registration data (also used as reference
    for defensive registrations), SPF/DMARC posture, favicon and the
    hostnames linked from the official home page (a lookalike linked from
    there is run by the brand itself).

    Args:
        target (dict): parsed legitimate domain.
        args (argparse.Namespace): settings.

    Returns:
        dict: {"rdap": result, "dns": result, "posture": score dict,
               "favicon": str|None, "official_hosts": set[str]}
    """
    console.phase(1, 4, "Analisi del dominio legittimo")
    rdap = rdap_lookup.check(target)
    dns = dns_checker.check_original(target)
    created = rdap["data"].get("creation_date")
    console.ok(f"registrazione: {rdap['data'].get('registrar') or '?'}"
               + (f", creato il {created:%d/%m/%Y}" if created else ""))
    # Names of the organization: given with --org and/or read from the WHOIS
    # of the legitimate domain (when not hidden for privacy).
    orgs = list(args.org)
    if rdap["data"].get("registrant"):
        orgs.append(rdap["data"]["registrant"])
    if orgs:
        console.ok("organizzazione titolare: " + ", ".join(dict.fromkeys(orgs)))
    else:
        console.warn("titolare del dominio oscurato nel WHOIS: usa --org \"Nome\" per "
                     "riconoscere i domini sosia registrati dall'organizzazione")
    console.ok(f"SPF: {'presente' if dns['data']['spf']['record'] else 'assente'}  ·  "
               f"DMARC: {dns['data']['dmarc']['p'] or 'assente'}")
    favicon, official = None, []
    if not args.skip_http:
        official = sorted(lookalike_subdomains.official_links(target["hostname"]))
        favicon = http_checker.favicon_hash(target["hostname"])
        if favicon is None and target["hostname"] != f"www.{target['registrable']}":
            favicon = http_checker.favicon_hash(f"www.{target['registrable']}")
    return {"rdap": rdap, "dns": dns, "favicon": favicon, "official_hosts": official,
            "orgs": list(dict.fromkeys(orgs)),
            "posture": scoring.score_posture(dns["signals"])}


def discover_lookalikes(target, args):
    """
    Part A discovery: generate the lookalike domains, add the lookalike
    hostnames found in the CT logs (brand or variant under other domains)
    and the sites on hosting platforms, and keep only the ones that exist.

    Args:
        target (dict): parsed legitimate domain.
        args (argparse.Namespace): settings.

    Returns:
        dict: {"live": {domain: info}, "generated": int, "free": int,
               "unknown": int, "ct_errors": [str], "ct_queries": int,
               "platform_checked": int, "platform_found": int}
    """
    console.phase(2, 4, "Parte A · Domini e sottodomini sosia")
    candidates = permutations.generate(target)
    console.info(f"{len(candidates)} varianti generate")

    ct = lookalike_subdomains.find_ct_variants(target, args.workers)
    for domain, found in ct["domains"].items():
        entry = candidates.setdefault(domain, {
            "unicode": domain_parser.to_unicode(domain), "techniques": []})
        for tech in found["techniques"]:
            if tech not in entry["techniques"]:
                entry["techniques"].append(tech)
        entry["ct_hosts"] = sorted(found["hosts"], key=len)[:10]
        entry["variants"] = found["variants"]
        # Analyze the name that actually contains the brand
        # (paypal.hondainternusa.com, not the home page of hondainternusa.com).
        entry["analyze_host"] = entry["ct_hosts"][0]
    for error in ct["errors"]:
        console.warn(error)
    if ct["queries"]:
        console.info(f"log CT: {len(ct['domains'])} domini/sottodomini con il marchio "
                     f"o una sua variante ({ct['queries']} ricerche)")

    platforms = {"sites": {}, "checked": 0, "uncertain": 0}
    if not args.no_platforms:
        platforms = lookalike_subdomains.find_platform_sites(target, args.workers)
        for host, site in platforms["sites"].items():
            entry = candidates.setdefault(host, {
                "unicode": domain_parser.to_unicode(host), "techniques": []})
            for tech in site["techniques"]:
                if tech not in entry["techniques"]:
                    entry["techniques"].append(tech)
            entry["platform"] = site["platform"]
            entry.setdefault("analyze_host", host)
        console.info(f"piattaforme di hosting: {len(platforms['sites'])} siti sosia su "
                     f"{platforms['checked']} nomi controllati"
                     + (f" ({platforms['uncertain']} senza risposta)"
                        if platforms["uncertain"] else ""))

    # For CT matches check the host that will actually be analyzed.
    states = run_parallel(
        lambda d: dns_checker.exists(candidates[d].get("analyze_host", d)),
        candidates.keys(), args.workers, "filtro DNS")
    live = {d: candidates[d] for d, s in states.items() if s == "yes"}
    console.ok(f"{len(live)} domini e siti sosia esistenti")
    return {"live": live, "generated": len(candidates),
            "free": sum(1 for s in states.values() if s == "no"),
            "unknown": sum(1 for s in states.values() if s not in ("yes", "no")),
            "ct_errors": ct["errors"], "ct_queries": ct["queries"],
            "platform_checked": platforms["checked"],
            "platform_found": len(platforms["sites"])}


def analyze_lookalike(domain, info, context, args):
    """
    Full analysis of one existing lookalike domain.

    Args:
        domain (str): ASCII domain.
        info (dict): {"unicode", "techniques", ...} from discovery.
        context (dict): {"registrable", "name", "favicon", "official_hosts"}
            of the brand.
        args (argparse.Namespace): settings.

    Returns:
        dict: {"domain", "unicode", "techniques", "results": [module
               results], "score": score dict}
    """
    host = info.get("analyze_host", domain)
    target = domain_parser.parse_domain(host)
    platform_name = target["platform"] or info.get("platform")
    results = []
    if platform_name:
        # Site on a shared platform: registration data of the platform
        # (e.g. pages.dev) says nothing about who created the site.
        platform = new_result("platform")
        add_signal(platform, "hosted_on_platform",
                   f"Ospitato sulla piattaforma gratuita {platform_name}: chiunque può "
                   "creare il sito in pochi minuti, con HTTPS valido e su un dominio "
                   "di cui i filtri si fidano")
        results.append(platform)
    else:
        results.append(rdap_lookup.check(target, {"registrable": context["registrable"],
                                                  "orgs": context.get("orgs")}))
    results += [dns_checker.check(target, context["registrable"]),
                cert_checker.check(target)]
    if not args.skip_http:
        results.append(http_checker.check(target, context))
    signals = scoring.technique_signals(info["techniques"],
                                        permutations.TECHNIQUE_DESCRIPTIONS)
    if target["subdomain"] and context["name"] in target["subdomain"]:
        signals.append({"id": "brand_in_subdomain",
                        "reason": f"Il marchio è usato come sottodominio di un altro dominio "
                                  f"({target['hostname']}): l'utente legge il marchio e si fida"})
    elif target["subdomain"] and info.get("variants"):
        signals.append({"id": "variant_in_subdomain",
                        "reason": f"Una variante del marchio ({', '.join(info['variants'][:3])}) "
                                  f"è usata come sottodominio di un altro dominio "
                                  f"({target['unicode']})"})
    official = context.get("official_hosts") or set()
    if host in official or domain in official:
        signals.append({"id": "linked_from_brand",
                        "reason": f"Il sito ufficiale {context['registrable']} contiene un "
                                  "link a questo indirizzo: è gestito dall'organizzazione"})
    for res in results:
        signals.extend(s for s in res["signals"]
                       if not (platform_name and s["id"] in PLATFORM_IGNORED))
    # The domain already passed the DNS existence filter: a WHOIS saying
    # "not registered" is wrong (e.g. restricted ccTLD WHOIS servers).
    signals = [s for s in signals if s["id"] != "not_registered"]
    return {"domain": host, "unicode": domain_parser.to_unicode(host),
            "techniques": info["techniques"], "ct_hosts": info.get("ct_hosts", []),
            "variants": info.get("variants", []), "platform": platform_name,
            "results": results, "signals": signals,
            "score": scoring.score(signals, missing=_missing(results))}


def mark_shared_infrastructure(lookalikes):
    """
    Hint (0 points): a lookalike with the same IP address AND the same
    nameservers of a domain already recognized as the brand's own is most
    likely registered by the same organization (e.g. the forgotten .it
    next to the defensive .net/.org). Only a hint, because on shared
    hosting many unrelated customers share IP and nameservers; it changes
    the verdict only for domains with an exploitable problem (they become
    "DA CORREGGERE" instead of an external threat).

    Args:
        lookalikes (list[dict]): analyzed lookalikes (updated in place).

    Returns:
        None
    """
    def infra(item):
        """
        IP addresses and nameservers of a lookalike.

        Args:
            item (dict): analyzed lookalike.

        Returns:
            tuple: (set of IPs, frozenset of nameservers)
        """
        dns = next((r["data"] for r in item["results"] if r["module"] == "dns"), {})
        return (set(dns.get("A", [])),
                frozenset(n.rstrip(".").lower() for n in dns.get("NS", [])))

    owned = [i for i in lookalikes if i["score"]["verdict"] == "DIFENSIVO (del marchio)"
             and not i.get("platform")]
    for item in lookalikes:
        if item in owned or item.get("platform"):
            continue
        ips, ns = infra(item)
        if not ips or not ns:
            continue
        twin = next((o for o in owned if infra(o)[1] == ns and infra(o)[0] & ips), None)
        if twin:
            item["signals"].append({
                "id": "same_infra_as_brand_domains",
                "reason": f"Stesso IP e stessi nameserver di {twin['domain']}, già "
                          "riconosciuto come dell'organizzazione: probabilmente registrato "
                          "dalla stessa organizzazione (da verificare nel WHOIS)"})
            item["score"] = scoring.score(item["signals"], missing=_missing(item["results"]))


def _subdomain_alive(host):
    """
    A subdomain is worth analyzing if it has an address OR a CNAME (a CNAME
    to a deleted service is exactly the takeover case, and it fails A lookup).

    Args:
        host (str): subdomain.

    Returns:
        bool: True if alive or dangling.
    """
    status, _, _ = dns_checker.query(host, "A")
    if status == "ok":
        return True
    status, cname, _ = dns_checker.query(host, "CNAME")
    return status == "ok" and bool(cname)


def discover_subdomains(target, args):
    """
    Part B discovery: subdomains from passive public sources (CT logs,
    HackerTarget, Anubis, Wayback Machine) and, only if requested with
    --bruteforce, from a DNS brute force; keeps the ones that resolve (or
    have a CNAME).

    Args:
        target (dict): parsed legitimate domain.
        args (argparse.Namespace): settings.

    Returns:
        dict: {"alive": [hosts], "sources": {host: [sources]},
               "ct_source": str|None, "wildcard_ips": [str], "errors": [str],
               "total_seen": int}
    """
    console.phase(3, 4, "Parte B · Sottodomini")
    sources = {}
    ct = ct_discovery.find_subdomains(target)
    for host in ct["data"]["subdomains"]:
        sources.setdefault(host, []).append("CT")
    if ct["data"]["source"]:
        console.info(f"log CT ({ct['data']['source']}): {len(ct['data']['subdomains'])} nomi")
    else:
        console.warn("log CT non disponibili: " + "; ".join(ct["errors"]))
    errors = list(ct["errors"])
    passive = passive_sources.collect_subdomains(target)
    for host, names in passive["subdomains"].items():
        sources.setdefault(host, []).extend(names)
    for name, number in passive["counts"].items():
        console.info(f"{name}: {number} nomi")
    for name, error in passive["errors"].items():
        console.warn(f"{name} non disponibile: {error}")
        errors.append(f"{name}: {error}")
    wildcard = []
    if args.bruteforce:
        brute = subdomain_enum.bruteforce(target["registrable"], args.workers)
        wildcard = brute["wildcard_ips"]
        for host in brute["found"]:
            sources.setdefault(host, []).append("brute force")
        console.info(f"brute force DNS: {len(brute['found'])} trovati"
                     + (" (wildcard DNS rilevato)" if wildcard else ""))
    alive_map = run_parallel(_subdomain_alive, sources.keys(), args.workers,
                             "risoluzione sottodomini")
    alive = sorted(h for h, ok in alive_map.items() if ok is True)
    return {"alive": alive, "sources": sources, "ct_source": ct["data"]["source"],
            "wildcard_ips": wildcard, "errors": errors,
            "passive_counts": passive["counts"], "bruteforce": args.bruteforce,
            "total_seen": len(sources)}


def analyze_subdomain(host, context, known, deep, args):
    """
    Analysis of one subdomain of the legitimate domain.

    Args:
        host (str): subdomain.
        context (dict): brand context.
        known (set[str]): inventory of known subdomains (may be empty).
        deep (bool): also check certificate and web page.
        args (argparse.Namespace): settings.

    Returns:
        dict: {"host", "results", "score", "a", "cname"}
    """
    target = domain_parser.parse_domain(host)
    inventory = new_result("inventory")
    # Split "dev-api2.old" into tokens ["dev", "api2", "old"], ignore digits.
    tokens = {t.rstrip("0123456789") for t in re.split(r"[.-]", target["subdomain"])}
    hits = [w for w in FORGOTTEN_WORDS if w in tokens]
    if hits:
        add_signal(inventory, "forgotten_name",
                   f"Nome tipico di ambienti di test/dimenticati ({', '.join(hits)})")
    if known and host not in known:
        add_signal(inventory, "unknown_subdomain",
                   "Non presente nell'inventario dei sottodomini noti: servizio "
                   "dimenticato o creato da terzi (domain shadowing)")

    results = [inventory, takeover_check.check(target)]
    if deep:
        results.append(cert_checker.check(target, own_asset=True))
        if not args.skip_http:
            results.append(http_checker.check(target, context, own_asset=True))
    _, a_records, _ = dns_checker.query(host, "A")
    signals = [s for r in results for s in r["signals"]]
    return {"host": host, "results": results, "a": a_records,
            "cname": results[1]["data"]["cname_chain"],
            "score": scoring.score(signals, own_asset=True, missing=_missing(results))}


def run_checks(target, args):
    """
    Run the whole analysis: original domain, part A, part B. The analysis
    of the single domains/subdomains runs in parallel threads.

    Args:
        target (dict): parsed legitimate domain.
        args (argparse.Namespace): settings.

    Returns:
        dict: everything report.build_pdf() needs.
    """
    started = time.time()
    original = analyze_original(target, args)
    context = {"registrable": target["registrable"], "name": target["name"],
               "favicon": original["favicon"], "orgs": original["orgs"],
               "official_hosts": original["official_hosts"]}

    discovery = discover_lookalikes(target, args)
    live = sorted(discovery["live"].items(),
                  key=lambda kv: (min(PRIORITY.get(t, 9) for t in kv[1]["techniques"]), kv[0]))
    if len(live) > args.max_domains:
        console.warn(f"{len(live)} domini registrati: analizzo i primi {args.max_domains} "
                     "(usa --max-domains per cambiare)")
    to_analyze = dict(live[:args.max_domains])
    analyzed = run_parallel(
        lambda d: analyze_lookalike(d, to_analyze[d], context, args),
        to_analyze.keys(), args.workers, "domini e siti sosia")
    lookalikes = [v for v in analyzed.values() if isinstance(v, dict)]
    mark_shared_infrastructure(lookalikes)
    failed_a = [f"{d}: {v}" for d, v in analyzed.items() if not isinstance(v, dict)]

    subs = discover_subdomains(target, args)
    known = load_known_subdomains(args.known_subdomains, target["registrable"])
    deep = set(subs["alive"][:args.max_subdomains])
    console.ok(f"{len(subs['alive'])} sottodomini attivi")
    analyzed_b = run_parallel(
        lambda h: analyze_subdomain(h, context, known, h in deep, args),
        subs["alive"], args.workers, "sottodomini")
    subdomains = [v for v in analyzed_b.values() if isinstance(v, dict)]
    failed_b = [f"{h}: {v}" for h, v in analyzed_b.items() if not isinstance(v, dict)]
    for sub in subdomains:
        sub["sources"] = subs["sources"].get(sub["host"], [])

    lookalikes.sort(key=lambda x: -x["score"]["score"])
    subdomains.sort(key=lambda x: -x["score"]["score"])
    return {
        "target": target, "original": original, "generated_at": datetime.now(),
        "duration": time.time() - started, "settings": vars(args),
        "part_a": {"lookalikes": lookalikes, "generated": discovery["generated"],
                   "live": len(discovery["live"]), "free": discovery["free"],
                   "unknown": discovery["unknown"], "ct_errors": discovery["ct_errors"],
                   "ct_queries": discovery["ct_queries"],
                   "platform_checked": discovery["platform_checked"],
                   "platform_found": discovery["platform_found"],
                   "failed": failed_a},
        "part_b": {"subdomains": subdomains, "total_seen": subs["total_seen"],
                   "passive_counts": subs["passive_counts"],
                   "bruteforce": subs["bruteforce"],
                   "ct_source": subs["ct_source"], "wildcard_ips": subs["wildcard_ips"],
                   "errors": subs["errors"], "inventory_size": len(known),
                   "failed": failed_b},
    }


SUMMARY_MAX_RISKY = 10   # ALTO/MEDIO rows shown in the terminal summary
SUMMARY_MAX_LOW = 10     # BASSO rows shown after them


def _summary_items(items):
    """
    Rows of the terminal summary: every ALTO/MEDIO first (up to
    SUMMARY_MAX_RISKY), then the BASSO ones with at least 1 point (up to
    SUMMARY_MAX_LOW), so low findings are shown even when there are risky
    ones. DIFENSIVO/NON REGISTRATO and 0-point items are only counted.

    Args:
        items (list[dict]): analyzed items, sorted by score.

    Returns:
        list[dict]: items to print.
    """
    risky = [i for i in items if i["score"]["verdict"] in
             ("ALTO", scoring.FIX_VERDICT, "MEDIO")]
    low = [i for i in items if i["score"]["verdict"] == "BASSO" and i["score"]["score"] > 0]
    return risky[:SUMMARY_MAX_RISKY] + low[:SUMMARY_MAX_LOW]


def _print_hidden(items, shown):
    """
    Tell how many findings with points were left out of the terminal list.

    Args:
        items (list[dict]): all analyzed items.
        shown (list[dict]): items already printed.

    Returns:
        None
    """
    hidden = sum(1 for i in items if i["score"]["score"] > 0
                 and i["score"]["verdict"] in ("ALTO", scoring.FIX_VERDICT, "MEDIO", "BASSO")
                 ) - len(shown)
    if hidden > 0:
        print(console.style(f"  … e altri {hidden} nel report PDF", "grey"))


def print_summary(data):
    """
    Print the final summary on the terminal: email spoofing posture,
    counters per verdict and the riskiest lookalikes and subdomains, each
    with its main reason.

    Args:
        data (dict): output of run_checks().

    Returns:
        None
    """
    a, b = data["part_a"], data["part_b"]
    lk, sb = a["lookalikes"], b["subdomains"]

    def count(items, verdict):
        """
        Count the items with a given verdict.

        Args:
            items (list[dict]): analyzed domains or subdomains.
            verdict (str): verdict to count.

        Returns:
            int: number of matches.
        """
        return sum(1 for i in items if i["score"]["verdict"] == verdict)

    def main_reason(item):
        """
        The heaviest positive reason of an item, shown under its row.

        Args:
            item (dict): analyzed domain or subdomain.

        Returns:
            str: reason text ("" if none).
        """
        positive = [r for p, r in item["score"]["reasons"] if p > 0]
        return positive[0] if positive else ""

    posture = data["original"]["posture"]
    console.section(f"RISULTATO  ·  {data['target']['registrable']}")
    print(f"  Spoofing email (SPF/DMARC)  {console.badge(posture['verdict'])}  "
          f"{posture['score']}/10")
    for _, reason in posture["reasons"][:2]:
        console.detail_lines(reason, 30)

    console.section(f"Parte A · Domini e sottodomini sosia   ({a['generated']} nomi, "
                    f"{a['live']} esistenti)")
    console.counters([("ALTO", count(lk, "ALTO")),
                      (scoring.FIX_VERDICT, count(lk, scoring.FIX_VERDICT)),
                      ("MEDIO", count(lk, "MEDIO")),
                      ("BASSO", count(lk, "BASSO")),
                      ("DIFENSIVO (del marchio)", count(lk, "DIFENSIVO (del marchio)"))])
    print()
    shown = _summary_items(lk)
    for item in shown:
        console.row(item["score"]["score"], item["score"]["verdict"],
                    item["unicode"] if item["unicode"] == item["domain"]
                    else f"{item['unicode']} ({item['domain']})", main_reason(item))
    _print_hidden(lk, shown)
    if not lk:
        print("  Nessun dominio sosia registrato.")

    console.section(f"Parte B · Sottodomini   ({b['total_seen']} trovati, {len(sb)} attivi)")
    console.counters([("ALTO", count(sb, "ALTO")), ("MEDIO", count(sb, "MEDIO")),
                      ("BASSO", sum(1 for i in sb if i["score"]["verdict"] == "BASSO"
                                    and i["score"]["score"] > 0))])
    print()
    shown_b = _summary_items(sb)
    for item in shown_b:
        console.row(item["score"]["score"], item["score"]["verdict"], item["host"],
                    main_reason(item))
    _print_hidden(sb, shown_b)
    if not shown_b:
        print("  Nessun sottodominio con rilievi.")


def _json_default(obj):
    """
    Make datetimes and other objects JSON serializable for the raw dump.

    Args:
        obj (object): value json cannot serialize by itself.

    Returns:
        str: string representation.
    """
    return obj.isoformat() if hasattr(obj, "isoformat") else str(obj)


def main():
    """
    Coordinate the whole analysis:
    input -> validation -> parsing -> checks (threads) -> scoring -> report.

    Returns:
        None: writes reports/<domain>_<timestamp>.pdf and .json.
    """
    args = parse_args()
    utils.RETRIES = max(0, args.retries)
    target = validate_domain(args.domain)
    console.banner(target)
    data = run_checks(target, args)

    os.makedirs(args.output, exist_ok=True)
    stamp = data["generated_at"].strftime("%Y%m%d_%H%M%S")
    base = os.path.join(args.output, f"{target['registrable']}_{stamp}")
    console.phase(4, 4, "Report")
    with open(base + ".json", "w", encoding="utf-8") as fh:
        json.dump(data, fh, default=_json_default, ensure_ascii=False, indent=1)
    report.build_pdf(data, base + ".pdf")
    console.ok(f"completato in {data['duration']:.0f} secondi")
    print_summary(data)
    console.section("File generati")
    print(f"  {console.style('Report PDF ', 'bold')}  {base}.pdf")
    print(f"  {console.style('Dati JSON  ', 'bold')}  {base}.json")
    print()


if __name__ == "__main__":
    main()
