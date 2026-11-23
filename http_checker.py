"""
HTTP module: downloads the page served by the hostname and looks for
phishing indicators: redirects, CDN/reverse proxy, minimal servers, login
forms, traces of cloned pages, brand content, external resources and
favicon identical to the legitimate one.

Safety: the page is only READ. Forms are never submitted, JavaScript is
never executed (requests does not run JS: pages built by JavaScript are
only partially visible, a limit stated in the report).
"""

import hashlib
import warnings
from urllib.parse import urljoin, urlparse

import requests
import urllib3
from bs4 import BeautifulSoup, XMLParsedAsHTMLWarning

from dns_checker import exists
from domain_parser import parse_domain
from utils import USER_AGENT, RETRY_STATUS, add_signal, http_get, new_result, with_retries

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
# Some sites answer with XML (feeds, APIs): parsing it as HTML is fine for
# our checks, so the BeautifulSoup warning would only clutter the terminal.
warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)

MAX_BYTES = 2_000_000

CDN_HEADERS = {
    "cf-ray": "Cloudflare", "x-amz-cf-id": "Amazon CloudFront",
    "x-akamai-transformed": "Akamai", "x-fastly-request-id": "Fastly",
    "x-azure-ref": "Azure Front Door", "x-sucuri-id": "Sucuri",
    "x-vercel-id": "Vercel", "x-nf-request-id": "Netlify",
}
CDN_SERVER_VALUES = {"cloudflare": "Cloudflare", "akamaighost": "Akamai",
                     "cloudfront": "Amazon CloudFront", "sucuri": "Sucuri"}

# Minimal development servers: nobody serves a real bank on these. Matched
# on the FIRST product of the Server header: "Apache/2.4 ... Python/3.9"
# is a full Apache with mod_wsgi, not a Python development server.
MINIMAL_SERVERS = ("basehttp", "simplehttp", "werkzeug", "python/")

CLONE_TRACES = {
    "saved from url=": "commento 'saved from url=' lasciato dal salvataggio della pagina dal browser",
    "mirrored from": "commento 'Mirrored from' lasciato da HTTrack",
    "httrack": "traccia del tool di clonazione HTTrack",
}

PARKING_TEXTS = ["domain is for sale", "this domain may be for sale",
                 "buy this domain", "domain parking", "parked free",
                 "sedoparking", "dan.com", "afternic", "parkingcrew",
                 "questo dominio è in vendita", "hugedomains"]

# Places where phishing kits often send stolen data.
EXFIL_DESTINATIONS = {"api.telegram.org": "bot Telegram",
                      "discord.com/api/webhooks": "webhook Discord",
                      "formspree.io": "Formspree", "getform.io": "Getform",
                      "submit-form.com": "Submit-form"}


def fetch(hostname):
    """
    Request the page (HTTPS first, then HTTP), following redirects, without
    verifying the certificate (we want to see the content even if the
    certificate is invalid) and with a size limit.

    Args:
        hostname (str): host to visit.

    Returns:
        requests.Response | None: the final response, or None if unreachable.
    """
    def attempt(url):
        """
        One download attempt of url.

        Args:
            url (str): URL to request.

        Returns:
            requests.Response: response with the body already read.
        """
        resp = requests.get(url, timeout=(5, 10), verify=False,
                            allow_redirects=True, stream=True,
                            headers={"User-Agent": USER_AGENT})
        resp._content = resp.raw.read(MAX_BYTES, decode_content=True)
        return resp

    for scheme in ("https", "http"):
        url = f"{scheme}://{hostname}/"
        try:
            # Timeouts, network errors and "busy" codes (429/5xx) are
            # retried before deciding that the site does not respond.
            return with_retries(lambda: attempt(url),
                                retry_on=(requests.RequestException,
                                          urllib3.exceptions.HTTPError, OSError),
                                should_retry=lambda r: r.status_code in RETRY_STATUS)
        except (requests.RequestException, urllib3.exceptions.HTTPError, OSError):
            continue
    return None


def trace_redirects(hostname, max_hops=10):
    """
    Follow the redirects ONE HOP AT A TIME (without letting requests follow
    them) to find where a page that cannot be opened is trying to send the
    visitor. Used when fetch() fails: the browser shows "site not found",
    but the first server did answer with a redirect to a name that does
    not exist, possibly a domain that anyone can register (redirect
    hijacking, e.g. example-academy.it -> academy-example.it).

    Args:
        hostname (str): host to visit.
        max_hops (int): maximum redirects to follow (loop protection).

    Returns:
        dict | None: {"chain": [urls], "dead_url": str, "dead_host": str,
                      "dead_registrable": str|None, "registrable_free": bool}
                     when a redirect points to a name that does not exist;
                     None if there is no such redirect.
    """
    for scheme in ("https", "http"):
        url, chain = f"{scheme}://{hostname}/", []
        try:
            for _ in range(max_hops):
                resp = http_get(url, timeout=(5, 10), verify=False, allow_redirects=False)
                chain.append(url)
                location = resp.headers.get("Location")
                if not (300 <= resp.status_code < 400 and location):
                    return None  # the chain ends on a real page
                url = _safe_join(url, location)
                host = (urlparse(url).hostname or "").lower()
                if not host:
                    return None
                if exists(host) == "no":
                    reg = _registrable(host)
                    return {"chain": chain + [url], "dead_url": url, "dead_host": host,
                            "dead_registrable": reg,
                            "registrable_free": bool(reg) and _is_free(reg)}
        except requests.RequestException:
            continue  # this scheme gets no answer: try the other one
    return None


def _is_free(domain):
    """
    Is a registrable domain free to register? The DNS must say NXDOMAIN AND
    the registry (RDAP/WHOIS) must not say "registered": a domain can be
    registered without DNS, and calling it free would be a false alarm.

    Args:
        domain (str): registrable domain.

    Returns:
        bool: True if nobody owns it.
    """
    import rdap_lookup  # local import: rdap_lookup is not needed elsewhere here
    if exists(domain) != "no":
        return False
    return rdap_lookup.lookup(parse_domain(domain))["registered"] is not True


def _registrable(url_or_host):
    """
    Registrable domain of a URL or hostname, or None if not parseable.

    Args:
        url_or_host (str): URL or hostname.

    Returns:
        str | None: registrable domain.
    """
    try:
        host = urlparse(url_or_host).hostname if "://" in url_or_host else url_or_host
        return parse_domain(host)["registrable"] if host else None
    except ValueError:  # malformed URL, e.g. "http://[broken"
        return None


def _safe_join(base, value):
    """
    urljoin() that does not raise on malformed links found in the page.

    Args:
        base (str): page URL.
        value (str): href/src/action value.

    Returns:
        str: absolute URL, or "" if the link is malformed.
    """
    try:
        return urljoin(base, value)
    except ValueError:
        return ""


def analyze_redirects(response, target, brand):
    """
    Analyze the redirect chain and where it ends.

    Args:
        response (requests.Response): output of fetch().
        target (dict): parsed hostname visited.
        brand (str | None): legitimate registrable domain.

    Returns:
        dict: {"chain": [urls], "final_url": str, "final_registrable": str|None}
    """
    chain = [r.url for r in response.history] + [response.url]
    return {"chain": chain, "final_url": response.url,
            "final_registrable": _registrable(response.url)}


def detect_cdn(response):
    """
    Detect a CDN / reverse proxy in front of the site. Neutral signal: it
    hides the real server IP, used both by legitimate and malicious sites.

    Args:
        response (requests.Response): output of fetch().

    Returns:
        str | None: CDN name.
    """
    for header, name in CDN_HEADERS.items():
        if header in response.headers:
            return name
    server = response.headers.get("Server", "").lower()
    for value, name in CDN_SERVER_VALUES.items():
        if value in server:
            return name
    return None


def analyze_server_header(response):
    """
    Look for minimal HTTP servers (e.g. Python BaseHTTP used by the
    Social-Engineer Toolkit) and malformed headers ("Content_type" with an
    underscore, also typical of SET).

    Args:
        response (requests.Response): output of fetch().

    Returns:
        dict: {"server": str, "minimal": bool, "malformed": [header names]}
    """
    server = response.headers.get("Server", "")
    minimal = server.lower().strip().startswith(MINIMAL_SERVERS)
    malformed = [h for h in response.headers if "_" in h]
    return {"server": server, "minimal": minimal, "malformed": malformed}


def detect_login_form(soup, page_registrable):
    """
    Find forms with a password field and where they send the data.

    Args:
        soup (BeautifulSoup): parsed page.
        page_registrable (str): registrable domain of the final page.

    Returns:
        dict: {"login_form": bool, "external_actions": [registrable domains]}
    """
    login, external = False, set()
    for form in soup.find_all("form"):
        if form.find("input", attrs={"type": "password"}):
            login = True
        action = (form.get("action") or "").strip()
        if action.startswith(("http://", "https://", "//")):
            reg = _registrable(action if "://" in action else "https:" + action)
            if reg and reg != page_registrable:
                external.add(reg)
    if not login and soup.find("input", attrs={"type": "password"}):
        login = True
    return {"login_form": login, "external_actions": sorted(external)}


def detect_clone_traces(html, soup):
    """
    Find traces of a cloned page and meta refresh redirects.

    Args:
        html (str): raw page.
        soup (BeautifulSoup): parsed page.

    Returns:
        dict: {"traces": [descriptions], "meta_refresh": str|None}
    """
    low = html.lower()
    traces = [desc for text, desc in CLONE_TRACES.items() if text in low]
    meta = soup.find("meta", attrs={"http-equiv": lambda v: v and v.lower() == "refresh"})
    target = None
    if meta and "url=" in (meta.get("content") or "").lower():
        target = meta["content"].split("=", 1)[1].strip(" '\"")
    return {"traces": traces, "meta_refresh": target}


def detect_brand_content(soup, brand_name, own_domain=None):
    """
    Check whether the page title or visible text mentions the brand.

    Args:
        soup (BeautifulSoup): parsed page.
        brand_name (str): label of the legitimate domain (e.g. "paypal").
        own_domain (str | None): registrable domain of the visited page,
            ignored inside the title.

    Returns:
        dict: {"title": str, "brand_in_title": bool, "brand_in_text": bool}
    """
    title = soup.title.get_text(strip=True) if soup.title else ""
    text = soup.get_text(" ", strip=True).lower()[:50000]
    name = brand_name.lower()
    # "Welcome to unipd.org" on unipd.org only repeats its own domain name
    # (typical of parking/hosting pages), it does not imitate the brand.
    clean_title = title.lower()
    if own_domain:
        clean_title = clean_title.replace(own_domain.lower(), "")
    return {"title": title[:150], "brand_in_title": name in clean_title,
            "brand_in_text": name in text}


def extract_external_resources(soup, base_url, page_registrable, brand):
    """
    Shallow crawl (depth 1, no extra requests): list the domains that links,
    images, scripts, CSS and form actions of the page point to. Flags
    resources loaded from the legitimate brand and known data exfiltration
    destinations (e.g. Telegram bots).

    Args:
        soup (BeautifulSoup): parsed page.
        base_url (str): final URL of the page (to resolve relative links).
        page_registrable (str): registrable domain of the page.
        brand (str | None): legitimate registrable domain.

    Returns:
        dict: {"external_domains": [str], "brand_resources": int,
               "exfiltration": [descriptions]}
    """
    attrs = (("a", "href"), ("link", "href"), ("img", "src"),
             ("script", "src"), ("iframe", "src"), ("form", "action"))
    domains, brand_resources, exfil = set(), 0, set()
    for tag, attr in attrs:
        for element in soup.find_all(tag):
            value = element.get(attr)
            if not value or value.startswith(("#", "mailto:", "javascript:", "data:")):
                continue
            url = _safe_join(base_url, value)
            if not url:
                continue
            for needle, desc in EXFIL_DESTINATIONS.items():
                if needle in url:
                    exfil.add(desc)
            reg = _registrable(url)
            if reg and reg != page_registrable:
                domains.add(reg)
                if brand and reg == brand and tag != "a":
                    brand_resources += 1
    for script in soup.find_all("script"):
        code = script.string or ""
        for needle, desc in EXFIL_DESTINATIONS.items():
            if needle in code:
                exfil.add(desc)
    return {"external_domains": sorted(domains), "brand_resources": brand_resources,
            "exfiltration": sorted(exfil)}


def favicon_hash(hostname, soup=None, base_url=None):
    """
    Download the favicon and return its MD5 hash. Identical favicons mean
    the image was copied from (or proxied to) the legitimate site.

    Args:
        hostname (str): host.
        soup (BeautifulSoup | None): parsed page, to find <link rel=icon>.
        base_url (str | None): page URL for relative paths.

    Returns:
        str | None: MD5 hex digest, or None if not available.
    """
    url = f"https://{hostname}/favicon.ico"
    if soup is not None:
        for link in soup.find_all("link"):
            rel = link.get("rel") or []
            rel = " ".join(rel) if isinstance(rel, list) else rel
            if "icon" in rel.lower() and link.get("href"):
                url = _safe_join(base_url or f"https://{hostname}/", link["href"]) or url
                break
    try:
        resp = http_get(url, timeout=8, verify=False)
        if resp.status_code == 200 and resp.content and "html" not in resp.headers.get("Content-Type", ""):
            return hashlib.md5(resp.content).hexdigest()
    except requests.RequestException:
        pass
    return None


def check(target, context=None, own_asset=False):
    """
    Full HTTP analysis of a hostname.

    Args:
        target (dict): parsed hostname.
        context (dict | None): {"registrable": legitimate domain,
            "name": brand label, "favicon": legitimate favicon hash}.
        own_asset (bool): True for subdomains of the legitimate domain.

    Returns:
        dict: common result; data = status code, redirects, server, CDN,
              title, forms, external domains...; signals such as
              login_form, clone_traces, favicon_match, exfiltration,
              redirect_to_brand, parked, minimal_server, cdn.
    """
    result = new_result("http")
    context = context or {}
    brand, brand_name = context.get("registrable"), context.get("name", "")
    resp = fetch(target["hostname"])
    if resp is None:
        result["data"] = {"reachable": False}
        broken = trace_redirects(target["hostname"])
        if broken is None:
            result["errors"].append("pagina non raggiungibile (assenza di dati, non prova "
                                    "di sicurezza)")
            return result
        result["data"]["redirect_chain"] = broken["chain"]
        result["data"]["final_url"] = broken["dead_url"]
        if broken["registrable_free"]:
            add_signal(result, "redirect_to_unregistered",
                       f"Reindirizza a {broken['dead_url']}, ma il dominio "
                       f"{broken['dead_registrable']} NON è registrato: chiunque può "
                       "comprarlo e ricevere tutti i visitatori (redirect hijacking)")
        else:
            add_signal(result, "redirect_broken",
                       f"Reindirizza a {broken['dead_url']}, che non esiste (il dominio "
                       f"{broken['dead_registrable']} è registrato): pagina rotta, non "
                       "sfruttabile da terzi")
        return result

    html = resp.text if resp.content else ""
    soup = BeautifulSoup(html, "html.parser")
    redirects = analyze_redirects(resp, target, brand)
    page_reg = redirects["final_registrable"] or target["registrable"]
    server = analyze_server_header(resp)
    cdn = detect_cdn(resp)
    forms = detect_login_form(soup, page_reg)
    clone = detect_clone_traces(html, soup)
    content = (detect_brand_content(soup, brand_name, target["registrable"])
               if brand_name else {})
    resources = extract_external_resources(soup, resp.url, page_reg, brand)
    parked = any(p in html.lower() for p in PARKING_TEXTS)

    result["data"] = {"reachable": True, "status_code": resp.status_code,
                      **redirects, **server, "cdn": cdn, **forms, **clone,
                      **content, **resources, "parked": parked}

    # Redirects
    if brand and redirects["final_registrable"] == brand and not own_asset:
        add_signal(result, "redirect_to_brand",
                   f"Reindirizza al sito legittimo {brand}: tipico delle registrazioni "
                   "difensive (ma usato anche per sembrare autentici)")
    elif (redirects["final_registrable"]
          and redirects["final_registrable"] != target["registrable"]):
        add_signal(result, "redirect_external",
                   f"Reindirizza verso un altro dominio: {redirects['final_registrable']}")

    if cdn:
        add_signal(result, "cdn",
                   f"Dietro {cdn}: l'IP reale del server è nascosto, dati di hosting "
                   "non affidabili (segnale neutro)")
    # Kit fingerprints (SET and similar) only make sense on lookalikes.
    if server["minimal"] and not own_asset:
        add_signal(result, "minimal_server",
                   f"Server HTTP minimale ({server['server']}): non usato da siti reali")
    if server["malformed"] and not own_asset:
        add_signal(result, "malformed_header",
                   f"Header HTTP malformati ({', '.join(server['malformed'])}), tipici "
                   "di kit come il Social-Engineer Toolkit")
    if parked:
        add_signal(result, "parked", "Pagina di parcheggio / dominio in vendita")

    if forms["login_form"]:
        add_signal(result, "login_form" if not own_asset else "login_form_own",
                   "Pagina con modulo di login (campo password)")
    if forms["external_actions"]:
        add_signal(result, "form_external_action",
                   f"Il modulo invia i dati a un altro dominio: {', '.join(forms['external_actions'])}")
    for trace in clone["traces"]:
        add_signal(result, "clone_traces", f"Pagina clonata: {trace}")
    refresh_to_brand = (clone["meta_refresh"] and brand and not own_asset
                        and page_reg != brand
                        and _registrable(_safe_join(resp.url, clone["meta_refresh"])) == brand)
    if refresh_to_brand and forms["login_form"]:
        # Login page that sends the victim to the real site after the
        # credentials are stolen (pattern of the SET credential harvester).
        add_signal(result, "meta_refresh_brand",
                   "Modulo di login + meta-refresh verso il sito legittimo "
                   "(rimanda la vittima al sito vero dopo il furto)")
    elif refresh_to_brand:
        add_signal(result, "redirect_to_brand",
                   f"Pagina che rimanda (meta-refresh) al sito legittimo {brand}: tipico "
                   "delle registrazioni difensive")

    if content.get("brand_in_title") and not own_asset and page_reg != brand:
        add_signal(result, "brand_in_title",
                   f"Il titolo della pagina cita il marchio: \"{content['title']}\"")
    if resources["brand_resources"] and not own_asset and page_reg != brand:
        add_signal(result, "brand_resources",
                   f"Carica {resources['brand_resources']} risorse (immagini/CSS/script) "
                   f"direttamente da {brand}: pagina copiata dal sito vero")
    for desc in resources["exfiltration"]:
        add_signal(result, "exfiltration",
                   f"Riferimenti a {desc}: destinazione tipica dei dati rubati dai kit di phishing")

    if context.get("favicon") and not own_asset and page_reg != brand:
        fav = favicon_hash(target["hostname"], soup, resp.url)
        result["data"]["favicon"] = fav
        if fav and fav == context["favicon"]:
            add_signal(result, "favicon_match",
                       "Favicon identica a quella del sito legittimo")
    return result
