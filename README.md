# Phishing Domain Analyzer

Command-line tool (Python 3) for the **blue team**. It takes **a single input**, the
legitimate domain to protect, and answers two questions:

1. **Who is imitating me from the outside?** (Part A, lookalike domains and subdomains):
   it finds the names that look like mine but belong to someone else (one letter changed,
   Unicode characters, the brand inside another domain, a site on a free platform) and
   says, for each one, **how dangerous it is from 0 to 10** and **why**.
2. **Which of my subdomains can I not trust?** (Part B, subdomains): it finds the
   subdomains of my domain and flags the risky ones (takeover, forgotten, unknown,
   invalid certificates).

It also checks whether the legitimate domain can be **spoofed by email** (SPF/DMARC).
The result is a **PDF report**, with the raw data also saved as JSON.

> The code, comments and documentation are in English; the program output (terminal
> and PDF report) is in Italian. Verdict names such as `ALTO`, `MEDIO`, `BASSO` are
> shown below exactly as the program prints them.

---

## Requirements

- **Python 3.9 or later** (`python3 --version`)
- Internet connection (DNS, RDAP/WHOIS, Certificate Transparency logs, analyzed sites)
- Recommended: a Unicode font, to print domains with Cyrillic or Greek letters in the
  PDF. The program looks for DejaVu Sans, Droid Sans, Open Sans or Liberation Sans; if
  none is found it uses Helvetica and non-Latin characters are replaced by `?`.
  - Debian / Ubuntu / Kali: `sudo apt install fonts-dejavu-core`
  - Fedora: `sudo dnf install dejavu-sans-fonts`

## Installation

1. Download the project and enter its folder (the one containing `main.py`):

   ```bash
   cd <path-to-the-project-folder>
   ```

2. Create a Python virtual environment and activate it (the libraries stay isolated in
   the project):

   ```bash
   # Linux / macOS
   python3 -m venv .venv
   source .venv/bin/activate

   # Windows (PowerShell)
   py -m venv .venv
   .venv\Scripts\Activate.ps1
   ```

3. Install the required libraries:

   ```bash
   pip install -r requirements.txt
   ```

The virtual environment must be activated (step 2, only the `activate` line) every time
a new terminal is opened. The `.venv` folder must not be copied or delivered: it is
recreated with steps 2 and 3.

## Usage

From the project folder, with the virtual environment active:

```bash
python main.py example.com
python main.py https://www.example.com/login     # a URL is accepted too
```

During the analysis the terminal shows the phases (1/4 … 4/4) with progress bars; at
the end it prints a summary with colored verdicts, the main reason for each result and
the path of the PDF report and of the JSON file with the raw data (by default in the
`reports/` folder). Colors are disabled automatically when the output is redirected to
a file, or by setting the environment variable `NO_COLOR=1`.

| Option | Effect |
|---|---|
| `--workers 30` | number of parallel threads |
| `--max-domains 150` | maximum number of existing lookalike domains analyzed in depth |
| `--max-subdomains 150` | maximum number of subdomains analyzed in depth (certificate + page) |
| `--skip-http` | do not visit web pages (faster, more cautious) |
| `--bruteforce` | **also** run DNS brute force of common subdomains (active reconnaissance: only with authorization). By default the subdomain search is **passive only** |
| `--known-subdomains file` | inventory of the known subdomains (default `data/known_subdomains.txt`) |
| `--org "Example Srl"` | name of the owning organization as it appears in WHOIS (repeatable). If the registrant of a lookalike domain matches, the domain belongs to the organization. If the WHOIS of the legitimate domain is not redacted, the name is read from there automatically |
| `--retries 3` | how many times to repeat a request that gets no answer (timeout, network error, overloaded server) before considering it failed |
| `--no-platforms` | do not search for lookalike sites on free hosting platforms |
| `--output folder` | where to save the reports (default `reports/`) |

The tool **visits potentially malicious sites** (it only reads the HTML, never runs
JavaScript and never submits forms): run it in a **virtual machine** or another isolated
environment, not on a personal workstation. With `--skip-http` no web page is visited.

---

## Pipeline

```
python main.py example.com
        │
        ▼
 main.py ── domain_parser.parse_domain()       cleans the input, rejects IPs,
        │                                      splits subdomain / domain / TLD
        │
 [1/4] LEGITIMATE DOMAIN
        ├─ rdap_lookup.check()                 registrar, creation date, nameservers
        ├─ dns_checker.check_original()        SPF / DMARC → can it be spoofed?
        ├─ http_checker.favicon_hash()         the "real" favicon, for comparisons
        └─ lookalike_subdomains.official_links()  sites linked from the official home page
        │
 [2/4] PART A - LOOKALIKE DOMAINS AND SUBDOMAINS
        ├─ permutations.generate()             hundreds of variants (typos, homoglyphs...)
        ├─ lookalike_subdomains.find_ct_variants()    names of other domains in the CT logs
        │                                              with the brand or a variant (un1pd, unіpd)
        ├─ lookalike_subdomains.find_platform_sites() brand/variants on netlify.app,
        │                                              github.io, pages.dev, wordpress.com...
        ├─ dns_checker.exists()  ── THREADS ── keeps only the existing ones
        └─ for each existing domain ── THREADS ──
              rdap_lookup · dns_checker · cert_checker · http_checker
        │
 [3/4] PART B - SUBDOMAINS
        ├─ ct_discovery.find_subdomains()      subdomains from the CT logs (crt.sh / CertSpotter)
        ├─ passive_sources.collect_subdomains()  HackerTarget, Anubis, Wayback Machine
        ├─ subdomain_enum.bruteforce()         ONLY with --bruteforce: common names (dev, vpn...)
        └─ for each live subdomain ── THREADS ──
              takeover_check · cert_checker · http_checker · inventory
        │
        ▼
 scoring.score()                               signals → components → 0-10 score + verdict
        │
        ▼
 [4/4] report.build_pdf()                      reports/<domain>_<date>.pdf + .json
```

### The common contract

Every analysis module returns **the same format**:

```python
{
    "module": "rdap",
    "data":    {...},                                  # raw data → goes into the report
    "signals": [{"id": "domain_very_recent",           # suspicious (or reassuring) fact
                 "reason": "Dominio registrato 3 giorni fa"}],
    "errors":  ["..."]                                 # what could not be verified
}
```

The modules **do not assign points**: they only report facts. All the weights live in
`scoring.py`, so the score is recalibrated by editing a single file.

### Requests without an answer

Every network request (DNS, HTTP, RDAP/WHOIS, TLS, CT logs, passive sources) that **gets
no answer** (timeout, network error, overloaded server `429`/`5xx`, SERVFAIL) is
**repeated** with growing waits (1.5 s, 3 s, 6 s...) before concluding that the name
does not exist or does not answer: `utils.with_retries()` and `utils.http_get()`, number
of attempts set with `--retries`. A **real negative answer** (NXDOMAIN, HTTP 404, closed
port) is already an answer and is not repeated.

---

## The files

| File | What it does |
|---|---|
| `main.py` | entry point: input, coordination, threads, terminal summary |
| `domain_parser.py` | normalizes the input, detects obfuscated IPs (`3232235777`), punycode ↔ Unicode, Public Suffix List (including platforms such as `pages.dev`) |
| `permutations.py` | generates the lookalikes: omission, repetition, transposition, neighbouring keys, insertion, vowels, hyphens, **ASCII homoglyphs** (`1`/`l`, `rn`/`m`), **Unicode homoglyphs** (Cyrillic → `xn--...`), bitsquatting, **combosquatting** (`brand-login`), TLD swap |
| `ct_discovery.py` | search in the **Certificate Transparency** logs (crt.sh, CertSpotter as fallback) |
| `lookalike_subdomains.py` | **lookalike subdomains**: names of other domains containing the brand or a variant of it in the CT logs (`unipd.it.verifica-account.com`, `login.un1pd.example.org`) and sites named after the brand on **free hosting platforms** (`unipd-login.pages.dev`); on platforms with wildcard DNS a site exists only if the page answers on its own name |
| `passive_sources.py` | **passive** subdomain search on public sources: HackerTarget (DNS dataset), Anubis, Wayback Machine (archived URLs) |
| `subdomain_enum.py` | DNS brute force of common subdomains, with **wildcard DNS** detection (only with `--bruteforce`) |
| `takeover_check.py` | **subdomain takeover**: CNAMEs pointing to decommissioned cloud services (S3, GitHub Pages, Heroku, Azure...) or to unregistered domains |
| `rdap_lookup.py` | **RDAP** (IANA bootstrap) with **WHOIS fallback**: age, status (hold), transfers, registrant, brand protection registrars |
| `dns_checker.py` | A/AAAA/MX/NS, Null MX, **SPF/DMARC**, fast flux, MX/NS managed by the brand |
| `cert_checker.py` | TLS certificate: recently issued, expired, invalid |
| `http_checker.py` | redirects (followed hop by hop when the page does not open), **CDN/reverse proxy**, minimal servers and malformed headers (typical of the Social-Engineer Toolkit), **login forms**, **clone traces** (`saved from url=`, HTTrack), brand in the title, resources loaded from the real site, exfiltration destinations (Telegram bots...), identical favicon, parking pages |
| `scoring.py` | components of the 0-10 score, signal weights, thresholds and verdicts |
| `report.py` | PDF (fpdf2) |
| `utils.py` | common result format, thread pool, **retries** of requests without an answer |
| `console.py` | readable terminal output: header, phases, progress bars, summary with colored verdicts (ANSI codes, no external library) |
| `data/known_subdomains.txt` | inventory of the organization's known subdomains (to be filled in) |

> Module names never match the names of the libraries they import (e.g.
> `rdap_lookup.py` imports `whois`). A file called `whois.py` would import itself.

---

## How subdomains are found

By default the search is **passive only**: it queries public sources that have already
collected this information, without ever contacting the organization to discover them.

1. **Certificate Transparency**: every public TLS certificate is written to public
   logs. Searching `%.example.com` on **crt.sh** returns every name a certificate was
   issued for, forgotten ones included. If crt.sh does not answer (it happens often),
   **CertSpotter** is used.
2. **Public DNS datasets**: **HackerTarget** and **Anubis** collect over time the names
   observed on the Internet, including those that never had a certificate. The free
   HackerTarget tier allows about 50 searches a day.
3. **Web archives**: the **Wayback Machine** keeps archived URLs; their hostnames give
   more subdomains.

Each source is optional: if one does not answer, the terminal and the report say so and
the others are used.

**Optional, only with `--bruteforce`:** DNS brute force of common names (`dev`,
`staging`, `vpn`, `old`...). This is **active** reconnaissance (DNS queries towards the
domain), to be used only on your own domain or with authorization. **Wildcard DNS** is
checked first: if a random name resolves, every name would resolve, and those answers
are discarded.

A subdomain is **not to be trusted** if:

- it has a **dangling CNAME** pointing to a decommissioned cloud service or a free domain
  → **subdomain takeover**: anyone can publish content on your subdomain;
- it is **not in the inventory** → a forgotten service, or one created by someone who
  stole access to the DNS (domain shadowing);
- it has a **test environment** name (`dev`, `test`, `old`, `staging`...);
- it has an **expired or invalid certificate**, or no HTTPS.

---

## Danger score (0-10)

The score is not a sum of clues: it answers the question **"how dangerous is this name
for the brand today?"**. Every signal belongs to a component with a maximum, so many
weak clues can never become a high risk.

**Lookalike domains and subdomains (Part A)**

| Component | Max | Example signals |
|---|---|---|
| **Similarity** of the name | 2 | Unicode/ASCII homoglyph, brand or variant as a subdomain of another domain = 2; typo, different TLD, combosquatting = 1 |
| **Readiness** for an attack | 3 | registered ≤ 30 days ago (2), ≤ 180 days ago (1), active MX (1), freshly issued certificate (1), free platform (1), server/headers of a kit such as SET (2), fast flux (2) |
| **Imitation** of the brand | 5 | clone traces (3), Telegram bot/webhook (3), identical favicon (2), resources loaded from the real site (2), brand in the title (2), **login (2) only if the page imitates the brand** |
| **Exploitability** | 8 | redirect to an **unregistered** domain (8): whoever buys it receives every visitor |

Without imitation or exploitability the score cannot exceed **5**: only a page that
pretends to be the brand, or that anyone can hijack, reaches ALTO.

When a page does not open, `http_checker.trace_redirects()` follows the redirects
**one hop at a time** to see where they lead. Example: `example-academy.it` answers
`301 → www.academy-example.it` (words swapped by mistake), a domain never registered. The
browser only shows "site not found", but whoever registers `academy-example.it`
receives all the traffic (redirect hijacking). A real company with a similar name (e.g.
`unid.it` for `unipd.it`, registered in 2002, with its own login) stays **BASSO**.

**Subdomains of the organization (Part B)**

| Component | Max | Examples |
|---|---|---|
| **Exploitability** | 9 | CNAME to a decommissioned cloud service or a free domain = 9 (takeover); redirect to a free domain = 8; CNAME to a non-existent name in a registered external domain = 2, inside your own domain = 1 (stale record, not exploitable) |
| **Exposure** | 3 | not in the inventory (2), test name (1), invalid/expired certificate (1), login (1) |

**Email spoofing**: DMARC missing 5, `p=none` 4, SPF missing 3, permissive SPF 2,
`sp=none` 1 (maximum 10).

| Level | Score | Meaning |
|---|---|---|
| **ALTO** (high) | 7-10 | probable phishing or exploitable problem |
| **MEDIO** (medium) | 4-6 | ready for an attack or weak configuration |
| **BASSO** (low) | 1-3 | similarity only or non-exploitable problem |
| **DA CORREGGERE** (to fix) | 1-10 | domain **of the organization** with an exploitable problem (e.g. redirect to a free domain): not a threat to block, but a configuration to fix |
| **DIFENSIVO** (defensive) | 0 | belongs to the brand: brand protection, brand MX/NS, redirect or link from the official site, registrant equal to the organization |

**Who owns the domain?** The program reads the **registrant** from WHOIS/RDAP (many
registries, e.g. `.it`, publish it; gTLDs such as `.com` usually redact it because of the
GDPR) and compares it with the name of the organization (`--org` or the WHOIS of the
legitimate domain). An additional hint: a lookalike with **the same IP and the same
nameservers** as a domain already recognized as DIFENSIVO probably belongs to the same
organization. Example: `example-academy.it` (registrant Example Srl, same IP/NS as
`example-academy.net`) with the broken redirect is rated **DA CORREGGERE 10/10**, not
"ALTO lookalike".

**Key principle:** the absence of a signal is not proof of safety. An unreachable page
may be **cloaking** (the kit hides the page from bots), so it is reported as "missing
data" and does not lower the score.

---

## Limits

- **Cloaking** and **JavaScript**: pages built with JS or hidden from bots are not seen.
- The generated variants are not all the possible ones.
- **crt.sh** is free but often overloaded: the brand search in the CT logs may fail (the
  report says so). Paid sources such as Censys are not used.
- The subdomain search is **passive**: it finds only names already observed by public
  sources (CT logs, DNS datasets, web archives). A subdomain never exposed may not
  appear; `--bruteforce` can look for it, only with authorization.
- Free sources have usage limits (e.g. HackerTarget: about 50 searches a day).
- Behind a **CDN** the real IP of the server is hidden.
- The weights are **heuristic**: the report supports the analyst, it is not a verdict.
- The list of hosting platforms checked is limited. A site with the exact brand name on
  a platform may be official even if the legitimate home page does not link it: verify
  it by hand.
