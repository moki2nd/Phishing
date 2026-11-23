"""
Scoring module: turns the signals produced by the check modules into a
danger score from 0 to 10 and a verdict. All the weights live here, in one
place, so they can be tuned without touching the other modules.

The score answers one question: "how dangerous is this name for the brand
TODAY?". It is not a count of clues: every signal belongs to a component
with a maximum, so many weak clues can never add up to a high score.

Lookalike domains and subdomains (part A):
    similarity   0-2  how much the name deceives the eye
    readiness    0-3  is it set up for an attack (new, email, fresh cert)?
    imitation    0-5  does the page imitate the brand or steal data?
    exploitability 0-8  can an attacker take its visitors over? (redirect
                        to a domain nobody registered)
  Without imitation or exploitability the maximum is 2 + 3 = 5 (MEDIO):
  only a page that imitates the brand, or that anyone can hijack, reaches
  ALTO. A login form counts only when the page also imitates the brand
  (any company site may have a login).

Subdomains of the legitimate domain (part B):
    exploitability 0-9  can an attacker take control of it?
    exposure       0-3  forgotten/unknown services, broken certificates

Principle: the absence of a signal is never proof of safety (an
unreachable page may be cloaking), so missing data is reported as a note,
not as a lower score.
"""

# Components: name shown in the report and maximum points.
LOOKALIKE_COMPONENTS = {"similarity": ("Somiglianza", 2),
                        "readiness": ("Predisposizione", 3),
                        "imitation": ("Imitazione", 5),
                        "exploitability": ("Sfruttabilità", 8)}
OWN_COMPONENTS = {"exploitability": ("Sfruttabilità", 9),
                  "exposure": ("Esposizione", 3)}
POSTURE_COMPONENTS = {"spoofing": ("Spoofing email", 10)}

# signal id -> (component, points). Signals not listed are informational
# (0 points, shown in the report to explain the result).
LOOKALIKE_WEIGHTS = {
    # --- similarity of the name (from permutations / CT) ---
    "technique_homoglyph-unicode": ("similarity", 2),
    "technique_homoglyph-ascii": ("similarity", 2),
    "brand_in_subdomain": ("similarity", 2),
    "variant_in_subdomain": ("similarity", 2),
    "technique_combosquatting": ("similarity", 1),
    "technique_ct-brand": ("similarity", 1),
    "technique_typo": ("similarity", 1),
    "technique_tld-swap": ("similarity", 1),
    "technique_dot-omission": ("similarity", 1),
    "technique_bitsquatting": ("similarity", 1),
    "technique_platform": ("similarity", 1),
    # --- readiness for an attack ---
    "domain_very_recent": ("readiness", 2),
    "domain_recent": ("readiness", 1),
    "recent_transfer": ("readiness", 1),
    "mx_present": ("readiness", 1),
    "cert_recent": ("readiness", 1),
    "fast_flux": ("readiness", 2),
    "hosted_on_platform": ("readiness", 1),
    "minimal_server": ("readiness", 2),
    "malformed_header": ("readiness", 2),
    # --- imitation of the brand / data theft ---
    "clone_traces": ("imitation", 3),
    "favicon_match": ("imitation", 2),
    "brand_resources": ("imitation", 2),
    "brand_in_title": ("imitation", 2),
    "exfiltration": ("imitation", 3),
    "meta_refresh_brand": ("imitation", 3),
    # counted only together with an imitation signal (see GATED)
    "login_form": ("imitation", 2),
    "form_external_action": ("imitation", 1),
    # --- someone else can take the traffic over ---
    "redirect_to_unregistered": ("exploitability", 8),
}

OWN_WEIGHTS = {
    "takeover_possible": ("exploitability", 9),
    "redirect_to_unregistered": ("exploitability", 8),
    "stale_cname_external": ("exploitability", 2),
    "stale_cname_internal": ("exploitability", 1),
    "unknown_subdomain": ("exposure", 2),
    "forgotten_name": ("exposure", 1),
    "login_form_own": ("exposure", 1),
    "cert_invalid": ("exposure", 1),
    "cert_expired": ("exposure", 1),
}

POSTURE_WEIGHTS = {
    "dmarc_missing": ("spoofing", 5),
    "dmarc_none": ("spoofing", 4),
    "spf_missing": ("spoofing", 3),
    "spf_permissive": ("spoofing", 2),
    "dmarc_sp_none": ("spoofing", 1),
}

# Signals proving the content imitates the brand: they "unlock" the gated
# ones (a login form is dangerous only on a page that pretends to be the brand).
IMITATION_PROOF = {"clone_traces", "favicon_match", "brand_resources",
                   "brand_in_title", "meta_refresh_brand", "exfiltration"}
GATED = {"login_form": "non conta: la pagina non imita il marchio",
         "form_external_action": "non conta: la pagina non imita il marchio"}

# Evidence that the domain belongs to the brand itself.
DEFENSIVE = {"brand_protection", "same_nameservers_as_brand", "registrant_is_brand",
             "redirect_to_brand", "infrastructure_of_brand", "linked_from_brand"}
# Weaker hint of ownership: used only to label exploitable domains as the
# organization's own configuration problem, never to set the score to 0.
OWNERSHIP_HINTS = {"same_infra_as_brand_domains"}
# Proof strong enough to override any imitation (the official site links it:
# an official site of course looks like the brand).
OFFICIAL = {"linked_from_brand"}

TYPO_TECHNIQUES = {"omission", "repetition", "transposition", "replacement",
                   "insertion", "vowel-swap", "hyphenation"}

# Lookalike that belongs to the organization but has an exploitable problem.
FIX_VERDICT = "DA CORREGGERE (dell'organizzazione)"

# Verdict scale (score 0-10).
HIGH_THRESHOLD = 7
MEDIUM_THRESHOLD = 4
SCALE = [("ALTO", "7-10", "Phishing probabile o problema sfruttabile da un attaccante"),
         ("MEDIO", "4-6", "Predisposto a un attacco o configurazione debole da correggere"),
         ("BASSO", "1-3", "Solo somiglianza o problema non sfruttabile"),
         (FIX_VERDICT, "1-10", "Dominio dell'organizzazione con un problema "
          "sfruttabile da correggere (es. redirect verso un dominio libero)"),
         ("DIFENSIVO (del marchio)", "0", "Appartiene all'organizzazione")]


def technique_signals(techniques, descriptions):
    """
    Turn the generation techniques of a lookalike domain into signals, so
    they are scored like the others (only the strongest typo technique
    counts once).

    Args:
        techniques (list[str]): techniques from permutations.generate().
        descriptions (dict): technique -> human readable description.

    Returns:
        list[dict]: [{"id": str, "reason": str}]
    """
    signals, typo_added = [], False
    for tech in techniques:
        if tech in TYPO_TECHNIQUES:
            if typo_added:
                continue
            typo_added = True
            sid = "technique_typo"
        else:
            sid = f"technique_{tech}"
        signals.append({"id": sid,
                        "reason": f"Nome simile: {descriptions.get(tech, tech)}"})
    return signals


def verdict_for(points):
    """
    Verdict of a 0-10 score.

    Args:
        points (int): score.

    Returns:
        str: "ALTO", "MEDIO" or "BASSO".
    """
    if points >= HIGH_THRESHOLD:
        return "ALTO"
    if points >= MEDIUM_THRESHOLD:
        return "MEDIO"
    return "BASSO"


def _compute(signals, weights, components):
    """
    Add up the points of the signals per component, each component capped
    at its maximum, the total capped at 10.

    Args:
        signals (list[dict]): signals ({"id", "reason"}).
        weights (dict): signal id -> (component, points).
        components (dict): component -> (label, maximum).

    Returns:
        tuple: (total, breakdown {component: {"label", "points", "max"}},
                reasons [(points, reason)] sorted from the heaviest)
    """
    ids = {s["id"] for s in signals}
    imitates = bool(ids & IMITATION_PROOF)
    raw = {c: 0 for c in components}
    reasons, counted, seen = [], set(), set()
    for sig in signals:
        key = (sig["id"], sig["reason"])
        if key in seen:
            continue
        seen.add(key)
        component, points = weights.get(sig["id"], (None, 0))
        reason = sig["reason"]
        if sig["id"] in GATED and not imitates and component:
            reason = f"{reason} ({GATED[sig['id']]})"
            points = 0
        # The same kind of signal adds points only once (two clone traces
        # are still one piece of evidence); every reason is shown.
        if sig["id"] in counted or component is None:
            points = 0
        counted.add(sig["id"])
        if component:
            raw[component] += points
        reasons.append((points, reason))
    breakdown = {c: {"label": label, "max": cap, "points": min(raw[c], cap)}
                 for c, (label, cap) in components.items()}
    total = min(10, sum(b["points"] for b in breakdown.values()))
    reasons.sort(key=lambda r: -r[0])
    return total, breakdown, reasons


def score(signals, own_asset=False, missing=None):
    """
    Compute the 0-10 danger score and the verdict of one domain or subdomain.

    Args:
        signals (list[dict]): every signal of the target ({"id", "reason"}).
        own_asset (bool): True for subdomains of the legitimate domain.
        missing (list[str] | None): checks that could not collect data.

    Returns:
        dict: {"score": int 0-10, "verdict": str, "breakdown": dict,
               "reasons": [(points, reason)], "notes": [str]}
    """
    weights, components = ((OWN_WEIGHTS, OWN_COMPONENTS) if own_asset
                           else (LOOKALIKE_WEIGHTS, LOOKALIKE_COMPONENTS))
    total, breakdown, reasons = _compute(signals, weights, components)
    ids = {s["id"] for s in signals}
    notes = [f"dati mancanti: {m}" for m in (missing or [])]

    owned = bool(ids & DEFENSIVE)
    if "not_registered" in ids:
        verdict, total = "NON REGISTRATO", 0
    elif (not own_asset and breakdown["exploitability"]["points"]
          and (owned or ids & OWNERSHIP_HINTS)):
        # The organization's own domain, with a problem anyone can exploit
        # (e.g. redirect to a free domain): not an external threat to
        # block, but a configuration to fix. The score stays high.
        verdict = FIX_VERDICT
    elif not own_asset and (ids & OFFICIAL or (ids & DEFENSIVE
                                               and breakdown["imitation"]["points"] == 0
                                               and breakdown["exploitability"]["points"] == 0)):
        # Owned by the brand and not imitating anything: no danger.
        verdict, total = "DIFENSIVO (del marchio)", 0
    else:
        verdict = verdict_for(total)
    return {"score": total, "verdict": verdict, "breakdown": breakdown,
            "reasons": reasons, "notes": notes}


def score_posture(signals):
    """
    Score the anti-spoofing posture of the legitimate domain (SPF/DMARC)
    on the same 0-10 scale.

    Args:
        signals (list[dict]): signals of dns_checker.check_original().

    Returns:
        dict: same format as score(); verdict is the exposure to email
              spoofing ("ALTO", "MEDIO", "BASSO").
    """
    total, breakdown, reasons = _compute(signals, POSTURE_WEIGHTS, POSTURE_COMPONENTS)
    return {"score": total, "verdict": verdict_for(total), "breakdown": breakdown,
            "reasons": reasons, "notes": []}


def breakdown_text(result):
    """
    One-line description of the components of a score, for the report
    and the terminal (e.g. "Somiglianza 1/2 · Predisposizione 0/3 · ...").

    Args:
        result (dict): output of score() or score_posture().

    Returns:
        str: components with points and maximum.
    """
    return "  ·  ".join(f"{b['label']} {b['points']}/{b['max']}"
                        for b in result.get("breakdown", {}).values())
