"""
Permutation module (part A): starting from the legitimate domain, generate
the lookalike domains an attacker could register (typosquatting, homoglyphs,
punycode, TLD swap, combosquatting, bitsquatting...).

Each candidate is labelled with the technique(s) that produced it, so the
report can explain WHY that domain looks like the original.
"""

from domain_parser import to_ascii, to_unicode

# Keys next to each other on a QWERTY keyboard (typing mistakes).
QWERTY_NEIGHBOURS = {
    "q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh",
    "u": "yij", "i": "uok", "o": "ipl", "p": "ol", "a": "qsz", "s": "awdz",
    "d": "sefx", "f": "drgc", "g": "fthv", "h": "gyjb", "j": "hukn",
    "k": "jilm", "l": "kop", "z": "asx", "x": "zdc", "c": "xfv", "v": "cgb",
    "b": "vhn", "n": "bjm", "m": "nk",
    "1": "2q", "2": "13w", "3": "24e", "4": "35r", "5": "46t", "6": "57y",
    "7": "68u", "8": "79i", "9": "80o", "0": "9p",
}

# ASCII characters (or sequences) that look like other ASCII characters.
ASCII_HOMOGLYPHS = {
    "a": ["4"], "b": ["6", "lb"], "d": ["cl"], "e": ["3"], "g": ["9", "q"],
    "i": ["1", "l"], "l": ["1", "i"], "m": ["rn", "nn"], "n": ["m"],
    "o": ["0"], "q": ["g"], "s": ["5"], "t": ["7"], "u": ["v"], "v": ["u"],
    "w": ["vv"], "z": ["2"],
}
# Multi-character sequences replaced by a single lookalike character.
ASCII_SEQUENCES = {"rn": "m", "vv": "w", "cl": "d", "nn": "m"}

# Cyrillic / Greek letters that are visually identical to Latin letters.
UNICODE_HOMOGLYPHS = {
    "a": "а", "c": "с", "d": "ԁ", "e": "е",
    "h": "һ", "i": "і", "j": "ј", "k": "κ",
    "l": "ӏ", "o": "о", "p": "р", "q": "ԛ",
    "s": "ѕ", "w": "ԝ", "x": "х", "y": "у",
}

# TLDs commonly used for phishing or confused with the original one.
ALTERNATIVE_TLDS = [
    "com", "net", "org", "info", "biz", "co", "io", "me", "xyz", "top",
    "online", "site", "shop", "store", "app", "live", "click", "link",
    "support", "help", "cloud", "tech", "it", "eu", "de", "fr", "co.uk",
    "us", "cc", "pw", "icu", "vip", "work", "buzz", "club", "services",
    "email", "page", "website", "space",
]

# Words attackers attach to a brand name (combosquatting), English + Italian.
KEYWORDS = [
    "login", "secure", "account", "verify", "support", "help", "update",
    "online", "service", "portal", "auth", "access", "pay", "payment",
    "billing", "sso", "mail", "app", "my", "id", "signin", "security",
    "confirm", "customer", "web", "servizi", "accesso", "assistenza",
    "verifica", "clienti", "area", "conto", "sicurezza",
]

VOWELS = "aeiou"


def _omission(name):
    """
    Drop one character at a time ("paypal" -> "papal").

    Args:
        name (str): label of the original domain (no TLD).

    Returns:
        set[str]: generated labels.
    """
    return {name[:i] + name[i + 1:] for i in range(len(name))}


def _repetition(name):
    """
    Double one character at a time ("paypal" -> "paypall").

    Args:
        name (str): label of the original domain.

    Returns:
        set[str]: generated labels.
    """
    return {name[:i] + name[i] + name[i:] for i in range(len(name))}


def _transposition(name):
    """
    Swap two adjacent characters ("paypal" -> "papyal").

    Args:
        name (str): label of the original domain.

    Returns:
        set[str]: generated labels.
    """
    return {name[:i] + name[i + 1] + name[i] + name[i + 2:]
            for i in range(len(name) - 1) if name[i] != name[i + 1]}


def _replacement(name):
    """
    Replace a character with a neighbouring key ("paypal" -> "oaypal").

    Args:
        name (str): label of the original domain.

    Returns:
        set[str]: generated labels.
    """
    out = set()
    for i, ch in enumerate(name):
        for near in QWERTY_NEIGHBOURS.get(ch, ""):
            out.add(name[:i] + near + name[i + 1:])
    return out


def _insertion(name):
    """
    Insert a neighbouring key before or after a character
    ("paypal" -> "paypoal").

    Args:
        name (str): label of the original domain.

    Returns:
        set[str]: generated labels.
    """
    out = set()
    for i, ch in enumerate(name):
        for near in QWERTY_NEIGHBOURS.get(ch, ""):
            out.add(name[:i] + near + name[i:])
            out.add(name[:i + 1] + near + name[i + 1:])
    return out


def _vowel_swap(name):
    """
    Replace a vowel with another vowel ("paypal" -> "paypel").

    Args:
        name (str): label of the original domain.

    Returns:
        set[str]: generated labels.
    """
    out = set()
    for i, ch in enumerate(name):
        if ch in VOWELS:
            for v in VOWELS:
                if v != ch:
                    out.add(name[:i] + v + name[i + 1:])
    return out


def _hyphenation(name):
    """
    Insert a hyphen inside the name ("paypal" -> "pay-pal").

    Args:
        name (str): label of the original domain.

    Returns:
        set[str]: generated labels.
    """
    return {name[:i] + "-" + name[i:] for i in range(1, len(name))}


def _ascii_homoglyphs(name):
    """
    Replace characters with ASCII lookalikes ("paypal" -> "paypa1",
    "microsoft" -> "rnicrosoft") and the reverse ("rn" -> "m").

    Args:
        name (str): label of the original domain.

    Returns:
        set[str]: generated labels.
    """
    out = set()
    for i, ch in enumerate(name):
        for fake in ASCII_HOMOGLYPHS.get(ch, []):
            out.add(name[:i] + fake + name[i + 1:])
    for seq, fake in ASCII_SEQUENCES.items():
        start = name.find(seq)
        while start != -1:
            out.add(name[:start] + fake + name[start + len(seq):])
            start = name.find(seq, start + 1)
    return out


def _unicode_homoglyphs(name):
    """
    Replace Latin letters with identical Cyrillic/Greek letters, one at a
    time and all together ("apple" -> "аррӏе"). The result is an IDN that
    must be registered in punycode form (xn--...).

    Args:
        name (str): label of the original domain.

    Returns:
        set[str]: generated Unicode labels.
    """
    out = set()
    for i, ch in enumerate(name):
        if ch in UNICODE_HOMOGLYPHS:
            out.add(name[:i] + UNICODE_HOMOGLYPHS[ch] + name[i + 1:])
    full = "".join(UNICODE_HOMOGLYPHS.get(ch, ch) for ch in name)
    if full != name:
        out.add(full)
    return out


def _bitsquatting(name):
    """
    Flip one bit of one character, keeping only valid domain characters
    ("amazon" -> "amazom"). Exploits hardware memory errors.

    Args:
        name (str): label of the original domain.

    Returns:
        set[str]: generated labels.
    """
    valid = set("abcdefghijklmnopqrstuvwxyz0123456789-")
    out = set()
    for i, ch in enumerate(name):
        for bit in range(8):
            flipped = chr(ord(ch) ^ (1 << bit))
            if flipped in valid and flipped != ch:
                out.add(name[:i] + flipped + name[i + 1:])
    return out


def _combosquatting(name):
    """
    Attach common keywords to the brand ("paypal" -> "paypal-login",
    "securepaypal").

    Args:
        name (str): label of the original domain.

    Returns:
        set[str]: generated labels.
    """
    out = set()
    for kw in KEYWORDS:
        out.update({f"{name}-{kw}", f"{kw}-{name}", f"{name}{kw}", f"{kw}{name}"})
    return out


# Technique name -> generator function working on the label only.
LABEL_TECHNIQUES = {
    "omission": _omission,
    "repetition": _repetition,
    "transposition": _transposition,
    "replacement": _replacement,
    "insertion": _insertion,
    "vowel-swap": _vowel_swap,
    "hyphenation": _hyphenation,
    "homoglyph-ascii": _ascii_homoglyphs,
    "homoglyph-unicode": _unicode_homoglyphs,
    "bitsquatting": _bitsquatting,
    "combosquatting": _combosquatting,
}

# Human readable description of each technique, used in the report.
TECHNIQUE_DESCRIPTIONS = {
    "omission": "omissione di un carattere",
    "repetition": "carattere ripetuto",
    "transposition": "caratteri invertiti",
    "replacement": "tasto vicino sulla tastiera",
    "insertion": "carattere inserito",
    "vowel-swap": "vocale sostituita",
    "hyphenation": "trattino inserito",
    "homoglyph-ascii": "carattere sosia ASCII (es. 1/l, 0/o, rn/m)",
    "homoglyph-unicode": "omografo Unicode/punycode (lettere cirilliche o greche)",
    "bitsquatting": "bitsquatting (un bit diverso)",
    "combosquatting": "combosquatting (marchio + parola chiave)",
    "tld-swap": "stesso nome con TLD diverso",
    "dot-omission": "punto del TLD omesso (es. paypalcom.com)",
    "ct-brand": "trovato nei log Certificate Transparency con il nome del marchio",
}


def _is_valid_label(label):
    """
    Check that a generated label is a usable DNS label.

    Args:
        label (str): ASCII label.

    Returns:
        bool: True if valid (1-63 chars, letters/digits/hyphens, no leading
        or trailing hyphen, no "--" in 3rd-4th position unless punycode).
    """
    if not 1 <= len(label) <= 63:
        return False
    if label.startswith("-") or label.endswith("-"):
        return False
    if label[2:4] == "--" and not label.startswith("xn--"):
        return False
    return all(c.isalnum() or c == "-" for c in label) and label.isascii()


def generate(target):
    """
    Generate every lookalike domain of the original domain.

    Args:
        target (dict): parsed original domain from domain_parser.parse_domain().

    Returns:
        dict: {ascii_domain: {"unicode": str, "techniques": [str, ...]}}
              The original registrable domain is never included.
    """
    name, suffix = target["name"], target["suffix"]
    original = target["registrable"]
    candidates = {}

    def add(label, tld, technique):
        """
        Encode the label to ASCII, validate it and record "<label>.<tld>"
        with the technique that produced it.

        Args:
            label (str): generated label (may contain Unicode).
            tld (str): suffix to append.
            technique (str): technique name.

        Returns:
            None: the candidates dictionary is updated in place.
        """
        try:
            ascii_label = to_ascii(label)
        except ValueError:
            return
        if not _is_valid_label(ascii_label):
            return
        domain = f"{ascii_label}.{tld}"
        if domain == original:
            return
        entry = candidates.setdefault(
            domain, {"unicode": to_unicode(domain), "techniques": []})
        if technique not in entry["techniques"]:
            entry["techniques"].append(technique)

    for technique, func in LABEL_TECHNIQUES.items():
        for label in func(name):
            add(label, suffix, technique)

    for tld in ALTERNATIVE_TLDS:
        if tld != suffix:
            add(name, tld, "tld-swap")

    joined_suffix = suffix.replace(".", "")
    for tld in ("com", "net"):
        add(f"{name}{joined_suffix}", tld, "dot-omission")
        add(f"{name}-{joined_suffix}", tld, "dot-omission")

    return candidates
