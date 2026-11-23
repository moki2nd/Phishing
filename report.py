"""
Report module: generates the final PDF report with fpdf2.

Layout of a professional assessment report:
  cover page (overall rating + key figures), table of contents,
  1 executive summary (non-technical), 2 legitimate domain,
  3 lookalike domains (summary table + one card per risky domain),
  4 subdomains (summary table + one card per risky subdomain),
  5 remediation plan (prioritized), 6 methodology and scoring,
  7 limits, appendices with the complete lists.
"""

import os

from fpdf import FPDF
from fpdf.enums import XPos, YPos
from fpdf.fonts import FontFace

import scoring

# Unicode fonts (needed to print Cyrillic homoglyph domains). The first
# one found is used: Kali/Debian paths first, then Fedora.
FONT_CANDIDATES = [
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
     "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
     "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/google-droid-sans-fonts/DroidSans.ttf",
     "/usr/share/fonts/google-droid-sans-fonts/DroidSans-Bold.ttf"),
    ("/usr/share/fonts/open-sans/OpenSans-Regular.ttf",
     "/usr/share/fonts/open-sans/OpenSans-Bold.ttf"),
    ("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
     "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"),
]

# Palette
NAVY = (22, 42, 74)
ACCENT = (36, 99, 173)
TEXT = (40, 40, 40)
MUTED = (110, 110, 110)
LINE = (210, 214, 220)
LIGHT = (243, 245, 248)
WHITE = (255, 255, 255)

SEVERITY = {
    "ALTO": {"color": (192, 36, 36), "label": "ALTO"},
    "MEDIO": {"color": (222, 120, 0), "label": "MEDIO"},
    "BASSO": {"color": (60, 135, 70), "label": "BASSO"},
    scoring.FIX_VERDICT: {"color": (150, 40, 110), "label": "CORREGGERE"},
    "DIFENSIVO (del marchio)": {"color": (60, 100, 170), "label": "DIFENSIVO"},
    "NON REGISTRATO": {"color": (130, 130, 130), "label": "NON REG."},
}
APPENDIX_MAX_ROWS = 150
RISK_ORDER = ["ALTO", scoring.FIX_VERDICT, "MEDIO", "BASSO", "DIFENSIVO (del marchio)",
              "NON REGISTRATO"]
# Verdicts that need an action (cards, key findings, overall rating).
RISKY = ("ALTO", scoring.FIX_VERDICT, "MEDIO")


def _sev(verdict):
    """
    Colour and short label of a verdict.

    Args:
        verdict (str): verdict from scoring.score().

    Returns:
        dict: {"color": (r, g, b), "label": str}
    """
    return SEVERITY.get(verdict, {"color": MUTED, "label": verdict})


class Report(FPDF):
    """
    A4 report document with branded header/footer, table of contents and
    helpers for headings, paragraphs, bullet lists, tables, badges and
    finding cards. Falls back to Helvetica (Latin-1 only) when no Unicode
    font is installed.
    """

    def __init__(self, title, subject):
        """
        Create the document and load the font.

        Args:
            title (str): report title shown in the header.
            subject (str): analyzed domain shown in the header.

        Returns:
            None
        """
        super().__init__(format="A4")
        self.doc_title = title
        self.subject = subject
        self.unicode_font = False
        for regular, bold in FONT_CANDIDATES:
            if os.path.exists(regular) and os.path.exists(bold):
                self.add_font("Main", "", regular)
                self.add_font("Main", "B", bold)
                self.unicode_font = True
                break
        self.family = "Main" if self.unicode_font else "Helvetica"
        self.set_auto_page_break(auto=True, margin=18)
        self.set_margins(18, 20, 18)
        self.is_cover = False
        self.set_title(f"{title} - {subject}")
        self.set_author("Phishing Domain Analyzer")

    # ---------------------------------------------------------------- basics
    def safe(self, text):
        """
        Make text printable with the current font (only needed with the
        Latin-1 fallback font).

        Args:
            text (object): any value.

        Returns:
            str: printable text.
        """
        text = str(text)
        if self.unicode_font:
            return text
        return text.encode("latin-1", "replace").decode("latin-1")

    def font(self, size, bold=False, color=TEXT):
        """
        Set font size, weight and colour in one call.

        Args:
            size (float): font size in points.
            bold (bool): bold weight.
            color (tuple): RGB text colour.

        Returns:
            None
        """
        self.set_font(self.family, "B" if bold else "", size)
        self.set_text_color(*color)

    def header(self):
        """
        Page header (called by fpdf2 on every page, skipped on the cover).

        Returns:
            None
        """
        if self.is_cover:
            return
        self.font(8, color=MUTED)
        self.set_y(9)
        self.cell(0, 5, self.safe(f"{self.doc_title}  |  {self.subject}"), align="L")
        self.set_x(self.l_margin)
        self.cell(0, 5, "RISERVATO", align="R")
        self.set_draw_color(*LINE)
        self.set_line_width(0.3)
        self.line(self.l_margin, 15, self.w - self.r_margin, 15)
        self.set_y(20)

    def footer(self):
        """
        Page footer with page number (called by fpdf2, skipped on the cover).

        Returns:
            None
        """
        if self.is_cover:
            return
        self.set_y(-12)
        self.set_draw_color(*LINE)
        self.line(self.l_margin, self.get_y() - 1, self.w - self.r_margin, self.get_y() - 1)
        self.font(8, color=MUTED)
        self.cell(0, 6, "Phishing Domain Analyzer - report generato automaticamente", align="L")
        self.set_x(self.l_margin)
        self.cell(0, 6, f"Pagina {self.page_no()} di {{nb}}", align="R")

    # -------------------------------------------------------------- headings
    def section(self, number, title, new_page=True):
        """
        Numbered section title, registered in the table of contents.

        Args:
            number (str): section number (e.g. "3").
            title (str): section title.
            new_page (bool): start the section on a new page.

        Returns:
            None
        """
        if new_page:
            self.add_page()
        else:
            self.ln(4)
        self.start_section(f"{number}. {title}", level=0)
        self.font(17, bold=True, color=NAVY)
        self.cell(0, 10, self.safe(f"{number}. {title}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_draw_color(*ACCENT)
        self.set_line_width(0.8)
        self.line(self.l_margin, self.get_y(), self.l_margin + 25, self.get_y())
        self.set_line_width(0.2)
        self.ln(5)

    def subsection(self, title, toc=True):
        """
        Sub-section title, optionally registered in the table of contents.

        Args:
            title (str): title.
            toc (bool): add it to the table of contents.

        Returns:
            None
        """
        self.ln(2)
        if toc:
            self.start_section(title, level=1)
        self.font(12, bold=True, color=NAVY)
        self.multi_cell(0, 7, self.safe(title), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(1)

    def para(self, text, size=10, color=TEXT, bold=False):
        """
        Justified paragraph.

        Args:
            text (str): content.
            size (float): font size.
            color (tuple): RGB colour.
            bold (bool): bold weight.

        Returns:
            None
        """
        self.font(size, bold=bold, color=color)
        self.multi_cell(0, size * 0.52, self.safe(text), align="J",
                        new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(2)

    def bullets(self, items, size=9.5, indent=4):
        """
        Bullet list with hanging indent.

        Args:
            items (list[str]): lines.
            size (float): font size.
            indent (float): indent in mm.

        Returns:
            None
        """
        self.font(size)
        width = self.w - self.l_margin - self.r_margin - indent - 4
        for item in items:
            self.set_x(self.l_margin + indent)
            self.cell(4, size * 0.5, "•" if self.unicode_font else "-")
            self.multi_cell(width, size * 0.5, self.safe(item), align="L",
                            new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            self.ln(0.8)
        self.ln(1.5)

    def badge(self, verdict, x=None, y=None, w=24, h=6):
        """
        Coloured severity badge.

        Args:
            verdict (str): verdict.
            x (float | None): position (current if None).
            y (float | None): position (current if None).
            w (float): width in mm.
            h (float): height in mm.

        Returns:
            None
        """
        sev = _sev(verdict)
        x = self.get_x() if x is None else x
        y = self.get_y() if y is None else y
        self.set_fill_color(*sev["color"])
        self.rect(x, y, w, h, style="F")
        self.set_xy(x, y)
        self.font(8, bold=True, color=WHITE)
        self.cell(w, h, sev["label"], align="C")

    def kv_table(self, rows, size=9):
        """
        Two-column key/value table (light key column).

        Args:
            rows (list[tuple]): (key, value) pairs; empty values are skipped.
            size (float): font size.

        Returns:
            None
        """
        rows = [(k, v) for k, v in rows if v not in (None, "", [])]
        if not rows:
            return
        self.font(size)
        # fpdf2 paints part of the cell with the current fill colour:
        # reset it, otherwise the colour of the last badge leaks in.
        self.set_fill_color(*WHITE)
        key_style = FontFace(emphasis="BOLD", color=NAVY, fill_color=LIGHT)
        with super().table(col_widths=(32, 100), text_align=("LEFT", "LEFT"),
                           line_height=size * 0.55, first_row_as_headings=False,
                           borders_layout="HORIZONTAL_LINES", padding=1.5) as tbl:
            for key, value in rows:
                row = tbl.row()
                row.cell(self.safe(key), style=key_style)
                row.cell(self.safe(value))
        self.ln(3)

    def data_table(self, headers, rows, widths, verdict_col=None, size=8):
        """
        Data table with a dark header row, zebra rows and an optional
        coloured verdict column.

        Args:
            headers (list[str]): column titles.
            rows (list[list]): values.
            widths (tuple): relative column widths.
            verdict_col (int | None): index of the column holding verdicts.
            size (float): font size.

        Returns:
            None
        """
        self.font(size)
        self.set_fill_color(*LIGHT)  # see kv_table()
        head = FontFace(emphasis="BOLD", color=WHITE, fill_color=NAVY)
        with super().table(col_widths=widths, text_align="LEFT", line_height=size * 0.55,
                           headings_style=head, cell_fill_color=LIGHT,
                           cell_fill_mode="ROWS", borders_layout="NONE",
                           padding=1.4) as tbl:
            header = tbl.row()
            for h in headers:
                header.cell(self.safe(h))
            for values in rows:
                row = tbl.row()
                for i, v in enumerate(values):
                    if i == verdict_col:
                        sev = _sev(v)
                        row.cell(sev["label"], align="CENTER",
                                 style=FontFace(emphasis="BOLD", color=WHITE,
                                                fill_color=sev["color"]))
                    else:
                        row.cell(self.safe(v))
        self.ln(3)

    def card_header(self, title, verdict, score):
        """
        Header bar of a finding card: severity stripe, title, badge, score.

        Args:
            title (str): finding title (domain or subdomain).
            verdict (str): verdict.
            score (int): score.

        Returns:
            None
        """
        if self.get_y() > self.h - 60:
            self.add_page()
        sev = _sev(verdict)
        x, y = self.l_margin, self.get_y() + 2
        width = self.w - self.l_margin - self.r_margin
        self.set_fill_color(*LIGHT)
        self.rect(x, y, width, 10, style="F")
        self.set_fill_color(*sev["color"])
        self.rect(x, y, 2.2, 10, style="F")
        self.set_xy(x + 5, y + 2)
        self.font(11, bold=True, color=NAVY)
        title = self.safe(title)
        max_w = width - 64
        while self.get_string_width(title) > max_w and len(title) > 10:
            title = title[:-4] + "..."
        self.cell(max_w, 6, title)
        self.font(9, bold=True, color=MUTED)
        self.set_xy(x + width - 56, y + 2)
        self.cell(24, 6, f"{score}/10", align="R")
        self.badge(verdict, x=x + width - 28, y=y + 2)
        self.set_xy(self.l_margin, y + 13)


# ---------------------------------------------------------------- data helpers
def _reason_lines(result):
    """
    Bullet lines of a score: every reason with the points it added; reasons
    worth 0 points are shown without a tag (they explain, they do not add).

    Args:
        result (dict): output of scoring.score() / score_posture().

    Returns:
        list[str]: bullet lines.
    """
    return [f"{r}  [+{p}]" if p else r for p, r in result["reasons"]]


def _breakdown_line(pdf, result):
    """
    Print the components of a score under a card header
    (e.g. "Somiglianza 1/2 · Predisposizione 0/3 · Imitazione 0/5").

    Args:
        pdf (Report): the document.
        result (dict): output of scoring.score().

    Returns:
        None
    """
    text = scoring.breakdown_text(result)
    if text:
        pdf.para(text.replace("·", "-"), size=8.5, color=MUTED, bold=True)


def _count(items, verdict):
    """
    Count the items with a given verdict.

    Args:
        items (list[dict]): analyzed domains or subdomains.
        verdict (str): verdict.

    Returns:
        int: number of matches.
    """
    return sum(1 for i in items if i["score"]["verdict"] == verdict)


def _domain_label(item):
    """
    Domain as a victim would read it, plus its punycode form when different.

    Args:
        item (dict): analyzed lookalike.

    Returns:
        str: e.g. "pаypal.com (xn--pypal-4ve.com)"
    """
    if item["unicode"] != item["domain"]:
        return f"{item['unicode']}  ({item['domain']})"
    return item["domain"]


def _module(item, name):
    """
    Data of one module from an analyzed item.

    Args:
        item (dict): analyzed lookalike or subdomain.
        name (str): module name ("rdap", "dns", "cert", "http"...).

    Returns:
        dict: module data ({} if the module did not run).
    """
    for res in item["results"]:
        if res["module"] == name:
            return res["data"]
    return {}


def _technique_text(item):
    """
    Human readable list of the techniques of a lookalike.

    Args:
        item (dict): analyzed lookalike.

    Returns:
        str: comma separated descriptions.
    """
    from permutations import TECHNIQUE_DESCRIPTIONS
    return ", ".join(TECHNIQUE_DESCRIPTIONS.get(t, t) for t in item["techniques"])


def _overall_rating(data):
    """
    Overall rating of the report: the worst verdict among lookalikes,
    subdomains and email spoofing posture.

    Args:
        data (dict): output of main.run_checks().

    Returns:
        str: "ALTO", "MEDIO" or "BASSO".
    """
    verdicts = [i["score"]["verdict"] for i in data["part_a"]["lookalikes"]]
    verdicts += [i["score"]["verdict"] for i in data["part_b"]["subdomains"]]
    verdicts.append(data["original"]["posture"]["verdict"])
    if scoring.FIX_VERDICT in verdicts:
        verdicts.append("ALTO")  # an exploitable own domain is a high risk
    for level in ("ALTO", "MEDIO"):
        if level in verdicts:
            return level
    return "BASSO"


def _action_for(item, own_asset=False):
    """
    Recommended action for one finding card.

    Args:
        item (dict): analyzed lookalike or subdomain.
        own_asset (bool): True for subdomains of the legitimate domain.

    Returns:
        str: recommended action.
    """
    ids = {s["id"] for r in item["results"] for s in r["signals"]}
    if own_asset:
        if "redirect_to_unregistered" in ids:
            return ("URGENTE: correggere il redirect, oppure registrare subito il dominio di "
                    "destinazione prima che lo faccia un attaccante.")
        if "takeover_possible" in ids:
            return ("URGENTE: rimuovere il record CNAME (o ricreare/registrare la risorsa a "
                    "cui punta) prima che lo faccia un attaccante; verificare che nessun "
                    "contenuto esterno sia già pubblicato.")
        if ids & {"stale_cname_internal", "stale_cname_external"}:
            return ("Rimuovere il record DNS obsoleto (pulizia, non sfruttabile oggi); se punta "
                    "a un dominio esterno, verificare che sia dell'organizzazione e che non "
                    "venga lasciato scadere.")
        if "unknown_subdomain" in ids:
            return "Verificare chi gestisce il sottodominio e aggiornare l'inventario."
        return "Dismettere il servizio se non più necessario o correggerne la configurazione TLS."
    if "redirect_to_unregistered" in ids and item["score"]["verdict"] == scoring.FIX_VERDICT:
        return ("URGENTE: il dominio è dell'organizzazione ma rimanda a un dominio libero. "
                "Correggere il redirect verso il sito ufficiale, oppure registrare subito il "
                "dominio di destinazione prima che lo faccia un attaccante.")
    if "redirect_to_unregistered" in ids:
        return ("URGENTE: il dominio rimanda a un dominio libero. Se è dell'organizzazione, "
                "correggere il redirect o registrare subito la destinazione; se non lo è, "
                "monitorarlo: chi registra la destinazione riceve tutti i visitatori.")
    if item["score"]["verdict"] == "ALTO":
        return ("Probabile pagina di phishing attiva: bloccare il dominio su gateway email, "
                "proxy e DNS; richiedere il takedown a registrar, hosting o piattaforma.")
    if item["score"]["breakdown"].get("imitation", {}).get("points"):
        return ("La pagina richiama il marchio: verificarne il contenuto a mano, bloccarla in "
                "via preventiva e monitorarla.")
    if "mx_present" in ids:
        return ("Dominio predisposto per l'invio di email: bloccarlo sul gateway email e "
                "monitorarlo.")
    return "Monitorare il dominio; bloccarlo preventivamente se non appartiene al marchio."


def _evidence_rows(item):
    """
    Technical facts of a lookalike for its card.

    Args:
        item (dict): analyzed lookalike.

    Returns:
        list[tuple]: (key, value) pairs.
    """
    rdap, dns = _module(item, "rdap"), _module(item, "dns")
    cert, http = _module(item, "cert"), _module(item, "http")
    created = rdap.get("creation_date")
    age = rdap.get("age_days")
    rows = [
        ("Tecnica", _technique_text(item)),
        ("Registrar", rdap.get("registrar")),
        ("Registrante", rdap.get("registrant") or ("non pubblicato (privacy)" if rdap else None)),
        ("Registrato", (f"{str(created)[:10]} ({age} giorni fa)" if created else None)),
        ("Indirizzi IP", ", ".join(dns.get("A", [])[:4])),
        ("Server email", ", ".join(dns.get("MX", [])[:3])),
        ("Certificato", (f"{cert.get('issuer')} - emesso {cert.get('age_days')} giorni fa"
                         if cert.get("issuer") else cert.get("error"))),
    ]
    if http.get("reachable"):
        rows.append(("Pagina web", f"HTTP {http.get('status_code')} - \"{http.get('title', '')}\""))
        if http.get("final_url"):
            rows.append(("URL finale", http["final_url"]))
        if http.get("cdn"):
            rows.append(("CDN", http["cdn"]))
    elif http.get("redirect_chain"):
        rows.append(("Redirect", " -> ".join(http["redirect_chain"])))
        rows.append(("Pagina web", "non si apre: il redirect punta a un nome inesistente"))
    elif http:
        rows.append(("Pagina web", "non raggiungibile (possibile cloaking: non è prova di sicurezza)"))
    if item.get("variants"):
        rows.append(("Variante del marchio", ", ".join(item["variants"][:4])))
    if item.get("ct_hosts"):
        rows.append(("Nomi nei log CT", ", ".join(item["ct_hosts"][:4])))
    return rows


def _mitigations(data):
    """
    Prioritized remediation plan based on what was found.

    Args:
        data (dict): output of main.run_checks().

    Returns:
        list[tuple]: (priority, action, reason) rows.
    """
    plan = []
    lk, sb = data["part_a"]["lookalikes"], data["part_b"]["subdomains"]
    posture_ids = {s["id"] for s in data["original"]["dns"]["signals"]}
    sub_ids = {s["id"] for i in sb for r in i["results"] for s in r["signals"]}
    high = [i for i in lk if i["score"]["verdict"] == "ALTO"]
    medium = [i for i in lk if i["score"]["verdict"] == "MEDIO"]

    if "takeover_possible" in sub_ids:
        plan.append(("ALTA", "Rimuovere i CNAME verso servizi cloud o domini liberi",
                     "Subdomain takeover sfruttabile oggi sul dominio aziendale"))
    hijack = [i for i in lk + sb if any(s["id"] == "redirect_to_unregistered"
                                       for r in i["results"] for s in r["signals"])]
    if hijack:
        plan.append(("ALTA", f"Correggere {len(hijack)} redirect verso domini non registrati "
                     "(o registrare le destinazioni)",
                     "Chiunque registri la destinazione riceve i visitatori"))
    if high:
        plan.append(("ALTA", f"Bloccare e chiedere il takedown di {len(high)} domini/siti sosia ad alto rischio",
                     "Possibili campagne di phishing attive"))
    if posture_ids & {"dmarc_missing", "dmarc_none", "spf_missing", "spf_permissive"}:
        plan.append(("ALTA", "Portare DMARC a p=reject (e sp=reject) e SPF a -all",
                     "Oggi è possibile inviare email falsificate a nome del dominio"))
    elif "dmarc_sp_none" in posture_ids:
        plan.append(("MEDIA", "Impostare sp=reject nella policy DMARC",
                     "I sottodomini sono falsificabili via email"))
    if medium:
        plan.append(("MEDIA", f"Bloccare preventivamente e monitorare {len(medium)} domini/siti sosia a rischio medio",
                     "Predisposti a un attacco o con contenuti che richiamano il marchio"))
    if "unknown_subdomain" in sub_ids:
        plan.append(("MEDIA", "Verificare i sottodomini non presenti nell'inventario",
                     "Servizi dimenticati o domain shadowing"))
    if sub_ids & {"forgotten_name", "cert_expired", "cert_invalid", "no_https"}:
        plan.append(("MEDIA", "Dismettere gli ambienti di test esposti e correggere i certificati",
                     "Superficie di attacco non necessaria"))
    if sub_ids & {"stale_cname_internal", "stale_cname_external"}:
        plan.append(("BASSA", "Ripulire i record DNS obsoleti (CNAME verso nomi inesistenti)",
                     "Igiene DNS: non sfruttabili oggi, ma lo diventano se il dominio "
                     "di destinazione scade"))
    if data["part_a"]["free"]:
        plan.append(("BASSA", "Registrare in modo difensivo le varianti più pericolose ancora libere",
                     "Impedisce che vengano usate da un attaccante"))
    plan.append(("BASSA", "Adottare MFA resistente al phishing (FIDO2/passkey)",
                 "Rende inutili le credenziali rubate, anche con kit AitM"))
    plan.append(("BASSA", "Ripetere l'analisi periodicamente e formare il personale",
                 "I domini sosia cambiano stato nel tempo"))
    return plan


def _executive_text(data, rating):
    """
    Non-technical summary paragraphs for management.

    Args:
        data (dict): output of main.run_checks().
        rating (str): overall rating.

    Returns:
        list[str]: paragraphs.
    """
    target = data["target"]["registrable"]
    a, b = data["part_a"], data["part_b"]
    lk, sb = a["lookalikes"], b["subdomains"]
    high, medium = _count(lk, "ALTO"), _count(lk, "MEDIO")
    to_fix = _count(lk, scoring.FIX_VERDICT)
    defensive = _count(lk, "DIFENSIVO (del marchio)")
    sub_risky = _count(sb, "ALTO") + _count(sb, "MEDIO")
    posture = data["original"]["posture"]["verdict"]

    paragraphs = [
        f"Questo report valuta l'esposizione del dominio {target} agli attacchi di phishing "
        f"basati su domini contraffatti e sui propri sottodomini. Il livello di rischio "
        f"complessivo è {rating}.",
        f"Sono state controllate {a['generated']} possibili imitazioni del dominio: {a['live']} "
        f"risultano registrate. Di queste, {high} presentano un rischio alto e {medium} un "
        f"rischio medio, mentre {defensive} appartengono con buona probabilità all'organizzazione "
        f"stessa (registrazioni difensive)."
        + (f" Altri {to_fix} sono dell'organizzazione ma hanno un problema sfruttabile da "
           "correggere (es. un redirect verso un dominio non registrato)." if to_fix else ""),
        f"Sono stati individuati {b['total_seen']} sottodomini, di cui {len(sb)} attivi; "
        f"{sub_risky} richiedono un intervento.",
    ]
    if posture in ("ALTO", "MEDIO"):
        paragraphs.append(
            f"La configurazione di sicurezza della posta elettronica (SPF/DMARC) presenta un "
            f"rischio {posture}: è possibile inviare email che sembrano provenire da {target} "
            "senza registrare alcun dominio contraffatto.")
    else:
        paragraphs.append("La configurazione di sicurezza della posta elettronica (SPF/DMARC) "
                          "protegge adeguatamente il dominio dalla falsificazione del mittente.")
    paragraphs.append("Le azioni consigliate, ordinate per priorità, sono riportate nel "
                      "capitolo 5.")
    return paragraphs


# -------------------------------------------------------------------- sections
def _render_toc(pdf, outline):
    """
    Render the table of contents (called by fpdf2 at the end, on the page
    reserved with insert_toc_placeholder).

    Args:
        pdf (Report): the document.
        outline (list): sections registered with start_section().

    Returns:
        None
    """
    pdf.font(17, bold=True, color=NAVY)
    pdf.set_x(pdf.l_margin)
    pdf.cell(0, 10, "Indice", align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_draw_color(*ACCENT)
    pdf.set_line_width(0.8)
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + 25, pdf.get_y())
    pdf.set_line_width(0.2)
    pdf.ln(4)
    width = pdf.w - pdf.l_margin - pdf.r_margin
    for entry in outline:
        if entry.level > 1:
            continue
        indent = 0 if entry.level == 0 else 6
        pdf.font(10.5 if entry.level == 0 else 9.5, bold=entry.level == 0,
                 color=NAVY if entry.level == 0 else TEXT)
        pdf.set_x(pdf.l_margin + indent)
        name = pdf.safe(entry.name)
        if len(name) > 75:
            name = name[:72] + "..."
        pdf.cell(width - indent - 12, 6.5, name)
        pdf.cell(12, 6.5, str(entry.page_number), align="R",
                 new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def _cover(pdf, data, rating):
    """
    Cover page: title band, domain, overall rating and key figures.

    Args:
        pdf (Report): the document.
        data (dict): output of main.run_checks().
        rating (str): overall rating.

    Returns:
        None
    """
    pdf.is_cover = True
    pdf.add_page()
    width = pdf.w
    pdf.set_fill_color(*NAVY)
    pdf.rect(0, 0, width, 95, style="F")
    pdf.set_fill_color(*ACCENT)
    pdf.rect(0, 95, width, 2.5, style="F")

    pdf.set_xy(18, 30)
    pdf.font(11, bold=True, color=(170, 190, 220))
    pdf.cell(0, 6, "REPORT DI THREAT INTELLIGENCE", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_x(18)
    pdf.font(26, bold=True, color=WHITE)
    pdf.cell(0, 13, "Esposizione al phishing", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_x(18)
    pdf.font(18, color=WHITE)
    pdf.cell(0, 10, pdf.safe(data["target"]["registrable"]), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_x(18)
    pdf.font(10, color=(170, 190, 220))
    pdf.cell(0, 8, "Domini sosia  ·  Sottodomini  ·  Spoofing email" if pdf.unicode_font
             else "Domini sosia - Sottodomini - Spoofing email")

    # Overall rating box
    y = 115
    sev = _sev(rating)
    pdf.set_fill_color(*LIGHT)
    pdf.rect(18, y, width - 36, 28, style="F")
    pdf.set_fill_color(*sev["color"])
    pdf.rect(18, y, 3, 28, style="F")
    pdf.set_xy(26, y + 5)
    pdf.font(10, bold=True, color=MUTED)
    pdf.cell(0, 6, "LIVELLO DI RISCHIO COMPLESSIVO")
    pdf.set_xy(26, y + 12)
    pdf.font(22, bold=True, color=sev["color"])
    pdf.cell(0, 12, rating)

    # Key figures
    a, b = data["part_a"], data["part_b"]
    lk, sb = a["lookalikes"], b["subdomains"]
    figures = [
        (str(a["live"]), "domini e siti\nsosia trovati"),
        (str(_count(lk, "ALTO") + _count(lk, "MEDIO")), "domini e siti\nsosia a rischio"),
        (str(_count(sb, "ALTO") + _count(sb, "MEDIO")), "sottodomini\na rischio"),
        (data["original"]["posture"]["verdict"], "rischio\nspoofing email"),
    ]
    box_w = (width - 36 - 3 * 4) / 4
    y = 152
    for i, (value, label) in enumerate(figures):
        x = 18 + i * (box_w + 4)
        pdf.set_draw_color(*LINE)
        pdf.rect(x, y, box_w, 30, style="D")
        pdf.set_xy(x, y + 4)
        pdf.font(20, bold=True, color=NAVY)
        pdf.cell(box_w, 10, value, align="C")
        pdf.set_xy(x, y + 16)
        pdf.font(8, color=MUTED)
        pdf.multi_cell(box_w, 4, label, align="C")

    # Document details
    pdf.set_xy(18, 200)
    rows = [
        ("Dominio analizzato", data["target"]["registrable"]),
        ("Input", data["target"]["input"]),
        ("Data", f"{data['generated_at']:%d/%m/%Y %H:%M}"),
        ("Durata dell'analisi", f"{data['duration']:.0f} secondi"),
        ("Strumento", "Phishing Domain Analyzer (Python 3)"),
        ("Classificazione", "RISERVATO - uso interno"),
    ]
    for key, value in rows:
        pdf.set_x(18)
        pdf.font(9, bold=True, color=NAVY)
        pdf.cell(45, 7, pdf.safe(key))
        pdf.font(9, color=TEXT)
        pdf.cell(0, 7, pdf.safe(value), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_xy(18, pdf.h - 30)
    pdf.font(7.5, color=MUTED)
    pdf.multi_cell(pdf.w - 36, 3.8,
                   "Questo documento contiene informazioni sulla superficie di attacco "
                   "dell'organizzazione. Distribuirlo solo al personale autorizzato. I risultati "
                   "sono prodotti automaticamente e vanno verificati da un analista.",
                   align="J")
    pdf.is_cover = False


def _section_summary(pdf, data, rating):
    """
    Section 1: executive summary.

    Args:
        pdf (Report): the document.
        data (dict): output of main.run_checks().
        rating (str): overall rating.

    Returns:
        None
    """
    # The table of contents placeholder already moved to a new page.
    pdf.section("1", "Sintesi per la direzione", new_page=False)
    for paragraph in _executive_text(data, rating):
        pdf.para(paragraph)

    lk = data["part_a"]["lookalikes"]
    sb = data["part_b"]["subdomains"]
    pdf.subsection("Distribuzione dei risultati")
    pdf.data_table(
        ["Area", "Alto", "Da correggere", "Medio", "Basso", "Difensivi", "Totale"],
        [["Domini e siti sosia", _count(lk, "ALTO"), _count(lk, scoring.FIX_VERDICT),
          _count(lk, "MEDIO"), _count(lk, "BASSO"), _count(lk, "DIFENSIVO (del marchio)"),
          len(lk)],
         ["Sottodomini", _count(sb, "ALTO"), "-", _count(sb, "MEDIO"), _count(sb, "BASSO"),
          "-", len(sb)]],
        (36, 12, 20, 12, 12, 16, 12), size=9)

    top = [i for i in lk if i["score"]["verdict"] in RISKY][:6]
    top_b = [i for i in sb if i["score"]["verdict"] in RISKY][:6]
    if top or top_b:
        pdf.subsection("Risultati principali")
        rows = [[_domain_label(i), "Sosia", f"{i['score']['score']}/10",
                 i["score"]["verdict"]] for i in top]
        rows += [[i["host"], "Sottodominio", f"{i['score']['score']}/10", i["score"]["verdict"]]
                 for i in top_b]
        pdf.data_table(["Elemento", "Tipo", "Voto", "Rischio"], rows, (70, 22, 10, 16),
                       verdict_col=3, size=8.5)


def _section_original(pdf, data):
    """
    Section 2: legitimate domain and email spoofing posture.

    Args:
        pdf (Report): the document.
        data (dict): output of main.run_checks().

    Returns:
        None
    """
    original = data["original"]
    rdap, dns = original["rdap"]["data"], original["dns"]["data"]
    pdf.section("2", "Dominio legittimo")
    pdf.para("Dati di registrazione e configurazione email del dominio da proteggere. "
             "SPF e DMARC stabiliscono quali server possono inviare email a nome del dominio "
             "e cosa fare con quelle falsificate.", size=9.5, color=MUTED)
    created = rdap.get("creation_date")
    pdf.kv_table([
        ("Registrar", rdap.get("registrar")),
        ("Registrante", rdap.get("registrant") or ("non pubblicato (privacy)" if rdap else None)),
        ("Creato il", str(created)[:10] if created else None),
        ("Nameserver", ", ".join(rdap.get("nameservers") or dns.get("NS") or [])),
        ("Server email", ", ".join(dns.get("MX") or ["nessuno"])),
        ("SPF", dns["spf"]["record"] or "assente"),
        ("DMARC", dns["dmarc"]["record"] or "assente"),
    ])
    posture = original["posture"]
    pdf.card_header("Esposizione allo spoofing email", posture["verdict"], posture["score"])
    if posture["reasons"]:
        pdf.bullets(_reason_lines(posture))
    else:
        pdf.bullets(["SPF e DMARC configurati in modo restrittivo: nessun rilievo."])


def _section_lookalikes(pdf, data):
    """
    Section 3: lookalike domains (summary + one card per risky domain).

    Args:
        pdf (Report): the document.
        data (dict): output of main.run_checks().

    Returns:
        None
    """
    a = data["part_a"]
    lk = a["lookalikes"]
    pdf.section("3", "Domini e sottodomini sosia")
    pdf.para("Nomi che a occhio sembrano il dominio legittimo ma appartengono a terzi: domini "
             "con una lettera diversa o caratteri Unicode, sottodomini di altri domini che "
             "contengono il marchio o una sua variante (es. marchio.it.dominio-esterno.com), "
             "siti creati sulle piattaforme di hosting gratuite. Per ognuno è riportato il voto "
             "di pericolosità (0-10), le sue componenti e le evidenze che lo determinano.",
             size=9.5, color=MUTED)
    pdf.kv_table([
        ("Varianti controllate", a["generated"]),
        ("Trovati", f"{a['live']} (analizzati in dettaglio: {len(lk)})"),
        ("Libere", a["free"]),
        ("Esito DNS incerto", a["unknown"] or None),
        ("Piattaforme di hosting", (f"{a.get('platform_found', 0)} siti sosia su "
                                    f"{a.get('platform_checked', 0)} nomi controllati")
         if a.get("platform_checked") else "non controllate"),
        ("Log CT", "; ".join(a["ct_errors"]) if a["ct_errors"]
         else f"consultati ({a.get('ct_queries', 0)} ricerche: marchio e varianti)"),
        ("Analisi fallite", "; ".join(a["failed"][:3]) if a["failed"] else None),
    ])
    risky = sorted((i for i in lk if i["score"]["verdict"] in RISKY),
                   key=lambda i: (RISK_ORDER.index(i["score"]["verdict"]), -i["score"]["score"]))
    if not risky:
        pdf.para("Nessun dominio o sito sosia a rischio medio o alto. L'elenco completo è "
                 "nell'Appendice A.", bold=True)
        return
    pdf.subsection(f"Sosia a rischio ({len(risky)})", toc=False)
    pdf.data_table(["Dominio / sito", "Tecnica", "Voto", "Rischio"],
                   [[_domain_label(i), _technique_text(i), f"{i['score']['score']}/10",
                     i["score"]["verdict"]] for i in risky],
                   (52, 52, 10, 16), verdict_col=3)
    for idx, item in enumerate(risky, 1):
        pdf.start_section(f"3.{idx} {_domain_label(item)}", level=1)
        pdf.card_header(f"3.{idx}  {_domain_label(item)}", item["score"]["verdict"],
                        item["score"]["score"])
        _breakdown_line(pdf, item["score"])
        pdf.font(9.5, bold=True, color=NAVY)
        pdf.cell(0, 6, "Evidenze", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.bullets(_reason_lines(item["score"]), size=9)
        pdf.font(9.5, bold=True, color=NAVY)
        pdf.cell(0, 6, "Dati tecnici", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.kv_table(_evidence_rows(item), size=8.5)
        pdf.font(9.5, bold=True, color=NAVY)
        pdf.cell(0, 6, "Azione consigliata", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.para(_action_for(item), size=9)
        if item["score"]["notes"]:
            pdf.para("Note: " + "; ".join(item["score"]["notes"][:3]), size=7.5, color=MUTED)


def _section_subdomains(pdf, data):
    """
    Section 4: subdomains of the legitimate domain.

    Args:
        pdf (Report): the document.
        data (dict): output of main.run_checks().

    Returns:
        None
    """
    b = data["part_b"]
    sb = b["subdomains"]
    pdf.section("4", "Sottodomini")
    pdf.para("Sottodomini del dominio legittimo individuati da fonti pubbliche (log "
             "Certificate Transparency, dataset DNS, archivi web) e, se richiesto, con un "
             "brute force DNS. Sono segnalati quelli che possono essere sfruttati da un "
             "attaccante (subdomain takeover) o che indicano servizi dimenticati.",
             size=9.5, color=MUTED)
    pdf.kv_table([
        ("Individuati", b["total_seen"]),
        ("Attivi", len(sb)),
        ("Fonte log CT", b["ct_source"] or "non disponibile"),
        ("Altre fonti passive", ", ".join(f"{k} ({v})" for k, v in
                                          b.get("passive_counts", {}).items()) or None),
        ("Brute force DNS", "eseguito (--bruteforce)" if b.get("bruteforce")
         else "non eseguito: ricerca solo passiva"),
        ("Inventario", f"{b['inventory_size']} voci" if b["inventory_size"]
         else "non fornito (controllo 'sconosciuto' non eseguito)"),
        ("Wildcard DNS", ", ".join(b["wildcard_ips"]) or None),
        ("Errori", "; ".join(b["errors"]) or None),
        ("Analisi fallite", "; ".join(b["failed"][:3]) if b["failed"] else None),
    ])
    risky = [i for i in sb if i["score"]["verdict"] in RISKY]
    low = [i for i in sb if i["score"]["verdict"] == "BASSO" and i["score"]["score"] > 0]
    if not risky:
        pdf.para("Nessun sottodominio a rischio medio o alto.", bold=True)
    for idx, item in enumerate(risky, 1):
        pdf.start_section(f"4.{idx} {item['host']}", level=1)
        pdf.card_header(f"4.{idx}  {item['host']}", item["score"]["verdict"],
                        item["score"]["score"])
        _breakdown_line(pdf, item["score"])
        pdf.bullets(_reason_lines(item["score"]), size=9)
        pdf.kv_table([("Indirizzi IP", ", ".join(item["a"][:4])),
                      ("Catena CNAME", " -> ".join(item["cname"])),
                      ("Fonte", ", ".join(item.get("sources", [])))], size=8.5)
        pdf.font(9.5, bold=True, color=NAVY)
        pdf.cell(0, 6, "Azione consigliata", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.para(_action_for(item, own_asset=True), size=9)
    if low:
        pdf.subsection(f"Osservazioni minori ({len(low)})", toc=False)
        pdf.para("Sottodomini con rilievi di bassa gravità, non sfruttabili da un attaccante "
                 "(record DNS obsoleti, ambienti di test, certificati non validi). Elenco "
                 "completo nell'Appendice B.",
                 size=9, color=MUTED)


def _section_plan(pdf, data):
    """
    Section 5: prioritized remediation plan.

    Args:
        pdf (Report): the document.
        data (dict): output of main.run_checks().

    Returns:
        None
    """
    pdf.section("5", "Piano di remediation")
    colors = {"ALTA": "ALTO", "MEDIA": "MEDIO", "BASSA": "BASSO"}
    plan = _mitigations(data)
    pdf.font(8.5)
    pdf.set_fill_color(*LIGHT)  # see Report.kv_table()
    head = FontFace(emphasis="BOLD", color=WHITE, fill_color=NAVY)
    with pdf.table(col_widths=(14, 62, 50), text_align="LEFT", line_height=4.6,
                   headings_style=head, cell_fill_color=LIGHT, cell_fill_mode="ROWS",
                   borders_layout="NONE", padding=1.6) as tbl:
        header = tbl.row()
        for h in ("Priorità", "Azione", "Motivazione"):
            header.cell(h)
        for priority, action, reason in plan:
            row = tbl.row()
            sev = _sev(colors[priority])
            row.cell(priority, align="CENTER",
                     style=FontFace(emphasis="BOLD", color=WHITE, fill_color=sev["color"]))
            row.cell(pdf.safe(action))
            row.cell(pdf.safe(reason))
    pdf.ln(3)


def _section_method(pdf, data):
    """
    Sections 6 and 7: methodology, scoring scale and limits.

    Args:
        pdf (Report): the document.
        data (dict): output of main.run_checks().

    Returns:
        None
    """
    pdf.section("6", "Metodologia e punteggio")
    pdf.bullets([
        "Domini sosia: generazione automatica delle varianti (errori di battitura, caratteri "
        "sosia ASCII e Unicode/punycode, cambio di TLD, combosquatting, bitsquatting) e "
        "filtro DNS di quelle registrate.",
        "Sottodomini sosia: ricerca nei log Certificate Transparency dei nomi di altri "
        "domini che contengono il marchio o una sua variante sosia; controllo dei siti con "
        "il nome del marchio (o varianti) sulle principali piattaforme di hosting gratuite "
        "(su quelle con DNS wildcard il sito esiste solo se la pagina risponde sul proprio "
        "nome).",
        "Per ogni dominio: dati di registrazione (RDAP con fallback WHOIS), DNS (MX, SPF, "
        "fast flux), certificato TLS, analisi della pagina web in sola lettura (form di "
        "login, tracce di clonazione, risorse copiate dal sito legittimo, favicon, "
        "destinazioni di esfiltrazione).",
        "Sottodomini: ricerca passiva su fonti pubbliche (log Certificate Transparency "
        "tramite crt.sh/CertSpotter, HackerTarget, Anubis, Wayback Machine), senza "
        "contattare l'organizzazione; brute force DNS solo su richiesta esplicita. "
        "Verifica dei CNAME pendenti: sono sfruttabili solo se puntano a un dominio libero "
        "o a una risorsa cloud rivendicabile; se puntano a un dominio registrato sono record "
        "obsoleti da ripulire.",
        "Ogni richiesta senza risposta (timeout, errore di rete, server sovraccarico) viene "
        "ripetuta più volte con attese crescenti prima di concludere che il nome non esiste "
        "o non risponde.",
        "Voto di pericolosità da 0 a 10 per domini e siti sosia, somma di tre componenti "
        "con un massimo ciascuna: Somiglianza del nome (0-2), Predisposizione a un attacco "
        "(0-3: registrazione recente, posta attiva, certificato appena emesso, kit di "
        "phishing), Imitazione del marchio (0-5: titolo, logo/favicon, risorse copiate, "
        "tracce di clonazione, invio dei dati a terzi) e Sfruttabilità (0-8: redirect verso "
        "un dominio non registrato, che chiunque può comprare). Senza imitazione né "
        "sfruttabilità il voto non supera 5; un modulo di login conta solo se la pagina "
        "imita il marchio.",
        "Se una pagina non si apre, i redirect vengono seguiti un passaggio alla volta per "
        "capire dove porta: un redirect verso un dominio libero è sfruttabile.",
        "Per i sottodomini dell'organizzazione: Sfruttabilità (0-9, subdomain takeover) ed "
        "Esposizione (0-3: servizi dimenticati, certificati non validi). Per SPF/DMARC: "
        "quanto è facile falsificare il mittente (0-10).",
        "Le evidenze che indicano un dominio dell'organizzazione stessa (registrar di brand "
        "protection, MX/nameserver del marchio, redirect al sito ufficiale, link dal sito "
        "ufficiale, registrante uguale all'organizzazione indicata) portano il voto a 0 "
        "(DIFENSIVO). Se però il dominio dell'organizzazione ha un problema sfruttabile, il "
        "voto resta alto e il verdetto è DA CORREGGERE: non è una minaccia esterna da "
        "bloccare ma una configurazione da sistemare.",
    ], size=9)
    pdf.subsection("Scala di rischio", toc=False)
    pdf.data_table(["Livello", "Voto", "Significato"],
                   [list(row) for row in scoring.SCALE],
                   (20, 22, 88), verdict_col=0, size=8.5)

    pdf.section("7", "Limiti dell'analisi", new_page=False)
    a = data["part_a"]
    limits = [
        "Cloaking: i kit di phishing possono mostrare una pagina innocua a scanner e bot; una "
        "pagina vuota o irraggiungibile non dimostra che il dominio sia sicuro.",
        "JavaScript non viene eseguito: i contenuti costruiti dinamicamente possono non "
        "essere rilevati.",
        "Le varianti generate non coprono tutte le imitazioni possibili.",
        "crt.sh è un servizio gratuito spesso sovraccarico; fonti commerciali (es. Censys) "
        "non sono state utilizzate.",
        "Dietro una CDN l'indirizzo IP reale del server non è visibile.",
        "Le piattaforme di hosting controllate sono un elenco limitato; un sito con il nome "
        "esatto del marchio su una piattaforma può essere ufficiale anche se il sito "
        "legittimo non lo collega.",
        "I pesi del voto sono euristici: i risultati vanno validati da un analista.",
    ]
    if data["settings"].get("skip_http"):
        limits.insert(0, "Analisi eseguita senza visitare le pagine web (--skip-http).")
    if a["live"] > len(a["lookalikes"]):
        limits.insert(0, f"Analizzati in dettaglio {len(a['lookalikes'])} domini sosia su "
                         f"{a['live']} registrati (--max-domains).")
    pdf.bullets(limits, size=9)


def _appendices(pdf, data):
    """
    Appendices: complete lists of lookalike domains and flagged subdomains.

    Args:
        pdf (Report): the document.
        data (dict): output of main.run_checks().

    Returns:
        None
    """
    lk = data["part_a"]["lookalikes"]
    pdf.section("A", "Appendice - Elenco dei domini e siti sosia")
    if lk:
        ordered = sorted(lk, key=lambda i: (RISK_ORDER.index(i["score"]["verdict"])
                                            if i["score"]["verdict"] in RISK_ORDER else 9,
                                            -i["score"]["score"]))
        pdf.data_table(["Dominio / sito", "Tecnica", "Voto", "Esito"],
                       [[_domain_label(i), ", ".join(i["techniques"]), f"{i['score']['score']}/10",
                         i["score"]["verdict"]] for i in ordered[:APPENDIX_MAX_ROWS]],
                       (60, 40, 10, 18), verdict_col=3, size=7.5)
        if len(ordered) > APPENDIX_MAX_ROWS:
            pdf.para(f"Mostrati i primi {APPENDIX_MAX_ROWS} domini su {len(ordered)}; "
                     "elenco completo nel file JSON allegato.", size=8.5, color=MUTED)
    else:
        pdf.para("Nessun dominio sosia registrato.")

    sb = [i for i in data["part_b"]["subdomains"] if i["score"]["score"] > 0]
    pdf.section("B", "Appendice - Sottodomini con rilievi")
    if sb:
        pdf.data_table(["Sottodominio", "IP / CNAME", "Rilievi", "Voto", "Esito"],
                       [[i["host"], ", ".join((i["cname"] or i["a"])[:2]),
                         "; ".join(r for p, r in i["score"]["reasons"] if p)[:160],
                         f"{i['score']['score']}/10", i["score"]["verdict"]]
                        for i in sb[:APPENDIX_MAX_ROWS]],
                       (42, 30, 54, 9, 16), verdict_col=4, size=7)
        if len(sb) > APPENDIX_MAX_ROWS:
            pdf.para(f"Mostrati i primi {APPENDIX_MAX_ROWS} sottodomini su {len(sb)} "
                     "(ordinati per voto); elenco completo nel file JSON allegato.",
                     size=8.5, color=MUTED)
    else:
        pdf.para("Nessun sottodominio con rilievi.")
    clean = len(data["part_b"]["subdomains"]) - len(sb)
    if clean:
        pdf.para(f"Altri {clean} sottodomini attivi senza rilievi (elenco completo nel file "
                 "JSON allegato).", size=8.5, color=MUTED)


def build_pdf(data, output_path):
    """
    Build the complete PDF report.

    Args:
        data (dict): output of main.run_checks().
        output_path (str): path of the PDF file to write.

    Returns:
        str: output_path.
    """
    rating = _overall_rating(data)
    pdf = Report("Esposizione al phishing", data["target"]["registrable"])
    pdf.alias_nb_pages()
    _cover(pdf, data, rating)
    pdf.add_page()
    pdf.insert_toc_placeholder(_render_toc, pages=1)
    _section_summary(pdf, data, rating)
    _section_original(pdf, data)
    _section_lookalikes(pdf, data)
    _section_subdomains(pdf, data)
    _section_plan(pdf, data)
    _section_method(pdf, data)
    _appendices(pdf, data)
    pdf.output(output_path)
    return output_path
