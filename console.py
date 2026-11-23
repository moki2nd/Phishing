"""
Console module: readable, coloured terminal output (banner, phases,
progress bars, final summary) using plain ANSI escape codes, so no extra
library is needed.

Colours are disabled automatically when the output is not a terminal
(e.g. redirected to a file) or when the NO_COLOR environment variable is
set (https://no-color.org).
"""

import os
import shutil
import sys
import threading

_lock = threading.Lock()
_progress_active = False

RESET = "\033[0m"
STYLES = {
    "bold": "\033[1m", "dim": "\033[2m",
    "red": "\033[31m", "green": "\033[32m", "yellow": "\033[33m",
    "blue": "\033[34m", "magenta": "\033[35m", "cyan": "\033[36m",
    "white": "\033[37m", "grey": "\033[90m",
    "bg_red": "\033[41m", "bg_yellow": "\033[43m", "bg_green": "\033[42m",
    "bg_blue": "\033[44m", "bg_grey": "\033[100m", "bg_magenta": "\033[45m",
}

VERDICT_STYLE = {
    "ALTO": ("bg_red", "ALTO"),
    "MEDIO": ("bg_yellow", "MEDIO"),
    "BASSO": ("bg_green", "BASSO"),
    "DA CORREGGERE (dell'organizzazione)": ("bg_magenta", "CORREGGERE"),
    "DIFENSIVO (del marchio)": ("bg_blue", "DIFENSIVO"),
    "NON REGISTRATO": ("bg_grey", "NON REG."),
}


def _use_color(stream):
    """
    Tell whether ANSI colours should be used on a stream.

    Args:
        stream (io.TextIOBase): sys.stdout or sys.stderr.

    Returns:
        bool: True if the stream is a terminal and NO_COLOR is not set.
    """
    return stream.isatty() and "NO_COLOR" not in os.environ


def style(text, *names, stream=None):
    """
    Wrap text in ANSI styles (only when colours are enabled).

    Args:
        text (str): text to colour.
        *names (str): style names from STYLES (e.g. "bold", "red").
        stream (io.TextIOBase | None): target stream (default stdout).

    Returns:
        str: styled text, or the plain text if colours are disabled.
    """
    stream = stream or sys.stdout
    if not _use_color(stream) or not names:
        return str(text)
    return "".join(STYLES[n] for n in names) + str(text) + RESET


def _width():
    """
    Usable terminal width.

    Returns:
        int: number of columns (between 60 and 100).
    """
    return max(60, min(100, shutil.get_terminal_size((90, 20)).columns))


def _emit(line, stream=None):
    """
    Print one line, first clearing an active progress bar.

    Args:
        line (str): text to print.
        stream (io.TextIOBase | None): target stream (default stderr).

    Returns:
        None
    """
    global _progress_active
    stream = stream or sys.stderr
    with _lock:
        if _progress_active:
            stream.write("\r\033[K" if _use_color(stream) else "\n")
            _progress_active = False
        stream.write(line + "\n")
        stream.flush()


def banner(target):
    """
    Print the start banner with the analyzed domain.

    Args:
        target (dict): parsed legitimate domain.

    Returns:
        None
    """
    w = _width()
    err = sys.stderr
    line = "═" * (w - 2)
    _emit(style("╔" + line + "╗", "cyan", stream=err))
    title = " PHISHING DOMAIN ANALYZER"
    _emit(style("║", "cyan", stream=err) + style(title.ljust(w - 2), "bold", stream=err)
          + style("║", "cyan", stream=err))
    sub = f" Dominio da proteggere: {target['registrable']}"
    if target["hostname"] != target["registrable"]:
        sub += f"  (input: {target['hostname']})"
    _emit(style("║", "cyan", stream=err) + sub[:w - 2].ljust(w - 2)
          + style("║", "cyan", stream=err))
    _emit(style("╚" + line + "╝", "cyan", stream=err))


def phase(number, total, title):
    """
    Print a phase header, e.g. "▶ [2/4] Parte A - domini sosia".

    Args:
        number (int): current phase.
        total (int): number of phases.
        title (str): phase title.

    Returns:
        None
    """
    err = sys.stderr
    _emit("")
    _emit(style(f"▶ [{number}/{total}] ", "bold", "cyan", stream=err)
          + style(title, "bold", stream=err))


def info(message):
    """
    Print an informative line inside a phase.

    Args:
        message (str): text.

    Returns:
        None
    """
    _emit("   " + style("•", "cyan", stream=sys.stderr) + " " + message)


def ok(message):
    """
    Print a success line inside a phase.

    Args:
        message (str): text.

    Returns:
        None
    """
    _emit("   " + style("✔", "green", stream=sys.stderr) + " " + message)


def warn(message):
    """
    Print a warning line (something could not be checked).

    Args:
        message (str): text.

    Returns:
        None
    """
    _emit("   " + style("⚠", "yellow", stream=sys.stderr) + " "
          + style(message, "yellow", stream=sys.stderr))


def progress(label, done, total):
    """
    Show a progress bar that updates in place on a terminal
    (or a line every 25 items when the output is redirected).

    Args:
        label (str): what is being processed.
        done (int): items completed.
        total (int): total items.

    Returns:
        None
    """
    global _progress_active
    err = sys.stderr
    if not _use_color(err):
        if done % 25 == 0 or done == total:
            _emit(f"    [{label}] {done}/{total}")
        return
    bar_w = 28
    filled = int(bar_w * done / total) if total else bar_w
    bar = style("█" * filled, "cyan", stream=err) + style("░" * (bar_w - filled), "grey", stream=err)
    pct = int(100 * done / total) if total else 100
    text = f"\r\033[K     {label:<26} {bar} {pct:>3}%  {done}/{total}"
    with _lock:
        err.write(text)
        err.flush()
        _progress_active = True
        if done == total:
            err.write("\n")
            err.flush()
            _progress_active = False


def badge(verdict, stream=None):
    """
    Coloured verdict label of fixed width.

    Args:
        verdict (str): verdict from scoring.score().
        stream (io.TextIOBase | None): target stream (default stdout).

    Returns:
        str: styled label.
    """
    bg, label = VERDICT_STYLE.get(verdict, ("bg_grey", verdict))
    return style(f" {label:^9} ", bg, "bold", "white", stream=stream)


def section(title):
    """
    Print a summary section title with an underline (stdout).

    Args:
        title (str): section title.

    Returns:
        None
    """
    print()
    print(style(title, "bold", "cyan"))
    print(style("─" * _width(), "grey"))


def row(score, verdict, name, detail=""):
    """
    Print one result row of the summary: score, verdict badge, name, detail.

    Args:
        score (int): danger score 0-10.
        verdict (str): verdict.
        name (str): domain or subdomain.
        detail (str): short extra information (e.g. main reason).

    Returns:
        None
    """
    w = _width()
    room = w - 22
    name = name if len(name) <= room else name[:room - 1] + "…"
    print(f"  {str(score) + '/10':>5}  {badge(verdict)}  {style(name, 'bold')}")
    if detail:
        detail_lines(detail, 20)


def detail_lines(text, indent):
    """
    Print a grey "↳ explanation" under a row, wrapped on several lines at
    the terminal width instead of being cut (the whole reason must be
    readable).

    Args:
        text (str): explanation.
        indent (int): spaces before the arrow.

    Returns:
        None
    """
    import textwrap
    width = max(30, _width() - indent - 2)
    lines = textwrap.wrap(text, width) or [""]
    print(f"{'':{indent}}{style('↳ ' + lines[0], 'grey')}")
    for line in lines[1:]:
        print(f"{'':{indent + 2}}{style(line, 'grey')}")


def counters(pairs):
    """
    Print a line of labelled counters, e.g. "ALTO 2  MEDIO 5  BASSO 9".

    Args:
        pairs (list[tuple]): (verdict, count) pairs.

    Returns:
        None
    """
    parts = [f"{badge(v)} {style(str(n), 'bold')}" for v, n in pairs]
    print("  " + "   ".join(parts))
