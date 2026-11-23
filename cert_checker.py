"""
Certificate module: reads the TLS certificate served by the hostname.

For lookalike domains a certificate issued a few days ago means the site is
being prepared to go online. For the company's own subdomains an invalid
or expired certificate is a weakness (and a sign of a forgotten host).
"""

import socket
import ssl
from datetime import datetime, timezone

from utils import add_signal, new_result, with_retries

CERT_RECENT_DAYS = 15


class _NoAnswer(Exception):
    """
    Internal marker: the TLS connection got no answer (timeout, network
    unreachable), so it is worth retrying. Keeps the original exception
    to report it if every attempt fails.
    """

    def __init__(self, original):
        """
        Wrap the original network exception.

        Args:
            original (OSError): exception raised by the socket.
        """
        super().__init__(str(original))
        self.original = original


def _name_from_tuple(rdn_sequence):
    """
    Turn the issuer/subject structure returned by ssl into a readable string.

    Args:
        rdn_sequence (tuple): e.g. ((("organizationName", "Let's Encrypt"),), ...)

    Returns:
        str: e.g. "Let's Encrypt R11"
    """
    parts = {}
    for rdn in rdn_sequence or ():
        for key, value in rdn:
            parts[key] = value
    return " ".join(v for v in (parts.get("organizationName"),
                                parts.get("commonName")) if v) or "?"


def get_certificate(hostname, timeout=6):
    """
    Open a TLS connection on port 443 and read the certificate, verifying it
    like a browser would.

    Args:
        hostname (str): host to connect to.
        timeout (int): seconds.

    Returns:
        dict: {"https": bool, "valid": bool|None, "error": str|None,
               "issuer": str|None, "not_before": datetime|None,
               "not_after": datetime|None, "san": [str]}
    """
    info = {"https": False, "valid": None, "error": None, "issuer": None,
            "not_before": None, "not_after": None, "san": []}
    context = ssl.create_default_context()

    def connect():
        """
        One TLS handshake attempt.

        Returns:
            dict: peer certificate.

        Raises:
            socket.timeout / OSError: no answer (retried, except
            "connection refused", which is a real answer: port closed).
        """
        try:
            with socket.create_connection((hostname, 443), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as tls:
                    return tls.getpeercert()
        except (ssl.SSLError, ConnectionRefusedError):
            raise
        except OSError as exc:
            raise _NoAnswer(exc) from exc

    try:
        try:
            cert = with_retries(connect, retry_on=(_NoAnswer,))
        except _NoAnswer as exc:
            raise exc.original
        info["https"], info["valid"] = True, True
        fmt = "%b %d %H:%M:%S %Y %Z"
        info["not_before"] = datetime.strptime(cert["notBefore"], fmt).replace(tzinfo=timezone.utc)
        info["not_after"] = datetime.strptime(cert["notAfter"], fmt).replace(tzinfo=timezone.utc)
        info["issuer"] = _name_from_tuple(cert.get("issuer"))
        info["san"] = [v.lower() for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    except ssl.SSLCertVerificationError as exc:
        info["https"], info["valid"] = True, False
        info["error"] = exc.verify_message or str(exc)
    except ssl.SSLError as exc:
        info["https"], info["valid"] = True, False
        info["error"] = exc.reason or str(exc)
    except (OSError, socket.timeout) as exc:
        info["error"] = f"porta 443 non raggiungibile ({exc.__class__.__name__})"
    return info


def check(target, own_asset=False):
    """
    Certificate analysis.

    Args:
        target (dict): parsed domain/subdomain.
        own_asset (bool): True for subdomains of the legitimate domain
            (part B), where missing/invalid HTTPS is itself a weakness.

    Returns:
        dict: common result; data = get_certificate() output (+ age_days);
              signals cert_recent, cert_invalid, cert_expired, no_https.
    """
    result = new_result("cert")
    info = get_certificate(target["hostname"])
    if info["not_before"]:
        info["age_days"] = (datetime.now(timezone.utc) - info["not_before"]).days
    result["data"] = info

    if info["valid"] and info.get("age_days") is not None and not own_asset:
        if info["age_days"] <= CERT_RECENT_DAYS:
            add_signal(result, "cert_recent",
                       f"Certificato TLS emesso {info['age_days']} giorni fa "
                       f"({info['issuer']})")
    if info["valid"] is False:
        message = info["error"] or "certificato non valido"
        if "expired" in message.lower():
            add_signal(result, "cert_expired", f"Certificato TLS scaduto ({message})")
        else:
            add_signal(result, "cert_invalid", f"Certificato TLS non valido ({message})")
    if own_asset and not info["https"]:
        add_signal(result, "no_https", "HTTPS non disponibile sulla porta 443")
    return result
