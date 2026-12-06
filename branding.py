"""Izgled izvještaja i maila po organizaciji koja koristi Watchpost (white-label).

Postavke su u control.sqlite (app_setting, ključ "branding"):
    {"org_name": "Primjer d.o.o.", "org_url": "primjer.hr", "primary": "#0B5394", "logo_path": "/data/branding/logo.png"}
Dok se ništa ne spremi, vrijede neutralne Watchpost vrijednosti. Uređivanje u sučelju dolazi u sljedećoj fazi;
do tada se logo može zadati i starim config.json ključem report.logo_path.
"""
import base64
import os
import re

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
DEFAULT_LOGO = os.path.join(STATIC, "watchpost-logo.png")
DEFAULTS = {"org_name": "", "org_url": "", "primary": "#1E293B", "logo_path": ""}
HEX_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")


def get(con=None):
    b = dict(DEFAULTS)
    try:
        import mailer
        b.update({k: v for k, v in (mailer._get("branding", con) or {}).items() if k in DEFAULTS and v})
    except Exception:  # noqa: BLE001 - bez kontrolne baze (npr. CLI test) vrijede zadane vrijednosti
        pass
    if not HEX_RE.match(b["primary"] or ""):
        b["primary"] = DEFAULTS["primary"]
    return b


def display_name(b=None):
    b = b or get()
    return b["org_name"] or "Watchpost"


def footer(b=None):
    """Podnožje izvještaja: organizacija i web, ili samo „Watchpost”."""
    b = b or get()
    parts = [p for p in (b["org_name"], b["org_url"]) if p]
    return " · ".join(parts) if parts else "Watchpost"


def logo_data_uri(cfg=None, b=None):
    b = b or get()
    path = b["logo_path"] or ((cfg or {}).get("report") or {}).get("logo_path") or DEFAULT_LOGO
    if path and os.path.exists(path):
        ext = os.path.splitext(path)[1].lower().lstrip(".") or "png"
        mime = "image/svg+xml" if ext == "svg" else f"image/{'jpeg' if ext == 'jpg' else ext}"
        with open(path, "rb") as fh:
            return f"data:{mime};base64,{base64.b64encode(fh.read()).decode()}"
    return None
