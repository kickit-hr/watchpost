"""Report and e-mail branding of the organisation running Watchpost (white-label).

Stored in control.sqlite (app_setting, key "branding"):
    {"org_name": "Example Ltd", "org_url": "example.com", "primary": "#0B5394", "logo_path": "/data/branding/logo.png"}
Until something is saved, neutral Watchpost defaults apply. Editing in the console comes in a later release;
until then the logo can also be set with the legacy config.json key report.logo_path.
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
    except Exception:  # noqa: BLE001 - without a control database (e.g. CLI test) defaults apply
        pass
    if not HEX_RE.match(b["primary"] or ""):
        b["primary"] = DEFAULTS["primary"]
    return b


def display_name(b=None):
    b = b or get()
    return b["org_name"] or "Watchpost"


def footer(b=None):
    """Report footer: organisation and website, or just "Watchpost"."""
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
