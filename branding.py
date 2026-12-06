"""Branding of the organisation running Watchpost (white-label): console, HTML/PDF reports and e-mail.

Stored in control.sqlite (app_setting, key "branding"):
    {"org_name": "Example Ltd", "org_url": "example.com", "primary": "#0B5394", "footer": "",
     "sender_name": "Example Security Reports", "logo_file": "logo.png"}
The logo file lives in <DATA_DIR>/branding/. Until something is saved, neutral Watchpost defaults apply.
The legacy "logo_path" value and config.json report.logo_path are still honoured.
"""
import base64
import binascii
import os
import re

import esc_db

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
DEFAULT_LOGO = os.path.join(STATIC, "watchpost-logo.png")
BRAND_DIR = os.path.join(esc_db.DATA_DIR, "branding")
DEFAULTS = {"org_name": "", "org_url": "", "primary": "#1E293B", "footer": "", "sender_name": "",
            "logo_file": "", "logo_path": ""}
TEXT_LIMITS = {"org_name": 100, "org_url": 100, "footer": 200, "sender_name": 100}
HEX_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
LOGO_MAX = 200 * 1024
MIN_CONTRAST = 3.0
# SVG is shown inline in reports and e-mail clients: refuse anything that can run code or load content.
SVG_BAD = re.compile(rb"<\s*script|<\s*foreignObject|<!ENTITY|\bon[a-z]+\s*=|javascript:|data:text/html"
                     rb"|<\s*(iframe|embed|object)\b|xlink:href\s*=\s*[\"'](?!#)|\bhref\s*=\s*[\"'](?!#)", re.I)


def _setting(con):
    import mailer
    return mailer._get("branding", con) or {}


def get(con=None):
    b = dict(DEFAULTS)
    try:
        b.update({k: v for k, v in _setting(con).items() if k in DEFAULTS and v})
    except Exception:  # noqa: BLE001 - without a control database (e.g. CLI test) defaults apply
        pass
    if not HEX_RE.match(b["primary"] or ""):
        b["primary"] = DEFAULTS["primary"]
    return b


def display_name(b=None):
    b = b or get()
    return b["org_name"] or "Watchpost"


def footer(b=None):
    """Report and e-mail footer: own text, else organisation and website, else just "Watchpost"."""
    b = b or get()
    if b.get("footer"):
        return b["footer"]
    parts = [p for p in (b["org_name"], b["org_url"]) if p]
    return " · ".join(parts) if parts else "Watchpost"


def sender_name(b=None):
    b = b or get()
    return b.get("sender_name") or b.get("org_name") or ""


def logo_file(b=None, cfg=None, default=True):
    """Path of the organisation's logo; the Watchpost logo when none is set (default=True)."""
    b = b or get()
    if b.get("logo_file"):
        p = os.path.join(BRAND_DIR, os.path.basename(b["logo_file"]))
        if os.path.isfile(p):
            return p
    for p in (b.get("logo_path"), ((cfg or {}).get("report") or {}).get("logo_path")):
        if p and os.path.isfile(p):
            return p
    return DEFAULT_LOGO if default else None


def _mime(path):
    ext = os.path.splitext(path)[1].lower().lstrip(".") or "png"
    return {"svg": "image/svg+xml", "jpg": "image/jpeg", "jpeg": "image/jpeg"}.get(ext, f"image/{ext}")


def logo_data_uri(cfg=None, b=None):
    """Logo for reports. Without an own logo: the organisation name as text if set, else the Watchpost logo."""
    b = b or get()
    path = logo_file(b, cfg, default=not b["org_name"])
    if path and os.path.exists(path):
        with open(path, "rb") as fh:
            return f"data:{_mime(path)};base64,{base64.b64encode(fh.read()).decode()}"
    return None


def logo_bytes(con=None):
    """(bytes, mime) of the custom logo for the console, or (None, None)."""
    path = logo_file(get(con), default=False)
    if not path:
        return None, None
    with open(path, "rb") as fh:
        return fh.read(), _mime(path)


# ---------------- validation and saving (Settings › Organisation) ----------------

def _luminance(hex_color):
    def ch(c):
        c = c / 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (int(hex_color[i:i + 2], 16) for i in (1, 3, 5))
    return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)


def contrast_on_white(hex_color):
    return 1.05 / (_luminance(hex_color) + 0.05)


def public(con):
    b = get(con)
    custom = logo_file(b, default=False)
    return {"values": {k: b[k] for k in TEXT_LIMITS} | {"primary": b["primary"]},
            "defaults": {k: DEFAULTS[k] for k in TEXT_LIMITS} | {"primary": DEFAULTS["primary"]},
            "logo": {"custom": bool(custom), "version": int(os.path.getmtime(custom)) if custom else 0,
                     "type": _mime(custom) if custom else ""},
            "display_name": display_name(b), "footer_preview": footer(b),
            "version": os.environ.get("WATCHPOST_VERSION") or "dev"}


def _store(con, values, actor, what):
    import mailer
    import tenants
    mailer._put(con, "branding", values, actor)
    tenants.audit(con, "", "branding", what, actor)
    con.commit()


def save(con, data, actor="local"):
    """Saves texts and colour. Returns (public, error)."""
    cur = {k: v for k, v in _setting(con).items() if k in DEFAULTS}
    out = dict(cur)
    for k, n in TEXT_LIMITS.items():
        v = " ".join(str(data.get(k) or "").split())
        if len(v) > n:
            return None, f"Too long: {k} (max {n} characters)."
        out[k] = v
    primary = (data.get("primary") or DEFAULTS["primary"]).strip()
    if not HEX_RE.match(primary):
        return None, "Colour must be a hex value such as #1E293B."
    if contrast_on_white(primary) < MIN_CONTRAST:
        return None, "The primary colour is too light: text in this colour on white would be hard to read."
    out["primary"] = primary.upper()
    _store(con, out, actor, "settings")
    return public(con), None


def _detect(raw):
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if raw.startswith(b"\xff\xd8\xff"):
        return "jpg"
    head = raw[:1024].lstrip(b"\xef\xbb\xbf \t\r\n")
    if (head.startswith(b"<?xml") or head.startswith(b"<svg")) and b"<svg" in raw[:4096]:
        return "svg"
    return None


def save_logo(con, data, actor="local"):
    """data = {"data": base64 or data: URI}. PNG, JPEG or SVG up to 200 KB. Returns (public, error)."""
    s = str(data.get("data") or "")
    if s.startswith("data:"):
        s = s.split(",", 1)[-1]
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None, "The logo could not be read."
    if not raw:
        return None, "Choose a logo file."
    if len(raw) > LOGO_MAX:
        return None, "The logo is larger than 200 KB."
    ext = _detect(raw)
    if not ext:
        return None, "The logo must be a PNG, JPEG or SVG file."
    if ext == "svg" and SVG_BAD.search(raw):
        return None, "The SVG contains scripts, links or embedded content. Export it as a plain SVG or PNG."
    os.makedirs(BRAND_DIR, exist_ok=True)
    name = f"logo.{ext}"
    tmp = os.path.join(BRAND_DIR, name + ".tmp")
    with open(tmp, "wb") as fh:
        fh.write(raw)
    os.replace(tmp, os.path.join(BRAND_DIR, name))
    for f in os.listdir(BRAND_DIR):
        if f.startswith("logo.") and f != name and not f.endswith(".tmp"):
            os.remove(os.path.join(BRAND_DIR, f))
    out = {k: v for k, v in _setting(con).items() if k in DEFAULTS}
    out["logo_file"] = name
    out.pop("logo_path", None)
    _store(con, out, actor, f"logo {ext} {len(raw)} B")
    return public(con), None


def delete_logo(con, actor="local"):
    out = {k: v for k, v in _setting(con).items() if k in DEFAULTS}
    if out.pop("logo_file", None) and os.path.isdir(BRAND_DIR):
        for f in os.listdir(BRAND_DIR):
            if f.startswith("logo."):
                os.remove(os.path.join(BRAND_DIR, f))
    out.pop("logo_path", None)
    _store(con, out, actor, "logo removed")
    return public(con)
