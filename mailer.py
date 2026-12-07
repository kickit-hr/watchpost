"""Sending e-mail (reports): SMTP or Microsoft 365 (Graph, Entra enterprise app with a certificate).

Settings are SHARED by the whole application (all clients, web UI and worker) and are edited in the console:
Settings > Outgoing mail. They are stored in control.sqlite (table app_setting):
  - "mail":      {"provider": "none|smtp|m365", "enabled", "sender", "sender_name",
                  "smtp": {"host", "port", "security": "starttls|ssl|none", "username", "password_enc", "tls_verify"},
                  "m365": {"tenant_id", "client_id"}}
  - "mail_cert": {"cert_pem", "key_enc", "thumbprint", "not_after", "created_at"}  (certificate generated in the UI)
Secrets (SMTP password, private key) are encrypted with AES-GCM under the master key (secretbox.py) and never returned to the UI.

Until settings are saved in the console, the legacy method applies: config.json "mail" or GRAPH_TENANT_ID / GRAPH_CLIENT_ID /
GRAPH_SENDER / WATCHPOST_MAIL_ENABLED and a certificate from files (WATCHPOST_GRAPH_KEY/WATCHPOST_GRAPH_CERT, /run/secrets/graph_mailer.*,
<DATA_DIR>/graph/). A certificate generated in the console takes precedence over files.
Until "enabled" is on, scheduled reports are NOT sent ("Send now" works manually).

    python mailer.py                           # status
    python mailer.py --test-token              # connection check only (sends nothing)
    python mailer.py --test-mail name@example.com # test message
"""
import argparse
import base64
import html
import hashlib
import json
import mimetypes
import os
import re
import smtplib
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid

import branding
import esc_db
from wpenv import env

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
GRAPH = "https://graph.microsoft.com/v1.0"
LOCAL_DIR = os.path.join(esc_db.DATA_DIR, "graph")
MAX_ATTACH = 3 * 1024 * 1024  # Graph sendMail: attachments up to ~3 MB in a single request
PROVIDERS = ("none", "smtp", "m365")
SECURITY = ("starttls", "ssl", "none")
EMAIL_RE = re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$")
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
# Entra tenant: GUID or the tenant's domain (contoso.onmicrosoft.com / contoso.com); the token endpoint accepts both.
TENANT_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}$")
AAD_SMTP, AAD_CERT = "mail:smtp", "mail:cert"
SCHEMA = """CREATE TABLE IF NOT EXISTS app_setting (
    key TEXT PRIMARY KEY, value TEXT, updated_at INTEGER, updated_by TEXT)"""


class MailError(Exception):
    pass


# ---------------- settings storage ----------------

def _con():
    import tenants
    con = tenants.control()
    con.execute(SCHEMA)
    return con


def _get(key, con=None):
    own = con is None
    con = con or _con()
    try:
        con.execute(SCHEMA)
        row = con.execute("SELECT value FROM app_setting WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row and row[0] else None
    finally:
        if own:
            con.close()


def _put(con, key, value, actor):
    con.execute(SCHEMA)
    con.execute("INSERT INTO app_setting(key, value, updated_at, updated_by) VALUES (?,?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at, "
                "updated_by=excluded.updated_by", (key, json.dumps(value) if value is not None else None,
                                                   int(time.time()), actor))


def _legacy():
    cfg = {}
    path = os.path.join(BASE_DIR, "config.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh).get("mail") or {}
    env_on = env("MAIL_ENABLED")
    tid = os.environ.get("GRAPH_TENANT_ID") or cfg.get("tenant_id") or ""
    cid = os.environ.get("GRAPH_CLIENT_ID") or cfg.get("client_id") or ""
    return {"provider": "m365" if (tid or cid) else "none",
            "enabled": (env_on == "1") if env_on is not None else bool(cfg.get("enabled")),
            "sender": os.environ.get("GRAPH_SENDER") or cfg.get("sender") or "", "sender_name": "",
            "smtp": {"host": "", "port": 587, "security": "starttls", "username": "", "tls_verify": True},
            "m365": {"tenant_id": tid, "client_id": cid}, "legacy": True}


def settings(con=None):
    s = _get("mail", con)
    if not s:
        return _legacy()
    s.setdefault("smtp", {})
    s.setdefault("m365", {})
    return s


def _file_paths():
    key, crt = env("GRAPH_KEY"), env("GRAPH_CERT")
    if key and crt:
        return key, crt
    if os.path.exists("/run/secrets/graph_mailer.key"):
        return "/run/secrets/graph_mailer.key", "/run/secrets/graph_mailer.crt"
    return os.path.join(LOCAL_DIR, "graph_mailer.key"), os.path.join(LOCAL_DIR, "graph_mailer.crt")


def _cert_info(pem):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    cert = x509.load_pem_x509_certificate(pem)
    der = cert.public_bytes(serialization.Encoding.DER)
    return {"thumbprint": hashlib.sha1(der).hexdigest().upper(),  # noqa: S324 (Entra shows the SHA-1 thumbprint)
            "not_after": int(cert.not_valid_after_utc.timestamp()),
            "subject": cert.subject.rfc4514_string()}


def _load_cert(con=None):
    """Returns (cert_pem_bytes, key_pem_bytes, source) or (None, None, None)."""
    import secretbox
    c = _get("mail_cert", con)
    if c and c.get("cert_pem") and c.get("key_enc"):
        return c["cert_pem"].encode(), secretbox.decrypt(c["key_enc"], AAD_CERT).encode(), "console"
    key, crt = _file_paths()
    if os.path.exists(key) and os.path.exists(crt):
        with open(crt, "rb") as fh:
            cp = fh.read()
        with open(key, "rb") as fh:
            kp = fh.read()
        return cp, kp, crt
    return None, None, None


def cert_public(con=None):
    c = _get("mail_cert", con)
    if c and c.get("cert_pem"):
        return {"source": "console", "thumbprint": c["thumbprint"], "not_after": c["not_after"],
                "created_at": c.get("created_at"), "subject": c.get("subject", "")}
    key, crt = _file_paths()
    if os.path.exists(key) and os.path.exists(crt):
        try:
            with open(crt, "rb") as fh:
                return {"source": "file", "path": crt, **_cert_info(fh.read())}
        except Exception as e:  # noqa: BLE001
            return {"source": "file", "path": crt, "error": str(e)}
    return None


def cert_pem(con=None):
    c = _get("mail_cert", con)
    if c and c.get("cert_pem"):
        return c["cert_pem"].encode()
    _, crt = _file_paths()
    if os.path.exists(crt):
        with open(crt, "rb") as fh:
            return fh.read()
    return None


def _configured(s, con=None):
    p = s.get("provider")
    if p == "smtp":
        return bool((s.get("smtp") or {}).get("host") and s.get("sender"))
    if p == "m365":
        m = s.get("m365") or {}
        return bool(m.get("tenant_id") and m.get("client_id") and s.get("sender") and cert_public(con))
    return False


def status(con=None):
    s = settings(con)
    return {"provider": s.get("provider", "none"), "enabled": bool(s.get("enabled")), "sender": s.get("sender") or "",
            "configured": _configured(s, con)}


def public(con=None):
    """Settings for the UI, without secrets."""
    s = settings(con)
    smtp = dict(s.get("smtp") or {})
    has_pw = bool(smtp.pop("password_enc", None))
    m = s.get("m365") or {}
    return {"provider": s.get("provider", "none"), "enabled": bool(s.get("enabled")), "sender": s.get("sender") or "",
            "sender_name": s.get("sender_name") or "", "legacy": bool(s.get("legacy")),
            "smtp": {"host": smtp.get("host", ""), "port": smtp.get("port", 587),
                     "security": smtp.get("security", "starttls"), "username": smtp.get("username", ""),
                     "tls_verify": smtp.get("tls_verify", True) is not False, "has_password": has_pw},
            "m365": {"tenant_id": m.get("tenant_id", ""), "client_id": m.get("client_id", "")},
            "cert": cert_public(con), "configured": _configured(s, con)}


def save(con, data, actor="local"):
    """Saves settings from the UI. Returns (public, error)."""
    import secretbox
    import tenants
    old = settings(con)
    provider = data.get("provider") or "none"
    if provider not in PROVIDERS:
        return None, "Unknown sending method."
    sender = (data.get("sender") or "").strip()
    if provider != "none" and not EMAIL_RE.match(sender):
        return None, "Enter a valid sender address."
    sender_name = (data.get("sender_name") or "").strip()[:100]
    d_smtp, d_m = data.get("smtp") or {}, data.get("m365") or {}
    smtp = {"host": (d_smtp.get("host") or "").strip(), "security": d_smtp.get("security") or "starttls",
            "username": (d_smtp.get("username") or "").strip(), "tls_verify": d_smtp.get("tls_verify", True) is not False}
    try:
        smtp["port"] = int(d_smtp.get("port") or {"ssl": 465, "none": 25}.get(smtp["security"], 587))
    except (TypeError, ValueError):
        return None, "The port must be a number."
    if smtp["security"] not in SECURITY or not 1 <= smtp["port"] <= 65535:
        return None, "Invalid SMTP security or port."
    if smtp["host"] and not HOST_RE.match(smtp["host"]):
        return None, "Invalid SMTP server."
    pw_old = None if old.get("legacy") else (old.get("smtp") or {}).get("password_enc")
    if d_smtp.get("password"):
        smtp["password_enc"] = secretbox.encrypt(d_smtp["password"], AAD_SMTP)
    elif pw_old and smtp["username"]:
        smtp["password_enc"] = pw_old
    m365 = {"tenant_id": (d_m.get("tenant_id") or "").strip(), "client_id": (d_m.get("client_id") or "").strip()}
    if provider == "smtp" and not smtp["host"]:
        return None, "Enter the SMTP server."
    if provider == "m365" and not (GUID_RE.match(m365["tenant_id"]) or TENANT_DOMAIN_RE.match(m365["tenant_id"])):
        return None, "Tenant ID must be a GUID or the tenant's domain (e.g. contoso.onmicrosoft.com)."
    if provider == "m365" and not GUID_RE.match(m365["client_id"]):
        return None, "Client ID must be a GUID (from the Entra app registration)."
    enabled = bool(data.get("enabled")) and provider != "none"
    _put(con, "mail", {"provider": provider, "enabled": enabled, "sender": sender, "sender_name": sender_name,
                       "smtp": smtp, "m365": m365}, actor)
    tenants.audit(con, None, "mail settings", f"{provider}, automatic sending {'on' if enabled else 'off'}",
                  actor)
    con.commit()
    return public(con), None


def generate_cert(con, actor="local", days=730):
    """New RSA 3072 certificate for the Entra app. The private key stays encrypted in the database; the .cer is uploaded to Entra."""
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    import secretbox
    import tenants
    days = max(30, min(int(days or 730), 1095))
    k = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Watchpost Report Mailer")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=days)).sign(k, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()).decode()
    info = _cert_info(pem)
    _put(con, "mail_cert", {"cert_pem": pem.decode(), "key_enc": secretbox.encrypt(key_pem, AAD_CERT),
                            "created_at": int(time.time()), **info}, actor)
    tenants.audit(con, None, "new mail certificate", f"thumbprint {info['thumbprint']}", actor)
    con.commit()
    return cert_public(con)


# ---------------- Microsoft 365 (Graph) ----------------

def _b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def get_token(s=None):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    s = s or settings()
    m = s.get("m365") or {}
    if not m.get("tenant_id") or not m.get("client_id"):
        raise MailError("Tenant ID and Client ID are missing (Settings > Outgoing mail).")
    cp, kp, _ = _load_cert()
    if not cp:
        raise MailError("No certificate: generate one in Settings > Outgoing mail.")
    cert = x509.load_pem_x509_certificate(cp)
    key = serialization.load_pem_private_key(kp, password=None)
    der = cert.public_bytes(serialization.Encoding.DER)
    token_url = f"https://login.microsoftonline.com/{m['tenant_id']}/oauth2/v2.0/token"
    header = {"alg": "RS256", "typ": "JWT", "x5t": _b64u(hashlib.sha1(der).digest()),  # noqa: S324 (required by Entra)
              "x5t#S256": _b64u(hashlib.sha256(der).digest())}
    now = int(time.time())
    claims = {"aud": token_url, "iss": m["client_id"], "sub": m["client_id"], "jti": str(uuid.uuid4()),
              "nbf": now - 60, "iat": now, "exp": now + 600}
    signing_input = f"{_b64u(json.dumps(header).encode())}.{_b64u(json.dumps(claims).encode())}"
    sig = key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    data = urllib.parse.urlencode({
        "client_id": m["client_id"], "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials",
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": f"{signing_input}.{_b64u(sig)}"}).encode()
    try:
        with urllib.request.urlopen(token_url, data, timeout=60) as resp:
            return json.load(resp)["access_token"]
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")
        try:
            body = json.loads(body).get("error_description", body)
        except ValueError:
            pass
        raise MailError(f"Token not obtained (HTTP {e.code}): {body[:400]}") from e
    except urllib.error.URLError as e:
        raise MailError(f"login.microsoftonline.com is unreachable: {e.reason}") from e


def _inline_images(html_body):
    """data: images (logo) -> (html with cid:, [(cid, subtype, bytes)]). Outlook often blocks data: URIs."""
    imgs = []
    # E-mail clients (Outlook, Gmail) do not show SVG: an SVG logo becomes the organisation name as text.
    name = html.escape(branding.display_name())
    html_body = re.sub(r'<img src="data:image/svg\+xml;base64,[A-Za-z0-9+/=]+"[^>]*>',
                       f'<span style="font:700 22px Segoe UI,Arial,sans-serif;color:{branding.get()["primary"]}">{name}</span>',
                       html_body)

    def _cid(m):
        cid = f"img{len(imgs) + 1}@esc"
        imgs.append((cid, m.group(1), base64.b64decode(m.group(2))))
        return f'src="cid:{cid}"'
    return re.sub(r'src="data:image/(png|jpeg|gif);base64,([A-Za-z0-9+/=]+)"', _cid, html_body), imgs


def _send_graph(s, recipients, subject, html_body, attachments, token=None):
    html_body, imgs = _inline_images(html_body)
    att = [{"@odata.type": "#microsoft.graph.fileAttachment", "name": f"{cid.split('@')[0]}.{sub}",
            "contentType": f"image/{sub}", "contentBytes": base64.b64encode(b).decode(), "isInline": True,
            "contentId": cid} for cid, sub, b in imgs]
    for p in attachments:
        if os.path.getsize(p) > MAX_ATTACH:
            raise MailError(f"Attachment {os.path.basename(p)} is larger than 3 MB.")
        with open(p, "rb") as fh:
            att.append({"@odata.type": "#microsoft.graph.fileAttachment", "name": os.path.basename(p),
                        "contentType": mimetypes.guess_type(p)[0] or "application/octet-stream",
                        "contentBytes": base64.b64encode(fh.read()).decode()})
    msg = {"subject": subject, "body": {"contentType": "HTML", "content": html_body},
           "toRecipients": [{"emailAddress": {"address": a}} for a in recipients]}
    name = s.get("sender_name") or branding.sender_name()
    if name:
        msg["from"] = {"emailAddress": {"address": s["sender"], "name": name}}
    if att:
        msg["attachments"] = att
    req = urllib.request.Request(f"{GRAPH}/users/{urllib.parse.quote(s['sender'])}/sendMail",
                                 data=json.dumps({"message": msg, "saveToSentItems": True}).encode(),
                                 headers={"Authorization": f"Bearer {token or get_token(s)}",
                                          "Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        hint = {401: "token rejected", 403: "no send permission for this mailbox (RBAC for Applications)",
                404: "sender mailbox does not exist"}.get(e.code, "")
        raise MailError(f"Sending failed (HTTP {e.code}) {hint}: {e.read().decode(errors='replace')[:300]}") from e


# ---------------- SMTP ----------------

def _smtp_connect(s):
    import secretbox
    c = s.get("smtp") or {}
    host, port, sec = c.get("host"), int(c.get("port") or 587), c.get("security") or "starttls"
    if not host:
        raise MailError("The SMTP server is not set.")
    ctx = ssl.create_default_context()
    if c.get("tls_verify") is False:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        if sec == "ssl":
            srv = smtplib.SMTP_SSL(host, port, timeout=30, context=ctx)
        else:
            srv = smtplib.SMTP(host, port, timeout=30)
            srv.ehlo()
            if sec == "starttls":
                srv.starttls(context=ctx)
                srv.ehlo()
        if c.get("username"):
            if not c.get("password_enc"):
                raise MailError("A username is set but no password is stored.")
            srv.login(c["username"], secretbox.decrypt(c["password_enc"], AAD_SMTP))
        return srv
    except smtplib.SMTPAuthenticationError as e:
        raise MailError(f"SMTP login rejected ({e.smtp_code}): {e.smtp_error.decode(errors='replace')[:200]}") from e
    except (smtplib.SMTPException, OSError) as e:
        raise MailError(f"SMTP connection to {host}:{port} failed: {e}") from e


def build_smtp_message(s, recipients, subject, html_body, attachments=()):
    html_body, imgs = _inline_images(html_body)
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = formataddr((s.get("sender_name") or branding.sender_name(), s["sender"]))
    msg["To"] = ", ".join(recipients)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=s["sender"].split("@")[-1])
    msg.set_content("This message is in HTML format.")
    msg.add_alternative(html_body, subtype="html")
    html_part = msg.get_payload()[-1]
    for cid, sub, b in imgs:
        html_part.add_related(b, maintype="image", subtype=sub, cid=f"<{cid}>")
    for p in attachments:
        ctype = (mimetypes.guess_type(p)[0] or "application/octet-stream").split("/", 1)
        with open(p, "rb") as fh:
            msg.add_attachment(fh.read(), maintype=ctype[0], subtype=ctype[1], filename=os.path.basename(p))
    return msg


def _send_smtp(s, recipients, subject, html_body, attachments):
    msg = build_smtp_message(s, recipients, subject, html_body, attachments)
    srv = _smtp_connect(s)
    try:
        refused = srv.send_message(msg)
    except smtplib.SMTPException as e:
        raise MailError(f"SMTP sending failed: {e}") from e
    finally:
        try:
            srv.quit()
        except Exception:  # noqa: BLE001
            pass
    if refused:
        raise MailError(f"The server rejected the recipients: {', '.join(refused)}")
    return 250


# ---------------- common ----------------

def send(recipients, subject, html_body, attachments=(), token=None):
    """attachments: file paths (PDF). Returns the status (202 Graph / 250 SMTP)."""
    s = settings()
    p = s.get("provider")
    if p == "smtp":
        return _send_smtp(s, recipients, subject, html_body, attachments)
    if p == "m365":
        return _send_graph(s, recipients, subject, html_body, attachments, token)
    raise MailError("Outgoing mail is not configured (Settings > Outgoing mail).")


def test_connection():
    """Check without sending: SMTP login or Graph token request. Returns a message."""
    s = settings()
    p = s.get("provider")
    if p == "smtp":
        srv = _smtp_connect(s)
        try:
            srv.noop()
        finally:
            srv.quit()
        c = s["smtp"]
        return f"SMTP connection to {c['host']}:{c.get('port')} works" + (" (login succeeded)." if c.get("username") else ".")
    if p == "m365":
        get_token(s)
        return "Token obtained: the certificate and app registration are fine. Nothing was sent."
    raise MailError("Choose a sending method and save the settings.")


def test_mail(to):
    if not EMAIL_RE.match(to or ""):
        raise MailError("Enter a valid address for the test message.")
    import report
    logo = report.logo_data_uri(report.load_cfg())
    s = settings()
    how = {"smtp": "SMTP", "m365": "Microsoft 365 (Graph)"}.get(s.get("provider"), "")
    body = (f'<p><img src="{logo}" alt="Watchpost" height="40"></p>' if logo else "") + \
        f"<p>Test message from Watchpost: sending via {how} works.</p><p>{branding.footer()}</p>"
    return send([to], "[TEST] Watchpost – test message", body)


def subject_for(tenant_name, d, lang="en"):
    import report
    report.set_lang(lang)
    a, b = report.fmt_d(d["start"]), report.fmt_d(d["end"] - 1)
    return f"{report.tr('title', lang)} – {tenant_name} – {a} – {b}"


def main():
    ap = argparse.ArgumentParser(description="Send e-mail (SMTP / Microsoft 365)")
    ap.add_argument("--test-token", action="store_true", help="connection check without sending")
    ap.add_argument("--test-mail", metavar="ADDRESS")
    args = ap.parse_args()
    try:
        if args.test_token:
            print(test_connection())
        elif args.test_mail:
            st = test_mail(args.test_mail)
            print(f"Sent to {args.test_mail} from {settings()['sender']} (status {st}).")
        else:
            print(json.dumps(public(), ensure_ascii=False, indent=2))
    except MailError as e:
        sys.exit(str(e))


if __name__ == "__main__":
    main()
