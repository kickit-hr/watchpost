"""Prijevod poruka servera za sučelje (hr -> en).

Poruke u kodu, logu i bazi ostaju na hrvatskom; server ih prevodi kad sučelje traži engleski
(zaglavlje X-ESC-Lang: en ili ?lang=en). Nepoznat tekst ostaje kakav jest.
"""
import re

LANGS = ("en", "hr")

EXACT = {
    "Oznaka klijenta: 2-31 znak, mala slova, brojke i crtica (npr. acme).":
        "Client ID: 2-31 characters, lowercase letters, digits and hyphen (e.g. acme).",
    "Upišite naziv klijenta.": "Enter the client name.",
    "Raspored izvještaja nije ispravan.": "The report schedule is not valid.",
    "Neispravna učestalost dohvaćanja.": "Invalid collection frequency.",
    "Klijent ne postoji.": "Client does not exist.",
    "klijent ne postoji": "client does not exist",
    "Raspored nije ispravan.": "The schedule is not valid.",
    "Raspored ne postoji.": "Schedule does not exist.",
    "Raspored nema primatelja.": "The schedule has no recipients.",
    "Upišite korisnika i lozinku.": "Enter the user name and password.",
    "Za brisanje upišite oznaku klijenta.": "To delete, type the client ID.",
    "Prikupljanje je u tijeku, pokušajte za minutu.": "Collection is in progress, try again in a minute.",
    "Prikupljanje već traje.": "Collection is already running.",
    "Prikupljanje je pokrenuto.": "Collection started.",
    "Nepoznata akcija.": "Unknown action.",
    "Neispravan JSON.": "Invalid JSON.",
    "Poruka nije pronađena": "Message not found",
    "Nema klijenata.": "No clients.",
    "Neispravan datum (DD.MM.GGGG).": "Invalid date (DD.MM.YYYY).",
    "PDF nije napravljen: Microsoft Edge/Chromium nije pronađen.": "PDF was not created: Microsoft Edge/Chromium not found.",
    "veza uspješna": "connection successful",
    "neispravan korisnik/lozinka ili nema View Statistics prava": "invalid user/password or no View Statistics permission",
    "nema prava ili licence": "no permission or licence",
    "greška": "error",
    "nedostaje ESC korisnik ili lozinka": "ESC user or password missing",
    "Nepoznata regija (us / eu / in).": "Unknown region (us / eu / in).",
    "Upišite OAuth Credentials.": "Enter the OAuth Credentials.",
    "Događaj nije pronađen": "Event not found",
    "Incident nije pronađen": "Incident not found",
    "Nepoznat format šifrirane vrijednosti.": "Unknown encrypted value format.",
    "Lozinku nije moguće dešifrirati (drugi glavni ključ?). Upišite je ponovno.":
        "The password cannot be decrypted (different master key?). Enter it again.",
    "Nepoznat način slanja.": "Unknown sending method.",
    "Upišite ispravnu adresu pošiljatelja.": "Enter a valid sender address.",
    "Port mora biti broj.": "The port must be a number.",
    "Neispravna SMTP sigurnost ili port.": "Invalid SMTP security or port.",
    "Neispravan SMTP poslužitelj.": "Invalid SMTP server.",
    "Upišite SMTP poslužitelj.": "Enter the SMTP server.",
    "SMTP poslužitelj nije upisan.": "The SMTP server is not set.",
    "Tenant ID i Client ID moraju biti GUID (iz Entra app registracije).": "Tenant ID and Client ID must be GUIDs (from the Entra app registration).",
    "Upisano je korisničko ime, ali nema spremljene lozinke.": "A username is set but no password is stored.",
    "Odaberite način slanja i spremite postavke.": "Choose a sending method and save the settings.",
    "Upišite ispravnu adresu za probnu poruku.": "Enter a valid address for the test message.",
    "Za novi certifikat potvrdite zamjenu.": "Confirm the replacement to create a new certificate.",
    "Nedostaje Python paket 'cryptography'. Pokrenite: python -m pip install -r requirements.txt":
        "Python package 'cryptography' is missing. Run: python -m pip install -r requirements.txt",
    "Oznaka tenanta: 2-31 znak, mala slova, brojke i crtica (npr. acme).": "Tenant ID: 2-31 characters, lowercase letters, digits and hyphen (e.g. acme).",
    "Odabrani klijent ne postoji.": "The selected client does not exist.",
    "Upišite naziv tenanta.": "Enter the tenant name.",
    "Upišite naziv klijenta.": "Enter the client name.",
    "Za brisanje upišite oznaku tenanta.": "To delete, type the tenant ID.",
    "Za brisanje upišite oznaku klijenta.": "To delete, type the client ID.",
    "SES tenant ne postoji.": "SES tenant does not exist.",
    "Klijent ima Email Security tenante. Najprije ih obrišite ili premjestite drugom klijentu.": "The client has Email Security tenants. Delete them or move them to another client first.",
    "Klijent ima Symantec Endpoint tenante. Najprije ih obrišite ili premjestite drugom klijentu.": "The client has Symantec Endpoint tenants. Delete them or move them to another client first.",
    "Neispravna učestalost dohvaćanja.": "Invalid collection frequency.",
}

# (regex, zamjena) – primjenjuju se redom na dijelove statusa
PATTERNS = [
    (r"Neispravna domena: ", "Invalid domain: "),
    (r"Neispravna e-mail adresa: ", "Invalid e-mail address: "),
    (r"Klijent s oznakom '([^']*)' već postoji\.", r"A client with ID '\1' already exists."),
    (r"Tenant s oznakom '([^']*)' već postoji\.", r"A tenant with ID '\1' already exists."),
    (r"Glavni ključ nije pronađen: ", "Master key not found: "),
    (r"Glavni ključ u (.*) nije 32 bajta \(base64\)\.", r"Master key in \1 is not 32 bytes (base64)."),
    (r"(\d+) poruka, (\d+) datoteka", r"\1 messages, \2 files"),
    (r"PDF nije napravljen: ", "PDF not created: "),
    (r"nema Edge/Chromium", "no Edge/Chromium"),
    (r"nepoznat razlog", "unknown reason"),
    (r"Chromium izlaz ", "Chromium exit code "),
    (r"slanje nije podešeno \(Postavke > Slanje maila\)", "sending not configured (Settings > Outgoing mail)"),
    (r"automatsko slanje isključeno \(Postavke > Slanje maila\)", "automatic sending disabled (Settings > Outgoing mail)"),
    (r"slanje nije uspjelo: ", "sending failed: "),
    (r"Slanje nije uspjelo", "Sending failed"),
    (r"poslano: ", "sent: "),
    (r"Token nije dobiven", "Token not obtained"),
    (r"Privitak (.*) je veći od 3 MB\.", r"Attachment \1 is larger than 3 MB."),
    (r"Nema certifikata: generirajte ga u Postavke > Slanje maila\.", "No certificate: generate one in Settings > Outgoing mail."),
    (r"Nedostaju Tenant ID i Client ID \(Postavke > Slanje maila\)\.", "Tenant ID and Client ID are missing (Settings > Outgoing mail)."),
    (r"Slanje maila nije podešeno \(Postavke > Slanje maila\)\.", "Outgoing mail is not configured (Settings > Outgoing mail)."),
    (r"login\.microsoftonline\.com nije dostupan: ", "login.microsoftonline.com is unreachable: "),
    (r"SMTP veza prema (\S+) nije uspjela: ", r"SMTP connection to \1 failed: "),
    (r"SMTP veza prema (\S+) radi \(prijava uspjela\)\.", r"SMTP connection to \1 works (login succeeded)."),
    (r"SMTP veza prema (\S+) radi\.", r"SMTP connection to \1 works."),
    (r"SMTP prijava odbijena ", "SMTP login rejected "),
    (r"SMTP slanje nije uspjelo: ", "SMTP sending failed: "),
    (r"Poslužitelj je odbio primatelje: ", "The server rejected the recipients: "),
    (r"Token je dobiven: certifikat i app registracija su u redu\. Ništa nije poslano\.", "Token obtained: the certificate and app registration are fine. Nothing was sent."),
    (r"Probna poruka je poslana na (\S+)\.", r"Test message sent to \1."),
    (r"Nema certifikata: ", "No certificate: "),
    (r"(HTTP \d+), (\d+) zapisa", r"\1, \2 records"),
    # Symantec Endpoint (SES)
    (r"događaji: (\d+) novih", r"events: \1 new"),
    (r"događaji: ", "events: "),
    (r"incidenti: nema prava ili SES Complete licence", "incidents: no permission or SES Complete licence"),
    (r"incidenti: ", "incidents: "),
    (r"uređaji: ", "devices: "),
    (r"veza uspješna: token OK, uređaja ", "connection successful: token OK, devices "),
    (r"token odbijen: kriva vjerodajnica ili kriva regija", "token rejected: wrong credentials or wrong region"),
    (r"token odbijen: aplikacija nema prava", "token rejected: the application has no permissions"),
    (r"kvota za token je potrošena", "token quota exhausted"),
    (r"lokalni limit (\d+)/h za (\w+) je dosegnut, nastavak u idućem satu", r"local limit \1/h for \2 reached, continuing next hour"),
    (r"kvota API-ja je potrošena", "API quota exhausted"),
    (r"neovlašteno \(token\)", "unauthorised (token)"),
    (r"nema prava ili licence", "no permission or licence"),
    (r"neispravan zahtjev", "bad request"),
    (r"nedostaje SES vjerodajnica", "SES credentials missing"),
    (r"prikupljanje već traje", "collection already running"),
    (r"mrežna greška", "network error"),
    (r"^greška: ", "error: "),
]


def norm(lang):
    return lang if lang in LANGS else "en"


def text(s, lang):
    if norm(lang) == "hr" or not isinstance(s, str) or not s:
        return s
    if s in EXACT:
        return EXACT[s]
    for pat, rep in PATTERNS:
        s = re.sub(pat, rep, s)
    return s


TEXT_KEYS = ("error", "message", "status", "last_status", "last_collect_status", "last_report_status")


def apply(data, lang):
    """Prevodi poznata tekstualna polja u JSON odgovoru (rekurzivno)."""
    if norm(lang) == "hr":
        return data
    if isinstance(data, dict):
        return {k: (text(v, lang) if k in TEXT_KEYS and isinstance(v, str) else apply(v, lang)) for k, v in data.items()}
    if isinstance(data, list):
        return [apply(v, lang) for v in data]
    return data
