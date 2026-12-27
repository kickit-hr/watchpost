"""Server message translation for the UI.

Source language is English: code, log and database store English text. When the UI asks for Croatian
(X-ESC-Lang: hr header or ?lang=hr), known messages are translated with HR_EXACT / HR_PATTERNS.
Statuses stored by versions before 1b are Croatian; for English they are translated with LEGACY_*.
Unknown text is returned unchanged.
"""
import re

LANGS = ("en", "hr")

# ---------------- legacy: Croatian statuses stored by older versions -> English ----------------
LEGACY_EXACT = {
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


LEGACY_PATTERNS = [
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


LEGACY_PATTERNS.insert(0, (r"(\d+) detekcija, (\d+) uređaja", r"\1 detections, \2 devices"))
LEGACY_PATTERNS.append((r"zapisa", "records"))

# ---------------- English -> Croatian ----------------
HR_EXACT = {
    'Client ID: 2-31 characters, lowercase letters, digits and hyphen (e.g. acme).': 'Oznaka klijenta: 2-31 znak, mala slova, brojke i crtica (npr. acme).',
    'Enter the client name.': 'Upišite naziv klijenta.',
    'The report schedule is not valid.': 'Raspored izvještaja nije ispravan.',
    'Invalid collection frequency.': 'Neispravna učestalost prikupljanja.',
    'Select a client.': 'Odaberite klijenta.',
    'Client does not exist.': 'Klijent ne postoji.',
    'client does not exist': 'klijent ne postoji',
    'The schedule is not valid.': 'Raspored nije ispravan.',
    'Schedule does not exist.': 'Raspored ne postoji.',
    'The schedule has no recipients.': 'Raspored nema primatelja.',
    'Enter the user name and password.': 'Upišite korisnika i lozinku.',
    'To delete, type the client ID.': 'Za brisanje upišite oznaku klijenta.',
    'Collection is in progress, try again in a minute.': 'Prikupljanje je u tijeku, pokušajte za minutu.',
    'Collection is already running.': 'Prikupljanje već traje.',
    'Collection started.': 'Prikupljanje je pokrenuto.',
    'Unknown action.': 'Nepoznata akcija.',
    'Invalid JSON.': 'Neispravan JSON.',
    'Message not found': 'Poruka nije pronađena',
    'No clients.': 'Nema klijenata.',
    'Invalid date (DD.MM.YYYY).': 'Neispravan datum (DD.MM.GGGG).',
    'PDF was not created: Microsoft Edge/Chromium not found.': 'PDF nije napravljen: Microsoft Edge/Chromium nije pronađen.',
    'connection successful': 'veza uspješna',
    'invalid user/password or no View Statistics permission': 'neispravan korisnik/lozinka ili nema View Statistics prava',
    'no permission or licence': 'nema prava ili licence',
    'error': 'greška',
    'ESC user or password missing': 'nedostaje ESC korisnik ili lozinka',
    'Unknown region (us / eu / in).': 'Nepoznata regija (us / eu / in).',
    'Enter the OAuth Credentials.': 'Upišite OAuth Credentials.',
    'Event not found': 'Događaj nije pronađen',
    'Incident not found': 'Incident nije pronađen',
    'Unknown encrypted value format.': 'Nepoznat format šifrirane vrijednosti.',
    'The password cannot be decrypted (different master key?). Enter it again.': 'Lozinku nije moguće dešifrirati (drugi glavni ključ?). Upišite je ponovno.',
    'Unknown sending method.': 'Nepoznat način slanja.',
    'Enter a valid sender address.': 'Upišite ispravnu adresu pošiljatelja.',
    'The port must be a number.': 'Port mora biti broj.',
    'Invalid SMTP security or port.': 'Neispravna SMTP sigurnost ili port.',
    'Invalid SMTP server.': 'Neispravan SMTP poslužitelj.',
    'Enter the SMTP server.': 'Upišite SMTP poslužitelj.',
    'The SMTP server is not set.': 'SMTP poslužitelj nije upisan.',
    'Tenant ID and Client ID must be GUIDs (from the Entra app registration).': 'Tenant ID i Client ID moraju biti GUID (iz Entra app registracije).',
    "Tenant ID must be a GUID or the tenant's domain (e.g. contoso.onmicrosoft.com).": 'Tenant ID mora biti GUID ili domena tenanta (npr. contoso.onmicrosoft.com).',
    'Client ID must be a GUID (from the Entra app registration).': 'Client ID mora biti GUID (iz Entra app registracije).',
    'A username is set but no password is stored.': 'Upisano je korisničko ime, ali nema spremljene lozinke.',
    'Choose a sending method and save the settings.': 'Odaberite način slanja i spremite postavke.',
    'Enter a valid address for the test message.': 'Upišite ispravnu adresu za probnu poruku.',
    'Confirm the replacement to create a new certificate.': 'Za novi certifikat potvrdite zamjenu.',
    "Python package 'cryptography' is missing. Run: python -m pip install -r requirements.txt": "Nedostaje Python paket 'cryptography'. Pokrenite: python -m pip install -r requirements.txt",
    'Tenant ID: 2-31 characters, lowercase letters, digits and hyphen (e.g. acme).': 'Oznaka tenanta: 2-31 znak, mala slova, brojke i crtica (npr. acme).',
    'The selected client does not exist.': 'Odabrani klijent ne postoji.',
    'Enter the tenant name.': 'Upišite naziv tenanta.',
    'To delete, type the tenant ID.': 'Za brisanje upišite oznaku tenanta.',
    'SES tenant does not exist.': 'SES tenant ne postoji.',
    'The client has Email Security tenants. Delete them or move them to another client first.': 'Klijent ima Email Security tenante. Najprije ih obrišite ili premjestite drugom klijentu.',
    'The client has Symantec Endpoint tenants. Delete them or move them to another client first.': 'Klijent ima Symantec Endpoint tenante. Najprije ih obrišite ili premjestite drugom klijentu.',
    'no permission or licence (ETDR?)': 'nema prava ili licence (ETDR?)',
    'SES tenant does not exist': 'SES tenant ne postoji',
    'SES credentials missing': 'nedostaje SES vjerodajnica',
    'collection already running': 'prikupljanje već traje',
    'No certificate.': 'Nema certifikata.',
    'network error': 'mrežna greška',
    'Retention must be a number of days.': 'Retencija mora biti broj dana.',
    'Aggregates must be kept at least as long as detail data.': 'Dnevne brojke moraju se čuvati barem jednako dugo kao detaljni podaci.',
    'A shorter retention permanently deletes older data. Confirm to continue.': 'Kraća retencija trajno briše starije podatke. Potvrdite za nastavak.',
    'Colour must be a hex value such as #1E293B.': 'Boja mora biti heksadecimalna vrijednost, npr. #1E293B.',
    'The primary colour is too light: text in this colour on white would be hard to read.': 'Primarna boja je presvijetla: tekst u toj boji na bijeloj podlozi bio bi teško čitljiv.',
    'The logo could not be read.': 'Logo nije moguće pročitati.',
    'Choose a logo file.': 'Odaberite datoteku s logom.',
    'The logo is larger than 200 KB.': 'Logo je veći od 200 KB.',
    'The logo must be a PNG, JPEG or SVG file.': 'Logo mora biti PNG, JPEG ili SVG datoteka.',
    'The SVG contains scripts, links or embedded content. Export it as a plain SVG or PNG.': 'SVG sadrži skripte, poveznice ili ugrađeni sadržaj. Izvezite ga kao obični SVG ili PNG.',
    'Request too large.': 'Zahtjev je prevelik.',
    'Enter an e-mail address or a user name (at least 3 characters).': 'Upišite e-mail adresu ili korisničko ime (barem 3 znaka).',
    'To delete, type the address or user name again.': 'Za brisanje ponovno upišite adresu ili korisničko ime.',
}

# (regex, replacement) applied in order to parts of a status
HR_PATTERNS = [
    (r"Retention out of range: (?:\w+ )?(\d+)-(\d+) days\.", r"Retencija izvan raspona: \1-\2 dana."),
    (r"Too long: \w+ \(max (\d+) characters\)\.", r"Predugo: najviše \1 znakova."),
    (r"Invalid domain: ", "Neispravna domena: "),
    (r"Invalid e-mail address: ", "Neispravna e-mail adresa: "),
    (r"A client with ID '([^']*)' already exists\.", r"Klijent s oznakom '\1' već postoji."),
    (r"Tenant '([^']*)' does not exist\.", r"Tenant '\1' ne postoji."),
    (r"A tenant with ID '([^']*)' already exists\.", r"Tenant s oznakom '\1' već postoji."),
    (r"Master key not found: ", "Glavni ključ nije pronađen: "),
    (r"Master key in (.*) is not 32 bytes \(base64\)\.", r"Glavni ključ u \1 nije 32 bajta (base64)."),
    (r"(\d+) messages, (\d+) files", r"\1 poruka, \2 datoteka"),
    (r"(\d+) detections, (\d+) devices, (\d+) files", r"\1 detekcija, \2 uređaja, \3 datoteka"),
    (r"PDF not created: ", "PDF nije napravljen: "),
    (r"no Edge/Chromium", "nema Edge/Chromium"),
    (r"unknown reason", "nepoznat razlog"),
    (r"Chromium exit code ", "Chromium izlaz "),
    (r"sending not configured \(Settings > Outgoing mail\)", "slanje nije podešeno (Postavke > Slanje maila)"),
    (r"automatic sending disabled \(Settings > Outgoing mail\)", "automatsko slanje isključeno (Postavke > Slanje maila)"),
    (r"sending failed: ", "slanje nije uspjelo: "),
    (r"Sending failed", "Slanje nije uspjelo"),
    (r"no send permission for this mailbox", "nema prava slanja za ovaj sandučić"),
    (r"sender mailbox does not exist", "sandučić pošiljatelja ne postoji"),
    (r"sent: ", "poslano: "),
    (r"Token not obtained", "Token nije dobiven"),
    (r"Attachment (.*) is larger than 3 MB\.", r"Privitak \1 je veći od 3 MB."),
    (r"No certificate: generate one in Settings > Outgoing mail\.", "Nema certifikata: generirajte ga u Postavke > Slanje maila."),
    (r"Tenant ID and Client ID are missing \(Settings > Outgoing mail\)\.", "Nedostaju Tenant ID i Client ID (Postavke > Slanje maila)."),
    (r"Outgoing mail is not configured \(Settings > Outgoing mail\)\.", "Slanje maila nije podešeno (Postavke > Slanje maila)."),
    (r"login\.microsoftonline\.com is unreachable: ", "login.microsoftonline.com nije dostupan: "),
    (r"SMTP connection to (\S+) failed: ", r"SMTP veza prema \1 nije uspjela: "),
    (r"SMTP connection to (\S+) works \(login succeeded\)\.", r"SMTP veza prema \1 radi (prijava uspjela)."),
    (r"SMTP connection to (\S+) works\.", r"SMTP veza prema \1 radi."),
    (r"SMTP login rejected ", "SMTP prijava odbijena "),
    (r"SMTP sending failed: ", "SMTP slanje nije uspjelo: "),
    (r"The server rejected the recipients: ", "Poslužitelj je odbio primatelje: "),
    (r"Token obtained: the certificate and app registration are fine\. Nothing was sent\.", "Token je dobiven: certifikat i app registracija su u redu. Ništa nije poslano."),
    (r"Test message sent to (\S+)\.", r"Probna poruka je poslana na \1."),
    (r"No certificate: ", "Nema certifikata: "),
    (r"(HTTP \d+), (\d+) records", r"\1, \2 zapisa"),
    # Symantec Endpoint (SES)
    (r"events: (\d+) new", r"događaji: \1 novih"),
    (r"events: ", "događaji: "),
    (r"incidents: no permission or SES Complete licence", "incidenti: nema prava ili SES Complete licence"),
    (r"incidents: ", "incidenti: "),
    (r"devices: ", "uređaji: "),
    (r"connection successful: token OK, devices ", "veza uspješna: token OK, uređaja "),
    (r"token rejected: wrong credentials or wrong region", "token odbijen: kriva vjerodajnica ili kriva regija"),
    (r"token rejected: the application has no permissions", "token odbijen: aplikacija nema prava"),
    (r"token rejected", "token odbijen"),
    (r"token quota exhausted", "kvota za token je potrošena"),
    (r"local limit (\d+)/h for (\w+) reached, continuing next hour", r"lokalni limit \1/h za \2 je dosegnut, nastavak u idućem satu"),
    (r"API quota exhausted", "kvota API-ja je potrošena"),
    (r"unauthorised \(token\)", "neovlašteno (token)"),
    (r"no permission or licence", "nema prava ili licence"),
    (r"bad request", "neispravan zahtjev"),
    (r"SES credentials missing", "nedostaje SES vjerodajnica"),
    (r"collection already running", "prikupljanje već traje"),
    (r"network error", "mrežna greška"),
    (r"^error: ", "greška: "),
]


HR_EXACT.update({
    'Login required.': 'Potrebna je prijava.',
    'Access denied.': 'Pristup odbijen.',
    'Change your password first.': 'Najprije promijenite lozinku.',
    'Wrong user name or password.': 'Pogrešno korisničko ime ili lozinka.',
    'The account is locked after too many failed logins. Try again in 15 minutes.': 'Račun je zaključan nakon previše neuspjelih prijava. Pokušajte ponovno za 15 minuta.',
    'Too many failed logins from this address. Try again later.': 'Previše neuspjelih prijava s ove adrese. Pokušajte kasnije.',
    'Too many failed attempts from this address. Try again later.': 'Previše neuspjelih pokušaja s ove adrese. Pokušajte kasnije.',
    'The first admin already exists. Sign in.': 'Prvi admin već postoji. Prijavite se.',
    'Wrong setup token. It is in the log: docker compose logs web': 'Pogrešan token. Nalazi se u logu: docker compose logs web',
    'The current password is wrong.': 'Trenutna lozinka nije ispravna.',
    'The new password must differ from the current one.': 'Nova lozinka mora se razlikovati od trenutne.',
    'The password must not be the user name.': 'Lozinka ne smije biti jednaka korisničkom imenu.',
    'The password is too long.': 'Lozinka je preduga.',
    'The login is switched off (WATCHPOST_AUTH=off).': 'Prijava je isključena (WATCHPOST_AUTH=off).',
    'User name: 2-64 characters, lowercase letters, digits and . _ @ -': 'Korisničko ime: 2-64 znaka, mala slova, brojke i . _ @ -',
    'An external user cannot be an admin.': 'Vanjski korisnik ne može biti admin.',
    'You can only give permissions on clients where you have full access.': 'Prava možete davati samo na klijentima na kojima imate puna prava.',
    'Only an admin can create admins.': 'Samo admin može izraditi admina.',
    'Give the user access to at least one client (or make them an admin).': 'Dajte korisniku pristup barem jednom klijentu (ili ga postavite za admina).',
    'User does not exist.': 'Korisnik ne postoji.',
    'You cannot change this user.': 'Ne možete mijenjati ovog korisnika.',
    'Change your own password under your name (top right).': 'Vlastitu lozinku promijenite pod svojim imenom (gore desno).',
    'You cannot remove your own admin access or deactivate yourself.': 'Ne možete sebi ukloniti admin prava ni deaktivirati sebe.',
    'At least one active admin must stay.': 'Mora ostati barem jedan aktivan admin.',
    'You cannot delete yourself.': 'Ne možete obrisati sebe.',
    'You cannot delete this user.': 'Ne možete obrisati ovog korisnika.',
    'Search by text is not available with pseudonymised access.': 'Pretraga po tekstu nije dostupna uz pseudonimizirani pristup.',
})
HR_PATTERNS += [
    (r"The password must have at least (\d+) characters\.", r"Lozinka mora imati najmanje \1 znakova."),
    (r"The user '(.+)' already exists\.", r"Korisnik '\1' već postoji."),
    (r"Client '(.+)' does not exist\.", r"Klijent '\1' ne postoji."),
]

def norm(lang):
    return lang if lang in LANGS else "en"


def _sub(s, exact, patterns):
    if s in exact:
        return exact[s]
    for pat, rep in patterns:
        s = re.sub(pat, rep, s)
    return s


def text(s, lang):
    if not isinstance(s, str) or not s:
        return s
    if norm(lang) == "hr":
        return _sub(s, HR_EXACT, HR_PATTERNS)
    return _sub(s, LEGACY_EXACT, LEGACY_PATTERNS)


TEXT_KEYS = ("error", "message", "status", "last_status", "last_collect_status", "last_report_status")


def apply(data, lang):
    """Translates known text fields in a JSON response (recursively)."""
    if isinstance(data, dict):
        return {k: (text(v, lang) if k in TEXT_KEYS and isinstance(v, str) else apply(v, lang)) for k, v in data.items()}
    if isinstance(data, list):
        return [apply(v, lang) for v in data]
    return data
