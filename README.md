# RootPulse – Linux-MDM über SSH

Zentrale Verwaltung von Debian/Ubuntu- und Red-Hat-Geräten (RHEL 8+, Rocky, AlmaLinux, CentOS Stream, Fedora): Updates anstoßen, Versionen & Gerätedetails einsehen,
eigene Befehle als root ausführen. Alles läuft über SSH in einer PTY, je nach Gerät auf einem von drei Wegen:

- **su:** Login als normaler User → `su -` mit Root-Passwort
- **sudo:** Haken „Benutzer hat sudo-Rechte“ → `sudo -i` mit dem Passwort des Users (auch NOPASSWD), kein Root-Passwort nötig
- **direkt:** kein SSH-Benutzer eingetragen → Login direkt als root (sofern das Gerät Root-Login erlaubt)

Den Paketmanager erkennt RootPulse selbst: `apt` auf Debian/Ubuntu, `dnf` auf der Red-Hat-Familie. Auf RHEL-Systemen liefert
`dnf-plugins-core` die Neustart-Erkennung (`needs-restarting`) und gesperrte Pakete (`versionlock`); ohne das Paket fehlen nur diese Angaben.

Sicherheits-Updates zeigen die behobenen CVEs. Ihre CVSS-Bewertung holt RootPulse bei der NVD (services.nvd.nist.gov) – dabei
gehen nur CVE-Nummern raus, keine Hostnamen oder Paketlisten. Lücken der Stufe Hoch/Kritisch erscheinen als Warnung im Dashboard.
Ohne API-Schlüssel erlaubt die NVD nur wenige Abfragen pro Minute; mit `ROOTPULSE_NVD_API_KEY`
([kostenlos beantragen](https://nvd.nist.gov/developers/request-an-api-key)) geht es etwa zehnmal schneller.
Bekannte Lücken **ohne** verfügbares Update (Debian, Ubuntu, RHEL/Rocky/Alma 8–10) gleicht RootPulse täglich lokal ab: Es lädt dafür die
Sicherheitsdaten der Distribution (security-tracker.debian.org, security-metadata.canonical.com bzw. security.access.redhat.com) je Release herunter –
nach außen geht nur der Release-Name. Für RHEL 10 gibt es keine solche Datei; dort fragt RootPulse Red Hats
Sicherheits-API je CVE ab (nur CVE-Nummern; der erste Abgleich dauert einige Stunden, danach nur Änderungen). Zu sehen unter *Pakete → Lücken ohne Update*, im Geräte-Tab und im Dashboard.
RHEL/CentOS 7 (nur `yum`) wird nicht unterstützt.
Jeder Befehl und jede Ausgabe landet im **Aktionslog**; stellt ein Gerät eine Rückfrage (z.B. dpkg-Conffile-Konflikt),
wird die Aktion als **„Wartet auf Eingabe“** markiert und kann im Web-UI beantwortet werden.

## Massenaktionen

Dashboard → Schnellaktionen (Inventar aller Geräte, Updates überall, Sicherheits-Updates, Neustart wo nötig) oder
*Geräte → Massenaktion*: beliebige Aktion auf *alle Geräte*, *mit Updates*, *mit Sicherheits-Updates*, *Neustart nötig*
oder *Fehler beim letzten Lauf*. Alternativ Geräte per Checkbox auswählen. Geräte mit laufender Aktion werden
übersprungen; höchstens `ROOTPULSE_PARALLEL` (Standard 10) SSH-Sitzungen laufen gleichzeitig, der Rest wartet in der
Warteschlange. Jede Massenaktion hat eine Fortschrittsseite mit Live-Zählern und „Alle abbrechen“.

## Zeitpläne

*Zeitpläne* führen Aktionen automatisch aus – täglich, wöchentlich (Wochentage wählbar), stündlich oder per
Cron-Ausdruck, auf allen Geräten, einer Gerätegruppe oder z.B. nur auf Geräten mit Updates. Beispiele: täglich 03:00
Paketquellen aktualisieren, sonntags Sicherheits-Updates installieren, danach „Neu starten, wo nötig“.
Ein Zeitplan läuft mit den Rechten dessen, der ihn zuletzt gespeichert hat. Beschäftigte Geräte werden übersprungen,
verpasste Termine (RootPulse war aus) nicht nachgeholt. Zeitzone über `ROOTPULSE_TZ` (Standard `Europe/Berlin`).

## Benutzer, Rollen und LDAP

- **Rollen** bündeln Rechte: Geräte ansehen/bearbeiten/anlegen, jede Aktion einzeln (Inventar, apt update, Upgrade,
  Neustart, eigene Befehle, Rückfragen beantworten, Abbrechen) sowie Verwaltung (Gerätegruppen, Benutzer & Rollen,
  LDAP, RootPulse-Update). Mitgeliefert: *Administrator* (immer alles), *Operator*, *Nur lesen*.
- **Gerätegruppen** begrenzen eine Rolle auf bestimmte Geräte (z.B. „Team Web darf nur Webserver upgraden“) und sind
  zugleich Ziele für Massenaktionen. Ein Gerät kann in mehreren Gruppen sein.
- **LDAP / Active Directory** ist optional (*Benutzer & Rechte → LDAP*). Anmelden dürfen nur Mitglieder von Gruppen,
  die in einer Rolle hinterlegt sind (verschachtelte AD-Gruppen werden aufgelöst), oder einzeln freigegebene
  Benutzer. Rollen aus Gruppen werden bei jedem Login neu gelesen. Lokale Benutzer funktionieren immer weiter und
  haben bei gleichem Namen Vorrang; mindestens ein lokaler Administrator bleibt immer erhalten.
- Beim Update von einer älteren Version werden alle bestehenden Benutzer Administratoren.

## Dienste

Das Inventar liest die systemd-Dienste jedes Geräts aus. Auf der Geräteseite (Tab *Dienste*) lassen sie sich starten,
stoppen, neu starten und der Autostart an- oder abschalten (Recht „Dienste …“). Fehlgeschlagene Dienste stehen oben und
erscheinen auf Dashboard und Geräteliste. Nach jeder Dienst-Aktion wird der Status des Dienstes sofort aktualisiert.

## Lokale Benutzer und SSH-Schlüssel

Das Inventar liest die lokalen Konten (root und UID ≥ 1000) samt ihren `authorized_keys` aus. Auf der Geräteseite
(Tab *Benutzer*) lassen sich mit dem Recht „Lokale Linux-Benutzer und SSH-Schlüssel verwalten“ Benutzer anlegen
(ohne Passwort, optional gleich mit SSH-Schlüssel), sperren/entsperren (sperrt auch die Schlüssel-Anmeldung), löschen
(das Home-Verzeichnis bleibt), Admin-Rechte über die Gruppe `sudo` bzw. `wheel` vergeben und SSH-Schlüssel hinzufügen
oder entfernen. root lässt sich nicht sperren oder löschen. Das Recht ist faktisch root-Zugang – nur an Admins vergeben.
Benötigt `setpriv` (util-linux) auf dem Gerät.

## Befehlsvorlagen

Unter *Befehlsvorlagen* (Recht „Befehlsvorlagen verwalten“) gespeicherte Befehle mit Platzhaltern wie
`journalctl -u {{dienst}} -n {{zeilen}}`. Jede Vorlage ist ein eigenes Recht, das unter *Rollen* freigegeben wird –
so dürfen z.B. Operatoren „nginx neu laden“ ausführen, aber keine beliebigen Befehle. Platzhalter werden beim Ausführen
abgefragt und automatisch maskiert, eingeschleuste Befehle sind damit nicht möglich. Vorlagen gibt es auf der
Geräteseite, bei Massenaktionen und in Zeitplänen.

## Paketsuche

Unter *Pakete* durchsucht RootPulse die installierten Pakete aller Geräte (Stand: letztes Inventar), optional mit
Versionsfilter – z.B. `openssl` mit Version `<` `3.0.13`, um nach einer Sicherheitsmeldung alle betroffenen Geräte zu
finden. Verfügbare Updates werden direkt angezeigt (rot = Sicherheitsupdate). Ohne Epoche eingegebene Versionen werden
ohne Epoche verglichen. Jeder sieht nur Geräte, für die er Rechte hat.

## Backup & Wiederherstellung

Unter *Backup* (Recht „Backups herunterladen und wiederherstellen“) lädt RootPulse die komplette Datenbank als
`.db`-Datei herunter: Geräte, Benutzer, Rollen, Gruppen, Zeitpläne, LDAP, CAs und das Aktionslog. Beim Einspielen
werden alle aktuellen Daten ersetzt und alle Benutzer abgemeldet. Geräte-Passwörter sind mit `ROOTPULSE_SECRET`
verschlüsselt – eine Sicherung lässt sich nur mit **demselben** Secret einspielen, RootPulse prüft das vorher.

## Installation mit Portainer

1. **Stack anlegen:** *Stacks → Add stack → Web editor*, Name `rootpulse`, Inhalt von
   [`docker-compose.yml`](docker-compose.yml) einfügen.
2. **Environment variables** im selben Formular:

   | Name | Wert |
   |---|---|
   | `ROOTPULSE_SECRET` | zufällig, mind. 32 Zeichen (`openssl rand -hex 32`) – **nie ändern** |
   | `ROOTPULSE_ADMIN_PASSWORD` | Passwort für den ersten Login als `admin` |

3. *Deploy the stack* → UI unter `http://<host>:8000`.

Das Image `ghcr.io/cliworks-dev/rootpulse` ist öffentlich, ein Registry-Login ist nicht nötig.

## Installation ohne Portainer

```bash
mkdir rootpulse && cd rootpulse   # docker-compose.yml hineinkopieren
cat > .env <<EOT
ROOTPULSE_SECRET=$(openssl rand -hex 32)
ROOTPULSE_ADMIN_PASSWORD=bitte-aendern
EOT
docker compose up -d
```

UI: http://server:8000 – Login `admin` / Passwort aus `.env`
(ohne `ROOTPULSE_ADMIN_PASSWORD` wird beim ersten Start ein Passwort erzeugt und ins Container-Log geschrieben).

**`ROOTPULSE_SECRET` nicht verlieren/ändern** – damit sind die Geräte-Passwörter in der DB verschlüsselt.
Hinter einem HTTPS-Reverse-Proxy `ROOTPULSE_HTTPS=1` setzen (Secure-Cookie). Daten liegen im Volume `rootpulse-data`.

## Updates

- **Neue Version veröffentlichen:** `git tag v0.2.0 && git push origin v0.2.0` → GitHub Actions testet, baut das Image
  (`ghcr.io/cliworks-dev/rootpulse:0.2.0` + `:latest`, amd64/arm64) und legt ein Release mit Changelog an.
- **Auf dem Server einspielen:** UI → *System* → „Jetzt aktualisieren“. RootPulse prüft alle 6 h (oder per Knopf) auf neue
  Releases. Beim Update lädt RootPulse das neue Image und startet daraus einen kurzen Helfer-Container
  (`rootpulse-updater`), der den RootPulse-Container mit identischer Konfiguration (Ports, Volumes, Env, Netzwerke,
  Labels) neu erstellt. Startet die neue Version nicht, wird automatisch auf die alte zurückgerollt.
  Funktioniert mit Portainer-Stacks, docker compose und `docker run`. Daten bleiben im Volume; das Protokoll
  des letzten Updates steht auf der System-Seite. Updates sind gesperrt, solange Aktionen auf Geräten laufen.
- **Achtung:** Dafür ist `/var/run/docker.sock` in den Container gemountet – das entspricht Root-Rechten auf dem Docker-Host.
  Wer das nicht will, entfernt die Zeile und aktualisiert manuell (Portainer: Stack → *Update the stack* mit „Re-pull image“).

### Hinter einem TLS-Proxy (z.B. Zscaler)

Meldet der Update-Check `CERTIFICATE_VERIFY_FAILED`, bietet die System-Seite die vom Proxy ausgelieferte Kette direkt
zum Import an (Root-CA vorausgewählt, Fingerprint vorher mit der IT abgleichen). Alternativ unter *System →
Vertrauenswürdige Zertifizierungsstellen* eine PEM/DER-Datei hochladen. Entfernen ist dort jederzeit möglich.
Das Image selbst lädt der Docker-Dienst des Hosts – der Host muss der CA deshalb ebenfalls vertrauen
(z.B. `/usr/local/share/ca-certificates/` + `update-ca-certificates`, danach Docker neu starten).

## Entwicklung

`docker-compose.override.yml` (wird automatisch mitgeladen) baut lokal statt zu pullen:

```bash
echo "ROOTPULSE_SECRET=$(openssl rand -hex 32)" > .env
docker compose up -d --build
```

## Testgerät

```bash
docker compose --profile test up -d --build
```
Gerät anlegen: Host `testdevice`, Port 22, User `admin`/`admin`, Root `root`/`rootpw`.
Rückfrage ausprobieren: Eigener Befehl `printf "Weiter? [y/N] "; read a; echo "Antwort: $a"`.

## Sicherheit

- Geräte-Passwörter: Fernet-verschlüsselt; erscheinen nie im Log (Eingaben bei `su` als `***`, Ausgabe wird maskiert).
- SSH-Host-Keys: Trust-on-first-use, bei Abweichung wird die Verbindung abgelehnt (Reset in den Gerätedetails).
- UI-Passwörter: scrypt. Session-Cookie `SameSite=Strict` (CSRF-Schutz), WebSocket mit Origin-Prüfung.

## Tests

```bash
python tests/test_ssh_parse.py && python tests/test_access.py   # oder: pytest
```
