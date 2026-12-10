# RootPulse – Linux-MDM über SSH

Zentrale Verwaltung von Debian/Ubuntu-Geräten: Updates anstoßen, Versionen & Gerätedetails einsehen,
eigene Befehle als root ausführen. Alles läuft über SSH (Login als normaler User → `su -` auf root in einer PTY).
Jeder Befehl und jede Ausgabe landet im **Aktionslog**; stellt ein Gerät eine Rückfrage (z.B. dpkg-Conffile-Konflikt),
wird die Aktion als **„Wartet auf Eingabe“** markiert und kann im Web-UI beantwortet werden.

## Installation auf dem Server

Auf dem Server werden nur `docker-compose.yml` und eine `.env` gebraucht:

```bash
mkdir rootpulse && cd rootpulse
curl -fsSL -H "Authorization: Bearer <TOKEN>"   https://raw.githubusercontent.com/cliworks-dev/RootPulse/main/docker-compose.yml -o docker-compose.yml
cat > .env <<EOT
ROOTPULSE_SECRET=$(openssl rand -hex 32)
ROOTPULSE_ADMIN_PASSWORD=bitte-aendern
ROOTPULSE_GITHUB_TOKEN=<TOKEN>
EOT
echo "<TOKEN>" | docker login ghcr.io -u cliworks-dev --password-stdin
docker compose up -d
```

`<TOKEN>` = GitHub **Personal Access Token (classic)** mit den Scopes `repo` und `read:packages`
(das Repo ist privat; RootPulse braucht ihn für den Release-Check und den Image-Pull).

UI: http://server:8000 – Login `admin` / Passwort aus `.env`
(ohne `ROOTPULSE_ADMIN_PASSWORD` wird beim ersten Start ein Passwort erzeugt und ins Container-Log geschrieben).

**`ROOTPULSE_SECRET` nicht verlieren/ändern** – damit sind die Geräte-Passwörter in der DB verschlüsselt.
Hinter einem HTTPS-Reverse-Proxy `ROOTPULSE_HTTPS=1` setzen (Secure-Cookie). Daten liegen im Volume `rootpulse-data`.

## Updates

- **Neue Version veröffentlichen:** `git tag v0.2.0 && git push origin v0.2.0` → GitHub Actions testet, baut das Image
  (`ghcr.io/cliworks-dev/rootpulse:0.2.0` + `:latest`, amd64/arm64) und legt ein Release mit Changelog an.
- **Auf dem Server einspielen:** UI → *System* → „Jetzt aktualisieren“. RootPulse prüft alle 6 h (oder per Knopf) auf neue
  Releases. Beim Update startet ein kurzer Helfer-Container (`docker:cli`), der `docker compose pull && up -d` für den
  RootPulse-Service ausführt; Daten bleiben im Volume. Das Protokoll des letzten Updates steht auf der System-Seite.
  Updates sind gesperrt, solange Aktionen auf Geräten laufen.
- **Achtung:** Dafür ist `/var/run/docker.sock` in den Container gemountet – das entspricht Root-Rechten auf dem Docker-Host.
  Wer das nicht will, entfernt die Zeile in `docker-compose.yml` und aktualisiert manuell per `docker compose pull && docker compose up -d`.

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
python tests/test_ssh_parse.py   # oder: pytest
```
