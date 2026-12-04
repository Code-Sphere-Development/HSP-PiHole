# HSP-PiHole

Pi-hole-Plugin für HomeSphere. Es bringt einen [Pi-hole](https://pi-hole.net) nach HomeSphere: den Werbeblocker als Schalter (auch
für eine begrenzte Zeit), die Statistik, die Versionen und die Erreichbarkeit, nutzbar auf Dashboards und in Automationen.
Plugin-ID: `pihole`. Gesprochen wird die REST-API von **Pi-hole v6**; **Pi-hole v5** wird als Rückfall unterstützt.

## Was es kann

Ein Gerät **Pi-hole** (die Geräte-ID stammt aus dem Host der Adresse). Namen nach Systemsprache, de/en.

| In HomeSphere | Art | Herkunft (v6) |
|---|---|---|
| **Werbeblocker** | Schalter (ein/aus) | `GET`/`POST /api/dns/blocking` |
| **Für 5 Minuten pausieren**, **Für 30 Minuten pausieren** | Tasten | `POST /api/dns/blocking` mit `timer` |
| **Pause endet** | Sensor (Zeitpunkt), leer ohne Pause | `timer` (Restsekunden) von `GET /api/dns/blocking` |
| **DNS-Anfragen (24 h)**, **Blockiert (24 h)**, **Anteil blockiert** (%), **Aktive Clients**, **Eindeutige Domains**, **Weitergeleitet**, **Aus dem Cache** | Sensoren | `GET /api/stats/summary` |
| **Domains auf Blocklisten** | Sensor | `gravity.domains_being_blocked` |
| **Erreichbar** | Binärsensor | Ergebnis der letzten Abfrage |
| **Update verfügbar** (Core, Web, FTL) und **Version** (Core, Web, FTL) | Binärsensoren und Textsensoren, Diagnose (standardmäßig aus) | `GET /api/info/version` (lokal gegen Remote) |

Die Zahlen der Statistik gelten für die **letzten 24 Stunden** (so rechnet Pi-hole), nicht für den Kalendertag. Ein Befehl
(Schalter oder Taste) meldet den neuen Zustand sofort aus der Antwort des Pi-hole und löst eine zusätzliche Abfrage aus; der
Schalter bestätigt seinen Zustand. Ein Pausen-Ende steht nur bei „Werbeblocker aus mit Timer“ im Sensor.

Schlägt eine Abfrage fehl, steht **Erreichbar** sofort auf „aus“; die übrigen Werte bleiben stehen und werden erst nach der dritten
fehlgeschlagenen Abfrage in Folge „nicht verfügbar“ (Grund `no_response`). Ein Anmeldefehler macht sie sofort nicht verfügbar
(Grund `auth_failed`); der Pi-hole gilt dann als erreichbar.

## Installation

In HomeSphere unter **Verwaltung → Erweiterungen → Plugins → Von GitHub installieren** die Repo-URL
`https://github.com/Code-Sphere-Development/HSP-PiHole` eintragen. HomeSphere lädt das Paket des neuesten Releases für die
eigene Plattform (linux/amd64, linux/arm64 oder darwin/arm64 für die Entwicklung auf dem Mac), installiert es deaktiviert und sucht
danach alle 6 Stunden nach neuen Releases. Die Pakete sind nicht signiert: nur aus diesem Repo installieren.

## Einrichtung

1. **Pi-hole v6:** am besten ein **App-Passwort** verwenden: Pi-hole-Weboberfläche → *Settings → Web interface / API → Configure app
   password*. Das App-Passwort wird nur einmal angezeigt und muss in Pi-hole noch aktiviert werden. Es
   funktioniert auch bei aktivierter Zwei-Faktor-Anmeldung, das normale Passwort dann nicht. Hat der Pi-hole kein Passwort, bleibt
   das Feld leer. **Pi-hole v5:** der API-Token (*Settings → API → Show API token*).
2. In der Verwaltung unter Plugins → Pi-hole konfigurieren und aktivieren:
   - `url`: Adresse, `http://` oder `https://`, z. B. `http://pi.hole` oder `https://192.168.1.2:8443`. Ein angehängtes `/` oder
     `/admin` wird abgeschnitten (die Adresse der Weboberfläche geht also auch),
   - `password`: Passwort oder App-Passwort (v6, leer ohne Passwortschutz) bzw. API-Token (v5). Der Kern versiegelt es; es wird
     nie geloggt,
   - `poll_seconds`: Abfrageintervall, 10–3600, Standard 30,
   - `verify_tls`: Zertifikat prüfen, Standard an. Bei einem selbstsignierten Zertifikat ausschalten; Weiterleitungen werden auch
     dann nicht verfolgt.

Die Version erkennt das Plugin selbst: antwortet `/api/auth`, ist es v6, sonst wird `/admin/api.php` als v5 versucht. Die Plugin-Aktionen
(nur Administratoren) sind `status` (konfiguriert, verbunden, erkannte Version, letzter Fehler im Klartext, letzte erfolgreiche
Abfrage) und `refresh` (sofort abfragen).

## Grenzen

**Sitzungslimit (v6).** Pi-hole v6 erlaubt nur eine begrenzte Zahl gleichzeitiger Sitzungen (dazu gibt es eine Begrenzung der
Anmeldeversuche). Das Plugin meldet sich deshalb **einmal** an, benutzt die Sitzung für alle Abfragen und Befehle weiter, meldet sich
nur nach einem `401` oder bei abgelaufener Sitzung neu an und beendet sie beim Herunterfahren (`DELETE /api/auth`). Antwortet der
Pi-hole bei der Anmeldung mit `429`, steht das im Status („too many sessions or attempts“): kurz warten, alte Sitzungen in Pi-hole
löschen oder ein App-Passwort verwenden. Wird das Plugin hart beendet, bleibt die Sitzung bis zum Ablauf (Standard 5 Minuten) belegt.

**Zwei-Faktor-Anmeldung** unterstützt das Plugin nicht (ein TOTP-Code gilt 30 Sekunden); dafür ist das App-Passwort da.

**Pi-hole v5 ist veraltet** und bleibt nur als Rückfall klein gehalten: Statistik, Schalten (`?enable`, `?disable=<Sekunden>`) und
Versionen (`?versions`) gehen, aber v5 nennt die Restzeit einer Pause nicht. „Pause endet“ zeigt dort nur Pausen, die dieses Plugin
selbst gestartet hat (der Zeitpunkt wird gemerkt), und sonst nichts. Der Token steht bei v5 in der Adresse (`auth=`), das ist die
einzige Möglichkeit der alten API; `http://` ist unverschlüsselt.

**Versionen** liest das Plugin nur alle 30 Minuten (der Pi-hole fragt dafür GitHub); gibt es keine Remote-Version (eigener Branch),
sagt der Sensor „Update verfügbar“ nichts.

## Sicherheit

Passwort, Token und Sitzungs-ID stehen nur in der Anfrage, weder in Fehlern noch in Logs, Zuständen oder Attributen; Antworttexte
werden nie geloggt oder in Fehler übernommen. Jeder Aufruf hat eine Zeitgrenze (15 s) und beachtet die Frist der Anfrage des Kerns;
Antworten über 1 MiB werden abgewiesen. Weiterleitungen werden nie verfolgt (Passwort und Sitzung sollen nicht weiterwandern). Das
Plugin spricht den Pi-hole direkt an, nie über einen Proxy aus der Umgebung. `http://` ist unverschlüsselt: im Heimnetz vertretbar,
sonst `https://` verwenden.

## Entwicklung

```bash
make test                                   # go test ./...
make check SMARTHOME=/pfad/zu/smarthome     # baut und lässt den Kern das Paket prüfen (market pack)
make package SMARTHOME=/pfad/zu/smarthome   # dist/pihole-<version>-<os>-<arch>.tar.gz
```

Lokal baut das Plugin gegen das SDK in einem Checkout von HomeSphere. Dafür eine `go.work` anlegen (sie ist nicht im Repo):

```
go 1.27

use .

replace github.com/Code-Sphere-Development/HomeSphere/sdk/go => /pfad/zu/HomeSphere/sdk/go
```

Die Tests laufen gegen `httptest`-Fakes von Pi-hole v6 und v5, nie gegen einen echten Pi-hole.

## Release

1. Version in `plugin/plugin.yaml` erhöhen und committen.
2. Tag `v<version>` setzen und pushen (`git tag v0.1.0 && git push origin v0.1.0`).
3. Der Workflow `.github/workflows/release.yml` prüft, dass der Tag zur Version passt, baut den Kern (für `market pack`) aus dem
   öffentlichen HomeSphere-Repo, testet, paketiert für linux/amd64, linux/arm64 und darwin/arm64 und legt das GitHub-Release mit den
   Paketen an. Der Release baut gegen das SDK auf `main` von HomeSphere, nicht gegen den in `go.mod` festgehaltenen Stand.
4. HomeSphere erkennt das neue Release beim nächsten Abgleich; aktualisiert wird auf Klick.

## Logo

Das Logo (`plugin/ui/logo.svg`) stammt von [Simple Icons](https://simpleicons.org) (CC0). Die Marke gehört ihrem jeweiligen Inhaber; die Nutzung des Logos bedeutet keine Verbindung zum Inhaber.
