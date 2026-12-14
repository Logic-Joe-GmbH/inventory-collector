# Inventory Collector

Ein kleines Programm von Logic Joe, das auf einem Linux-Server den Softwarestand erhebt und an die Sicherheitsplattform von Logic Joe meldet. Der Quelltext ist öffentlich, damit jeder sehen kann, was das Programm tut, was es liest und was es sendet.

*In English, in short: the collector reads the software inventory of a Linux server (operating system, packages, dependencies of applications) once a day and sends it over HTTPS to the security platform of Logic Joe. It opens no port, takes no commands and does not update itself. Before the first sending, a dry run shows exactly what would be sent. A release is signed once a release key is published below; until then it is not, and the section „Veröffentlichungsschlüssel“ says so. The programs can be rebuilt from this source byte for byte.*

## Was der Collector tut und was nicht

Auf dem Server laufen zwei Einheiten von systemd mit verschiedenen Rechten, dazu einmal bei der Einrichtung oder Aktualisierung das Skript `install.sh`. Wo jede Aussage im Quelltext steht, nennt die letzte Spalte.

| Teil | Mit welchem Recht | Was er liest | Was den Server verlässt | Beleg |
| :-- | :-- | :-- | :-- | :-- |
| **Lauf** `inventory-collector run` (Dienst `inventory-collector.service`, täglich per Timer mit zufälliger Verzögerung) | eigener Benutzer `inventory-collector`, keine Capabilities, `NoNewPrivileges`, leeres Dateisystem mit den Dateien, die er lesen soll, `ProtectHome`, `ProcSubset=pid`, leere Umgebung; im Netz nur die Adressen der Plattform (bei einer Einrichtung von Hand dazu der lokale Resolver), kein Port | die feste Liste aus „Was der Collector erfasst“, die Dateien, die die Konfiguration nennt, und die Kopien der Lockfiles, die die Suche abgelegt hat | je Anfrage ein Umschlag an genau eine Adresse (`platform_url`), höchstens drei Anfragen je Lauf: die vollständige Bestandsaufnahme, wenn sich etwas geändert hat, sonst ein Lebenszeichen (unten, „Was gesendet wird“). Verlangt die Plattform auf ein Lebenszeichen die vollständige Bestandsaufnahme (412), folgt sie im selben Lauf; nach einem abgelehnten Zähler (409) oder einem vorübergehenden Fehler folgt ein weiterer Versuch. Vom Dienst zurück wertet er nur den Statuscode aus | `deploy/systemd/inventory-collector.service`; was er liest: `internal/fsaccess`, `internal/detect`; Senden: `internal/app/app.go` (`run`), `internal/transport/transport.go` |
| **Suche** `inventory-collector discover` (Dienst `inventory-collector-discover.service`, vor jedem Lauf und bei der Einrichtung) | **root**, aber von den Rechten von root nur eines: jede Datei lesen und jedes Verzeichnis durchsuchen (`CapabilityBoundingSet=CAP_DAC_READ_SEARCH`); kein Netz (`PrivateNetwork=yes`), kein Port, schreibt nur ihr Verzeichnis `/var/lib/inventory-collector-discovery` | Verzeichnislisten an den üblichen Orten, Dateien mit dem Namen eines Lockfiles, die Konfigurationen von nginx in `sites-enabled` und `conf.d` und von Apache in `sites-enabled` (eine Verknüpfung dort liest sie in `sites-available`) und die Einheiten in `/etc/systemd/system` (jede Datei zeilenweise, höchstens 1 MiB, um die eine Direktive `root`, `DocumentRoot` oder `WorkingDirectory` zu finden), die Paketdatenbank für die Zahl der Pakete, ihre Konfiguration `/etc/inventory-collector/config.json` und ihr Salz `/var/lib/inventory-collector-discovery/salt` | nichts: Sie hat kein Netz. Sie legt Kopien der gefundenen Lockfiles und eine Liste ab, die der Lauf liest; aus den Konfigurationen behält sie nur den Pfad der Direktive, und der Lauf sendet keinen Pfad | `deploy/systemd/inventory-collector-discover.service`; `internal/discover/discover.go`, `internal/discover/output.go`; `internal/app/app.go` (`discover`) |
| **Probelauf** `inventory-collector print` | von `install.sh` gestartet: als einmalige Einheit mit dem Benutzer und den eingebundenen Dateien des Dienstes auf leerem Dateisystem, `ProcSubset=pid`, ohne Netz, `NoNewPrivileges`; von Hand gestartet: mit den Rechten des Aufrufers, meist root, und was er liest, begrenzt dann nur der Code | wie der Lauf (dieselbe feste Liste) | nichts: Er gibt den Körper aus, den ein Lauf senden würde, ohne den Zähler | `deploy/install/install.sh` (Schritt 7); `internal/app/app.go` (`print`) |
| **Einrichtung** `install.sh` (einmal bei der Einrichtung, wieder bei jeder Aktualisierung) | root, von Hand mit `sudo` gestartet | seine Angaben, die geladenen Dateien; mit Einrichtungsschlüssel die Datei von `--key-file` und, ohne `--host-label`, den Hostnamen (`uname -n`); nach dem ersten Lauf die letzten zwei Zeilen seines Protokolls, nach einem gescheiterten die letzten 20 Zeilen seines Journals (mit Einrichtungsschlüssel und schon vorhandener Kennung dazu die letzte Zeile des Protokolls) | lädt von der Plattform die Dateien der Version und prüft sie (Signatur, wenn signiert; Prüfsummen immer), bevor es etwas ändert; löst den Einmal-Code gegen die Kennung des Hosts ein (`POST /v1/enrollments`: Code und Kennung des Hosts in der Plattform gehen hinaus, die Kennung kommt zurück; genau einmal, ohne Wiederholung) oder einen Einrichtungsschlüssel (Schlüssel und Name des Servers gehen hinaus, der Name ist `--host-label` oder sonst der Hostname; bei Zeitüberschreitung und bei 408, 429, 500, 502, 503 und 504 bis zu acht Wiederholungen; die Kennung kommt zurück). Das geschieht **vor** dem Probelauf und vor der Frage, ob gesendet werden soll; gesendet wird die erste Bestandsaufnahme erst nach `j`, mit `--yes` ohne Frage | `deploy/install/install.sh` |
| **Lesender SSH-Lauf** (nur wenn der Administrator ihn statt des Dienstes einrichtet) | eigener Benutzer `inventory-read`, nur Schlüssel der Plattform, nur von ihrer Adresse | wie der Probelauf | Die Plattform meldet sich per SSH an und startet genau `inventory-collector print`; ein anderes Kommando, Terminal oder Weiterleitung gibt es nicht. Das ist die einzige Stelle, an der die Plattform etwas auf dem Server startet | `deploy/ssh/authorized_keys.example`, `deploy/ssh/sshd_config.d-inventory-read.conf` |

Was es nicht gibt:

- **Keinen Port und keine Befehle.** Das Programm hört auf keinem Port und nimmt keine Befehle, keine Konfiguration und keinen Code von der Plattform an; vom Körper der Antwort liest es nichts. Die Ausnahme oben: Im lesenden SSH-Lauf startet die Plattform `print`.
- **Keine Aktualisierung von selbst.** Eine neue Version richtet nur der Administrator ein, mit dem Befehl, den die Plattform zeigt (unten, „Aktualisieren“). Das Programm führt nichts aus, was es geladen hat; der einzige Aufruf eines anderen Programms ist ein Syft, das der Administrator selbst installiert und mit Pfad und Prüfsumme in die Konfiguration eingetragen hat.
- **Nichts aus Konfigurationsdateien, Umgebung, Schlüsseln, Protokollen, Nutzdaten** verlässt den Server (Liste unten, „Was der Collector nicht erfasst“). Die Suche liest die Konfigurationen der Webserver und Einheiten, aber nur, um dort den Pfad einer Anwendung zu finden.

## Lizenz und Beiträge

Der Quelltext steht unter der [PolyForm Strict License 1.0.0](LICENSE), Lizenzgeber ist die Logic Joe GmbH ([NOTICE](NOTICE)). Kunden von Logic Joe nutzen den Collector im Rahmen ihres Vertrags mit Logic Joe. Ob Logic Joe darüber hinaus ausdrücklich erlaubt, den Quelltext zum Prüfen nachzubauen und die Prüfsummen zu vergleichen, wird noch geklärt; bis eine solche Erlaubnis hier steht, gilt allein `LICENSE`.

Die Programme enthalten die Standardbibliothek von Go (BSD-3-Clause); ihr Vermerk liegt als `NOTICE` dem Repository und jeder Version bei und wird bei der Installation nach `/usr/local/share/doc/inventory-collector/NOTICE` gelegt.

Beiträge von außen (Pull Requests, Issues mit Code) werden nicht angenommen: Das Repository zeigt den Stand, den Logic Joe veröffentlicht. Eine Schwachstelle melden Sie bitte wie in [SECURITY.md](SECURITY.md) beschrieben.

## Veröffentlichungsschlüssel

<!-- release-keys -->
```text
collector-release namespaces="secmon-collector-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ92xRdFZpHQ7hI9NWJt2R0OZotddmCABfPq7IfQ/GVU
```
<!-- /release-keys -->

Steht oben eine Zeile der Form `collector-release namespaces="secmon-collector-release" ssh-ed25519 AAAA…` (ein Schlüssel als Datei) oder `collector-release namespaces="secmon-collector-release" sk-ssh-ed25519@openssh.com AAAA…` (ein Schlüssel auf einem Sicherheitsschlüssel), ist sie der Schlüssel, mit dem Logic Joe jede Version ab dieser signiert (OpenSSH, `ssh-keygen -Y sign`, Namensraum `secmon-collector-release`). Der private Schlüssel liegt als Datei mit Passphrase auf dem Rechner des Eigentümers von Logic Joe; er liegt nie in der Plattform, in der Pipeline oder auf einem Server.

**Woran Sie eine signierte Version erkennen:** `release.json` trägt `sha256sums_signature`; der Dienst liefert `SHA256SUMS.sig` mit; der Befehl der Plattform schreibt die Schlüsselzeile mit `printf '%s\n' '…' > allowed_signers` in eine Datei, prüft mit `ssh-keygen -Y verify` und gibt `install.sh` die Angabe `--allowed-signers`. **Sobald oben ein Schlüssel steht, gilt:** Eine Version ohne Signatur, die nach dem Schlüssel erscheint, und ein Befehl ohne Schlüsselzeile sind nicht von Logic Joe; führen Sie ihn nicht aus. Ältere Versionen, die vor dem Schlüssel erschienen sind, bleiben unsigniert, auch wenn sie schon installiert sind; sie sind trotzdem von Logic Joe, und die nächste Aktualisierung ersetzt sie durch eine signierte. Solange oben der Platzhalter steht, ist keine Version signiert, und der Befehl prüft nur Prüfsummen, deren Sollwert von der Plattform kommt.

**Vergleichen:** die Zeile aus dem Befehl (zwischen `printf '%s\n' '` und `' > allowed_signers`) in Ihrer Kundenunterlage suchen; sie muss Zeichen für Zeichen übereinstimmen. Dieselbe Zeile steht hier und auf der Seite <https://logic-joe-gmbh.github.io/inventory-collector/> (aus `docs/index.html` dieses Repositorys). Logic Joe schickt nie einen Befehl per Mail.

**Was die Signatur und der Vergleich belegen, ehrlich:**

- Die Signatur zeigt, dass Skript und Programme die Dateien sind, die der Inhaber des Schlüssels freigegeben hat. Sie schützt gegen einen übernommenen Download-Dienst und gegen Dateien, die unterwegs verändert wurden.
- Gegen eine übernommene Plattform, die einen anderen Befehl mit einer anderen Zeile anzeigt, schützt nur der Vergleich der Zeile.
- Diese README, die Seite und `release-keys/allowed_signers` liegen alle in diesem Repository bei GitHub. Wer das Repository oder die Organisation `Logic-Joe-GmbH` bei GitHub übernimmt, kann Zeile und Signatur an allen drei Stellen zugleich ändern. Unabhängig davon ist nur die Kundenunterlage, die Sie bei Vertragsschluss bekommen. Vergleichen Sie deshalb zuerst mit ihr.

## Schnellstart

1. In der Plattform am Host **Erfassung einrichten** wählen.
2. Den angezeigten Befehl (eine Zeile) auf dem Server als Benutzer mit sudo ausführen. Bei einer signierten Version prüft die Zeile zuerst, dass `ssh-keygen` aus OpenSSH 8.2 oder neuer da ist (sonst Abbruch mit dem Namen des Pakets `openssh-client`), lädt `SHA256SUMS`, die Signatur und `install.sh` in ein leeres Verzeichnis, prüft die Signatur mit der Schlüsselzeile aus dem Befehl, dann die Prüfsumme der Liste gegen den Wert der Plattform und `install.sh` gegen die Liste, und führt erst dann `install.sh` mit sudo aus. Bei einer nicht signierten Version prüft sie nur `install.sh` gegen die Prüfsumme der Plattform. Scheitert eine Prüfung, ist nichts installiert und der Einmal-Code nicht verbraucht. Das Skript prüft seine eigenen Downloads noch einmal, legt Programm, Benutzer, Konfiguration und Einheiten an, löst den Code ein, sucht nach Anwendungen, zeigt eine Zusammenfassung (zum Beispiel *Gefunden: 2 Anwendungen (shop, blog), 412 Pakete.*) und den Probelauf und fragt vor dem ersten Senden. Hat es einen Einmal-Code oder einen Einrichtungsschlüssel eingelöst, zeigt es am Ende einen **Prüfwert** (`Prüfwert: 3F9A-71C2`): die ersten acht Hexadezimalzeichen der SHA-256 über `secmon-check-value:` und die SHA-256 der eben erhaltenen Kennung. Gebraucht wird er bei einer Einrichtung über einen Einrichtungslink (auf der Seite des Links), im Kundenportal (im Dialog der Einrichtung) und mit einem Einrichtungsschlüssel (unter „Warten auf den Prüfwert“); erst mit ihm zählt die Bestandsaufnahme. Das Skript sendet ihn nicht; die Plattform bildet ihn selbst aus der Prüfsumme der Kennung.
3. In der Plattform am Host unter **Gefundene Anwendungen** jede Anwendung einem System zuordnen oder aus dem Fund ein neues anlegen. Fertig: Auf dem Server ist nichts einzustellen; der Collector meldet täglich und nimmt neue Anwendungen von selbst auf.

Die Abschnitte unten beschreiben dieselben Schritte von Hand und dienen als Nachschlagewerk. Die Plattform zeigt sie auch einzeln („Schritt für Schritt“), mit denselben Prüfungen.

## Download

Der Ingest-Dienst der Plattform (`https://ingest.logic-joe.com`) liefert die Dateien einer Version unverändert aus, ohne Kennung: `https://ingest.logic-joe.com/collector/<version>/<datei>` mit `inventory-collector-linux-amd64`, `inventory-collector-linux-arm64`, `inventory-collector.cdx.json` (Stückliste des Collectors), `install.sh`, `uninstall.sh`, `inventory-collector.service`, `inventory-collector.timer`, `inventory-collector-discover.service`, `sysusers.d-inventory-collector.conf`, `NOTICE` (ab 0.4.0) und `SHA256SUMS`, bei einer signierten Version dazu `SHA256SUMS.sig` (die Signatur der Liste) und `allowed_signers` (die veröffentlichten Schlüsselzeilen, nur zum Nachlesen; geprüft wird mit der Zeile aus dem Befehl). `/collector/latest/<datei>` leitet auf die aktuelle Version.

Welche Prüfsummen gelten, hält `release.json` in diesem Repository fest, bei einer signierten Version mit der Signatur der Liste. Der Befehl der Plattform nennt die Prüfsumme der Liste aus `release.json`, nicht die des Servers, von dem geladen wird; das Skript vergleicht beides, bevor es etwas installiert.

## Was der Collector erfasst

| Was | Woher | Im Ergebnis |
| :-- | :-- | :-- |
| Betriebssystem | `/etc/os-release` (oder `/usr/lib/os-release`), nur `ID` und `VERSION_ID` | Name und Version, zum Beispiel `ubuntu 24.04` |
| Installierte Pakete (Debian, Ubuntu) | `/var/lib/dpkg/status` | Name, Version, Quellpaket, Architektur bei Multi-Arch-Paketen; bei einem Paket, das dpkg nicht als installiert und konfiguriert führt (abgebrochenes Update: `unpacked`, `half-configured` …), dazu dieser Zustand |
| Herkunft je Paket | Paketverzeichnisse in `/var/lib/apt/lists` (`*_Packages`, `*_Packages.gz`, `*_InRelease`, `*_Release`) | `distro` (eine Quelle der Distribution bietet genau diese Version an, oder nur die Distribution bietet das Paket an und hat eine neuere Version: Update steht aus), `upstream` (fremde Paketquelle) oder `unknown`, dazu die Bezeichnung der Quelle aus deren `Origin`-Feld |
| Abhängigkeiten der konfigurierten Anwendungen | genau die Lockfiles, die sich aus der Konfiguration ergeben: `composer.lock`, `package-lock.json`, `pnpm-lock.yaml` | Paketname, Version, Laufzeit oder Entwicklung, direkt oder transitiv |
| Laufender Kernel, Start, Neustart | `/proc/sys/kernel/osrelease` und `/proc/sys/kernel/version` (im Dienst je einzeln nach `/run/inventory-collector/` eingebunden), die Laufzeit über `sysinfo(2)`, `/run/reboot-required` (nur ob es die Datei gibt und seit wann) und `/run/reboot-required.pkgs` | Release und Build des laufenden Kernels (ab 0.3.0; Debian nennt im Build die Paketversion, etwa `#1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)`), Zeitpunkt des Starts (auf die Minute), ob ein Neustart aussteht und welche Pakete ihn verlangen (Paketnamen); fehlt eine Datei: „nicht gemeldet“. Nichts wird ausgeführt; vom übrigen `/proc` sieht der Dienst nur die eigenen Prozesse (`ProcSubset=pid`) |
| Gefundene Anwendungen | was `discover` an den üblichen Orten fand (siehe „Anwendungen finden“): Kopien der Lockfiles im eigenen Verzeichnis | wie oben, dazu ein Schlüssel je Anwendung (16 Hexadezimalzeichen, ohne Pfad) und ein Name aus dem Verzeichnis; kein System |
| Fremdprodukte | je Regel eine Datei und ein Muster aus der Konfiguration | Name aus der Regel und die gefundene Version |
| Container | die Liste, die der Administrator bereitstellt | Name, Image, Tag, Digest |
| Optional: Laufzeiten und verschachtelte Java-Archive | ein getrenntes, in der Konfiguration mit Pfad und SHA-256 festgelegtes Syft | Name, Version, Paketkennung |

Laufzeiten wie PHP oder Node.js erscheinen als Pakete der Paketdatenbank. Für Laufzeiten, die nicht aus einem Paket stammen, gibt es die Regeln für Fremdprodukte und, wenn gewünscht, Syft.

## Was der Collector nicht erfasst

- Umgebungsvariablen, auch nicht die von Containern
- Kommandozeilen von Prozessen
- Inhalte von Konfigurationsdateien (aus den Konfigurationen der Webserver und Einheiten liest `discover` nur den Pfad der einen Direktive, um dort nach Lockfiles zu sehen; gesendet wird er nicht)
- Schlüssel und Zertifikate
- Benutzerlisten
- Protokolle
- Nutzdaten
- IP-Adressen des Servers; die Plattform sieht wie jeder Dienst im Netz die Absenderadresse einer Verbindung und hält sie bei der Einlösung eines Codes oder Schlüssels fest
- der Hostname des Servers, mit einer Ausnahme bei der Einrichtung: Mit einem Einrichtungsschlüssel und ohne `--host-label` liest `install.sh` ihn (`uname -n`) und nimmt ihn als Namen des Hosts in der Plattform und als `host_label` der Konfiguration. Dann geht er bei der Einlösung hinaus und danach in jedem Umschlag, Bestandsaufnahme wie Lebenszeichen. Mit `--host-label NAME` geht stattdessen `NAME` hinaus. Das Programm selbst enthält keinen Aufruf, der den Hostnamen liest (zur Standardbibliothek von Go unten, „Kein Code dafür“), und ermittelt ihn nie selbst; hinaus geht er nur als `host_label` aus der Konfiguration.

So ist das abgesichert:

- **Keine Suche im Lauf.** `run` und `print` öffnen nur Dateien, die die Konfiguration nennt, die feste Liste aus der Tabelle oben und die Kopien der Lockfiles, die `discover` abgelegt hat. Sie durchsuchen kein Verzeichnis; die einzige Verzeichnisliste, die sie lesen, ist die von `/var/lib/apt/lists`.
- **Die Suche nach Anwendungen ist eine eigene Einheit.** `discover` (als `inventory-collector-discover.service`, root mit nur dem Recht, jede Datei zu lesen, ohne Netz) listet Verzeichnisse unter `/var/www`, `/srv`, `/opt` und `/home` (dort nur die Heimatverzeichnisse von System- und Dienstkonten), dazu `/etc/nginx`, `/etc/apache2/sites-*` und `/etc/systemd/system`. Es öffnet nur Dateien mit dem Namen eines Lockfiles, aus den Konfigurationen der Webserver und Einheiten nur die eine Direktive `root`, `DocumentRoot` oder `WorkingDirectory`, und die Paketdatenbank für die Zahl der Pakete. Jeden Fund löst es auf seinen echten Pfad auf und nimmt ihn nur, wenn der in dem Verzeichnis bleibt, in dem er gefunden wurde; ein Verzeichnis zählt einmal, wie viele Links auch dorthin zeigen. Kopiert wird genau die gefundene Datei, höchstens 200 MiB je Suche. Den Server verlassen nur Schlüssel, Name, Art der Lockfiles und eine grobe Herkunft (zum Beispiel „Dokumentwurzel eines Webservers“, „gehört einer Person“), nie ein Pfad.
- **Verbotene Namen.** Dateien mit Namen wie `.env`, `.env.local` oder `prod.env` öffnet er nie, auch wenn die Konfiguration sie nennt. Für die Erkennung gilt zusätzlich eine Sperrliste für Schlüssel, Zertifikate, Passwort- und Benutzerdateien und Protokolle (`*.key`, `*.pem`, `id_rsa*`, `passwd`, `shadow`, `*.log` und weitere, siehe `internal/fsaccess`).
- **Keine symbolischen Links** am Ende eines Pfads: Liegt dort, wo ein Lockfile erwartet wird, ein Link auf eine andere Datei, wird er nicht verfolgt. Links im Verzeichnisteil folgt `discover` nur innerhalb des Verzeichnisses, in dem es den Fund gemacht hat (zum Beispiel `current` auf ein Release derselben Anwendung).
- **Strenge Formate.** Aus einem Lockfile, das sich nicht lesen lässt, gelangt nichts ins Ergebnis, nur der Status des Ziels (`invalid`). Adressen, von denen ein Paket stammt (Git-Server, Download-Adressen), werden nicht übertragen. Eine Regel liefert nur etwas, das die Form einer Versionsnummer hat: zwei bis fünf Zahlen mit Punkten, dazu höchstens zwei kurze Zusätze wie `-rc2` oder `.M1`. Als Ziel einer Regel sind Konfigurationsdateien gesperrt (alles unter `/etc`, `/home`, `/root`, `/proc`, `/var/log`; Verzeichnisse wie `conf`, `config`, `secrets`; Endungen wie `.conf`, `.ini`, `.yml`; Namen wie `wp-config.php`, `settings.php`, `server.xml`, `application.properties`); mit einer solchen Regel startet der Collector nicht. Zeilen der Containerliste mit anderer Form als Name, Image, Digest fallen als Ganzes weg; übertragen wird nur ihre Anzahl, und die Liste gilt dann als unvollständig.
- **Kein Code dafür.** Das Programm enthält keinen Aufruf, der Umgebungsvariablen, den Hostnamen oder Netzwerkschnittstellen liest, und liest Dateien nur über eine Schicht, die jeden Zugriff gegen die Konfiguration prüft. Ein Test prüft das am Quelltext. Eine Ausnahme sollten Sie kennen: Für die Verbindung zur Plattform liest die Standardbibliothek von Go im Lauf `run` selbst `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf` und die Zertifikate des Systems; sie fragt dabei auch Umgebungsvariablen wie `GODEBUG`, `SSL_CERT_FILE` und `SSL_CERT_DIR` ab (unter systemd ist die Umgebung leer, `Environment=`) und kann, wenn `resolv.conf` keine Suchliste nennt, den Hostnamen für die Suchliste der Namensauflösung lesen. Nichts davon wird gesendet; `print` liest die Dateien nicht.
- **Köder-Test.** Ein Test lässt den Collector gegen einen nachgestellten Server laufen, auf dem `.env`-Dateien, Schlüssel, Konfigurationsdateien, Hostnamen, Adressen mit Zugangsdaten in Lockfiles, eine Lizenzdatei mit Schlüssel und eine Containerliste in Rohform eindeutige Markierungen tragen. Keine Markierung darf in der Ausgabe, im gesendeten Körper oder im Protokoll auftauchen, und keine der Köderdateien darf geöffnet werden.

Was Sie wissen sollten:

- Die **Bezeichnung einer Paketquelle** (Feld `Origin` ihrer Release-Datei, zum Beispiel `Ubuntu` oder `deb.sury.org`) wird übertragen. Die Adresse eines Spiegelservers wird nicht übertragen.
- **Containernamen** und **Image-Namen** werden übertragen, wie sie in der Liste stehen. Den Namen der Registry lässt der Collector weg, solange `containers_keep_registry` nicht gesetzt ist.
- `host_label` und die Namen der Anwendungen (`service`) wählen Sie selbst. Tragen Sie dort keinen Hostnamen ein, wenn er nicht übertragen werden soll. `install.sh` schreibt `host_label` bei der ersten Einrichtung: mit Einmal-Code `--host-label` oder sonst `server`, mit Einrichtungsschlüssel `--host-label` oder sonst den Hostnamen. Ändern lässt es sich danach in `/etc/inventory-collector/config.json`; der Name des Hosts in der Plattform ändert sich dadurch nicht.
- **Syft** ist ein fremdes Programm und liest die Verzeichnisse, die Sie ihm in der Konfiguration zuweisen, selbst; die Sperrliste des Collectors gilt dort nicht. Der Collector übernimmt aus dessen Ausgabe nur Name, Version und Kennung; Pfade und alles andere verwirft er. Namen stammen dabei aus den gelesenen Archiven und Programmen. Weisen Sie Syft nur Verzeichnisse mit Bibliotheken zu, nie das Stammverzeichnis einer Anwendung. Ohne den Abschnitt `syft` in der Konfiguration wird kein fremdes Programm gestartet.

## Prüfen, was den Server verlässt

```sh
inventory-collector print --pretty
```

`print` erhebt den Stand und zeigt den Körper, den `run` senden würde, bis auf ein Feld: Der Zähler (`sequence`) kommt erst beim Senden dazu, weil `print` nichts sendet und nichts fortschreibt. Es sendet nichts, schreibt nichts und liest weder die Kennung des Hosts noch den Zustand. Ohne `--pretty` ist die Ausgabe kompakt wie der Körper der Anfrage; mit `--pretty` derselbe Inhalt, eingerückt. Auf der Fehlerausgabe steht, wohin ein Lauf senden würde und welche Ziele nicht vollständig gelesen wurden.

Dieselbe Ausgabe ist der **Auszug durch den Betreiber**: Wer den Collector nicht dauerhaft laufen lassen will, erzeugt die Datei selbst, sieht sie durch und schickt sie.

```sh
inventory-collector print > bestandsaufnahme.json
```

Was ein Lauf tatsächlich gesendet hat, steht im Protokoll auf dem Server (`/var/log/inventory-collector/collector.log`), zwei Zeilen je Anfrage: `sending`, bevor sie hinausgeht, und das Ergebnis danach; jeweils mit Zeitpunkt, Art (`snapshot` oder `heartbeat`), Zähler, Prüfsumme, Ziel, Größe, Statuscode. Die Prüfsumme ist dieselbe, die `print` nennt. Inhalte stehen nicht im Protokoll. Lässt sich die erste Zeile nicht schreiben (Protokoll fehlt, Platte voll), sendet der Collector nichts.

**Unabhängig prüfen lassen:** ein Prompt für einen Coding-Agenten, auf Deutsch und Englisch: <https://logic-joe-gmbh.github.io/inventory-collector/pruefen.html> (aus `docs/pruefen.html` dieses Repositorys).

## Was gesendet wird

- Hat sich der Stand geändert (oder fehlt der lokale Zustand), sendet der Collector die vollständige Bestandsaufnahme: `POST /v1/snapshots`.
- Sonst ein Lebenszeichen mit Prüfsumme: `POST /v1/heartbeats`.
- Beide tragen einen fortlaufenden Zähler und einen Zeitstempel. Kopfzeilen: `Authorization: Bearer <Kennung des Hosts>`, `Content-Type: application/json`, `User-Agent: inventory-collector/<version>`.
- Von der Antwort wertet der Collector nur den Statuscode aus. Den Körper liest er nicht. Weiterleitungen folgt er nicht.
- Die Verbindung ist HTTPS mit Prüfung des Zertifikats (mindestens TLS 1.2). Proxy-Einstellungen aus der Umgebung werden nicht verwendet.
- Die Adresse der Plattform löst `install.sh` bei der Einrichtung auf und bindet die Adressen als `/etc/hosts` in den Dienst ein; der Dienst braucht dann keinen DNS. Bei einer Einrichtung von Hand nach dem Beispiel unten erreicht er zusätzlich den lokalen Resolver `127.0.0.53`.

Mehr verlässt den Server durch das Programm nicht: keine weitere Anfrage, keine Telemetrie, keine Fehlerberichte. **Das Programm empfängt nur die Statuscodes** dieser beiden Anfragen. **Das Skript `install.sh`** lädt bei der Einrichtung und bei jeder Aktualisierung die Dateien der Version von der Plattform und prüft sie, bevor es etwas ändert. Dann löst es den Einmal-Code genau einmal gegen die Kennung des Hosts ein (`POST /v1/enrollments` mit Code und Kennung des Hosts in der Plattform; zurück kommt die Kennung). Mit einem Einrichtungsschlüssel sendet es stattdessen Schlüssel und Namen des Servers (`--host-label`, sonst den Hostnamen aus `uname -n`), mit bis zu acht Wiederholungen (unten, „Viele Server mit einem Einrichtungsschlüssel“); zurück kommt die Kennung. Das geschieht vor dem Probelauf und vor der Frage, ob gesendet werden soll.

### Der Umschlag

Der Körper ist JSON: ein kleiner Umschlag um eine Stückliste im Format CycloneDX 1.6. Ein Lebenszeichen hat weder `targets` noch `bom` noch `host_state`, nur die Prüfsummen.

| Feld | Inhalt |
| :-- | :-- |
| `schema_version` | Version des Umschlags, heute `"2"` |
| `collector` | `name` (`inventory-collector`) und `version` des Programms |
| `collected_at` | Zeitpunkt der Erhebung in UTC, auf die Sekunde |
| `sequence` | fortlaufender Zähler der gesendeten Anfragen; `print` zeigt ihn nicht, weil es nichts sendet |
| `host_label` | die Bezeichnung aus der Konfiguration, frei wählbar; `install.sh` schreibt mit Einrichtungsschlüssel ohne `--host-label` den Hostnamen hinein (oben, „Was der Collector nicht erfasst“) |
| `content_sha256` | SHA-256 über `{"targets":…,"bom":…}`, die Felder so, wie sie im Körper stehen; ein Lebenszeichen trägt die Summe der letzten Bestandsaufnahme |
| `host_state_sha256` | SHA-256 über `running_kernel` und `reboot_required` aus `host_state` |
| `targets` | jedes Ziel der Erhebung mit seinem Status (unten) |
| `bom` | die Stückliste: Betriebssystem, Pakete, Anwendungen mit ihren Abhängigkeiten, Fremdprodukte, Container; Namen, Versionen, Paketkennungen (purl), keine Pfade des Servers. Eine Ausnahme: Gibt es ein Paket in einer Anwendung mehrfach, unterscheidet die Eigenschaft `secmon:instance-key` die Stellen; in einem Workspace von npm oder pnpm nennt sie dazu den Pfad des Projekts im Lockfile, zum Beispiel `packages/shop>ms` (relativ zur Anwendung, wie er im Lockfile steht) |
| `host_state` | laufender Kernel (Release und Build), Zeitpunkt des Starts (auf die Minute), ob ein Neustart aussteht und welche Pakete ihn verlangen |

Ein gekürztes Beispiel (vollständig in `testdata/print.golden.json`):

```json
{
  "schema_version": "2",
  "collector": { "name": "inventory-collector", "version": "0.4.2" },
  "collected_at": "2026-12-10T03:12:00Z",
  "sequence": 412,
  "host_label": "web-01",
  "content_sha256": "a64ca6997f9a8e4a5433ee24fde4cfe98fb2372baf1efd68de1792e7359caa4f",
  "host_state_sha256": "af28018d89a042fe8f14e07dd2c8202588826d1b42dd7fb1779726267dcd674e",
  "targets": [
    { "id": "os-release", "kind": "os_release", "status": "read", "ref": "os" },
    { "id": "packages", "kind": "package_database", "status": "read", "ref_prefix": "pkg:deb/", "origin_indexes": "read", "package_states": "reported" },
    { "id": "lockfile:website:composer", "kind": "lockfile", "status": "read", "ref_prefix": "app:website/composer/" }
  ],
  "bom": {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "version": 1,
    "components": [
      { "type": "operating-system", "bom-ref": "os", "name": "ubuntu", "version": "24.04" },
      { "type": "library", "bom-ref": "pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3.4?distro=ubuntu-24.04&upstream=openssl", "name": "openssl", "version": "3.0.13-0ubuntu3.4",
        "purl": "pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3.4?distro=ubuntu-24.04&upstream=openssl",
        "properties": [ { "name": "secmon:package-origin", "value": "distro" }, { "name": "secmon:origin-repository", "value": "Ubuntu" } ] }
    ]
  },
  "host_state": {
    "running_kernel": { "status": "read", "release": "6.8.0-45-generic", "version": "#47-Ubuntu SMP PREEMPT_DYNAMIC Fri Sep 27 21:40:26 UTC 2024" },
    "booted_at": { "status": "read", "value": "2025-12-10T01:32:00Z" },
    "reboot_required": { "status": "read", "since": "2025-12-11T01:32:00Z", "packages": ["linux-base"], "packages_status": "read" }
  }
}
```

`targets` nennt jedes Ziel der Erhebung mit seinem Status: os-release, Paketdatenbank, jedes Lockfile, jede Regel, die Containerliste, jedes Verzeichnis für Syft. Nur bei `read` wurde ein Ziel vollständig gelesen. Bei jedem anderen Status (zum Beispiel `absent`, `unreadable`, `invalid`, `unsupported`, `too_large`, `truncated`, `stale`, `failed`, `checksum_mismatch`) behält die Plattform, was sie von diesem Ziel kennt, und zeigt eine Abweichung, statt Komponenten als verschwunden zu führen. Der Collector nennt solche Ziele bei jedem Lauf auch auf der Fehlerausgabe (`journalctl -u inventory-collector.service`).

## Einrichten

Voraussetzung: ein Linux-Server mit systemd und dpkg (Debian, Ubuntu und davon abgeleitete Systeme; andere unterstützt der Collector noch nicht, `install.sh` bricht dort ab). Auf dem Server wird nichts weiter installiert, keine Laufzeitumgebung, keine Bibliothek.

1. **Programm ablegen** und Prüfsumme vergleichen (`SHA256SUMS` der Veröffentlichung):

   ```sh
   sha256sum inventory-collector-linux-amd64
   install -o root -g root -m 0755 inventory-collector-linux-amd64 /usr/local/bin/inventory-collector
   ```

2. **Benutzer anlegen**, ohne Anmeldung und ohne Zusatzgruppen:

   ```sh
   install -d -o root -g root -m 0755 /etc/sysusers.d
   install -o root -g root -m 0644 deploy/systemd/sysusers.d-inventory-collector.conf /etc/sysusers.d/inventory-collector.conf
   systemd-sysusers
   ```

3. **Konfiguration und Kennung.** Die Konfiguration darf nur der Administrator ändern können; der Collector prüft bei jedem Start, dass Datei und Verzeichnis `root` gehören und für niemanden sonst schreibbar sind, und startet sonst nicht. Die Kennung des Hosts bekommen Sie aus der Plattform.

   ```sh
   install -d -o root -g root -m 0755 /etc/inventory-collector
   install -o root -g root -m 0644 config.example.json /etc/inventory-collector/config.json
   install -o inventory-collector -g inventory-collector -m 0600 /dev/null /etc/inventory-collector/token
   # Kennung in /etc/inventory-collector/token eintragen (oder den Einmal-Code der Plattform
   # einlösen, wie die Plattform es unter „Schritt für Schritt“ zeigt), dann:
   install -d -o inventory-collector -g inventory-collector -m 0750 /var/lib/inventory-collector /var/log/inventory-collector
   inventory-collector check-config
   ```

4. **Leserechte.** Der Benutzer `inventory-collector` braucht Leserecht auf die Lockfiles der konfigurierten Anwendungen und die Dateien der Regeln, mehr nicht. Wo es fehlt, geben Sie es gezielt je Datei:

   ```sh
   setfacl -m u:inventory-collector:x /var/www/website /var/www/website/current
   setfacl -m u:inventory-collector:r /var/www/website/current/composer.lock
   ```

   Nehmen Sie den Benutzer nicht in die Gruppe der Anwendung auf. Dateirechte allein sind aber keine Schranke: Eine `.env`, die für alle lesbar ist, bleibt es. Die Schranke ist die Einheit des Dienstes (nächster Schritt): Der Dienst sieht nur die Dateien, die dort eingebunden sind.

5. **Dienst, Sicht auf Dateien, Timer.** Der Dienst startet in einem leeren Dateisystem. Eingebunden sind nur das Programm, `/etc/inventory-collector`, `os-release`, die Paketdatenbank, die Paketverzeichnisse von apt, `resolv.conf` und das Zertifikatsbündel. Jede Datei, die Ihre Konfiguration nennt (Lockfiles, Dateien der Regeln, Containerliste, gegebenenfalls Syft und seine Verzeichnisse), tragen Sie in ein Drop-in ein, Datei für Datei; das Beispiel liegt bei. Was dort nicht steht, existiert für den Dienst nicht: keine Home-Verzeichnisse, keine `.env`, kein `/etc`. In `inventory-collector.service` die Adresse der Plattform bei `IPAddressAllow=` eintragen; daneben ist nur der lokale Resolver `127.0.0.53` erlaubt (bei einem anderen Resolver dessen Adresse eintragen).

   ```sh
   install -o root -g root -m 0644 deploy/systemd/inventory-collector.service deploy/systemd/inventory-collector.timer /etc/systemd/system/
   install -d -o root -g root -m 0755 /etc/systemd/system/inventory-collector.service.d
   install -o root -g root -m 0644 deploy/systemd/inventory-collector.service.d/paths.conf.example /etc/systemd/system/inventory-collector.service.d/paths.conf
   # paths.conf an die eigene Konfiguration anpassen, dann:
   systemctl daemon-reload
   systemd-analyze verify inventory-collector.service
   systemctl enable --now inventory-collector.timer
   systemctl start inventory-collector.service   # erster Lauf sofort
   journalctl -u inventory-collector.service
   ```

   Der Timer startet den Dienst einmal täglich mit zufälliger Verzögerung. Der Dienst läuft als eigener Benutzer ohne Zusatzgruppen und ohne jedes Sonderrecht, darf nur in sein Zustands- und Protokollverzeichnis schreiben, darf im Netz nur die eingetragenen Adressen erreichen und keinen Port öffnen. Meldet ein Lauf ein Ziel als `absent` oder `unreadable`, fehlt meist die Zeile im Drop-in oder das Leserecht. `systemd-analyze security inventory-collector.service` zeigt die Einstufung. Prüfen lässt sich die Einheit mit `systemd-analyze verify /etc/systemd/system/inventory-collector.service`.

### Viele Server mit einem Einrichtungsschlüssel

Für viele Server eines Systems erzeugt die Plattform (intern oder im Kundenportal) einen **Einrichtungsschlüssel**: gültig für höchstens 20 Server und höchstens 24 Stunden, nur einmal angezeigt, jederzeit widerrufbar. `install.sh` nimmt ihn statt eines Einmal-Codes, nur über die Standardeingabe (`--key-stdin`) oder aus einer Datei (`--key-file DATEI`), nie als Argument; dann ohne `--host`. Der Server wird ein neuer Host des Systems, benannt nach `--host-label` oder seinem Hostnamen (`uname -n`); gibt es den Namen beim Kunden schon, hängt die Plattform eine Nummer an (`web-01-2`) und übernimmt nie einen vorhandenen Host. Hat der Server schon eine Kennung, bleibt sie, und der Schlüssel wird nicht eingelöst; ein zweiter Lauf von Ansible oder cloud-init legt also keinen zweiten Host an. Bei der Einlösung gehen Schlüssel und Name hinaus, ohne `--host-label` also der Hostname; derselbe Name steht danach als `host_label` in jedem Umschlag. Wer den Hostnamen nicht übertragen will, gibt `--host-label NAME` an (im Befehl der Plattform vor `--key-file`, in Ansible `secmon_host_label`, in cloud-init im Aufruf von `install.sh`). Bei einer Zeitüberschreitung (60 Sekunden) und bei den Antworten 408, 429, 500, 502, 503 und 504 wiederholt `install.sh` die Einlösung bis zu achtmal (`curl --retry 8`: neue Versuche beginnen nur innerhalb von 15 Minuten, jeder läuft höchstens 60 Sekunden), bei 429 und 503 nach der genannten Wartezeit. Antwortet die Plattform selbst mit 429, 500 oder 503, hat sie nichts eingelöst. Geht dagegen die Antwort nach dem Einlösen verloren (Zeitüberschreitung, oder 502 und 504 eines Proxys vor der Plattform), löst die Wiederholung den Schlüssel noch einmal ein: Es entsteht ein weiterer Host, und ein weiterer der Plätze des Schlüssels ist belegt, höchstens acht zusätzlich. Ein solcher Host bekommt keinen Prüfwert, seine Einrichtung verfällt nach 24 Stunden, und die Plattform legt ihn still.

Der Befehl, den die Plattform mit dem Schlüssel zeigt, enthält den Schlüssel nicht: Nach den Prüfungen fragt er nach ihm (ohne Anzeige), legt ihn in eine Datei im eben angelegten Verzeichnis, die nur die Person lesen darf, ruft `install.sh --key-file` mit sudo auf und löscht die Datei danach. So steht der Schlüssel weder in der Shell-Historie noch in den Argumenten eines Prozesses noch im Eingabeprotokoll von sudo.

Jeder Server zeigt am Ende seinen **Prüfwert**. Erst wenn er in der Plattform eingetragen ist (Liste „Warten auf den Prüfwert“, je Server eine Zeile), zählt seine Bestandsaufnahme. Ohne ihn verfällt die Einrichtung nach 24 Stunden: Die Kennung wird gesperrt, und die Plattform legt den Host still, den der Schlüssel angelegt hat; ebenso nach einem Widerspruch. Hat inzwischen etwas anderes den Host erfasst oder hat ihn jemand in der Plattform bearbeitet, bleibt er. Der stillgelegte Host bleibt in der Plattform mit Grund sichtbar und zählt nirgends mehr.

**Nach einem Verfall neu einrichten:** Ein erneuter Lauf mit Schlüssel löst ihn nicht ein, solange die gesperrte Kennung auf dem Server liegt; der erste Lauf des Collectors nach dem Senden (`j` oder `--yes`) scheitert dann, und `install.sh` sagt: „die Kennung dieses Servers gilt nicht mehr“. Dann `sudo rm /etc/inventory-collector/token` und denselben Befehl mit einem gültigen Schlüssel erneut ausführen; der Server wird ein neuer Host (mit Nummer, falls der stillgelegte noch so heißt).

Vorlagen:

- `deploy/ansible/roles/inventory_collector`: dieselben Prüfungen wie der Befehl der Plattform (Signatur, Liste, `install.sh`), dann `install.sh --key-stdin --yes` mit dem Schlüssel auf der Standardeingabe (`no_log`), der Prüfwert je Server als Meldung. Scheitert `install.sh`, meldet die Rolle seine letzten Zeilen (sie tragen den Schlüssel nicht). Hat der Server schon eine Kennung, startet die Rolle einen Lauf des Collectors und meldet eine gesperrte Kennung mit dem Weg zurück. Eine leere Kennungsdatei gilt als keine Kennung: Die Rolle richtet ein. Ohne `secmon_allowed_signers` bricht sie ab, außer mit `secmon_unsigned_release: true` für eine Version, die nicht signiert ist. Der Name des Servers ist `secmon_host_label`, sonst sein Hostname. Den Schlüssel in Ansible Vault ablegen; Beispiel `deploy/ansible/site.example.yml`.
- `deploy/cloud-init/user-data.example.yaml`: der Schlüssel in `/run` (Arbeitsspeicher), `install.sh --key-file`, danach gelöscht. In den Benutzerdaten der Cloud bleibt er lesbar (Metadatendienst und `/var/lib/cloud`); den Schlüssel nach dem Ausrollen widerrufen.

Die Werte (Adresse, Version, Prüfsumme von `SHA256SUMS`, Schlüsselzeile) stehen im Befehl, den die Plattform mit dem Schlüssel zeigt.

### Konfiguration

Eine JSON-Datei, Standardpfad `/etc/inventory-collector/config.json`. Unbekannte Einträge sind ein Fehler.

| Eintrag | Bedeutung |
| :-- | :-- |
| `platform_url` | Adresse der Ingest-Schnittstelle, nur `https` |
| `token_file` | Datei mit der Kennung des Hosts; darf für andere nicht zugänglich sein |
| `host_label` | Bezeichnung, die in jedem Umschlag mitgeht; `install.sh` schreibt bei der ersten Einrichtung `--host-label`, sonst `server` (Einmal-Code) oder den Hostnamen (Einrichtungsschlüssel). Der Name des Hosts in der Plattform kommt aus der Einlösung, nicht von hier |
| `ca_file` | optional: Zertifikat einer eigenen Zertifizierungsstelle; dann wird nur dieser vertraut |
| `applications[]` | je Anwendung `service` (Name), `environment` (`production`, `staging`, `qa`, `development`), `kind` (Liste aus `composer`, `npm`, `pnpm`; `npm` und `pnpm` nicht zusammen in einer Anwendung), `path` (Verzeichnis mit den Lockfiles) und `system` (Kennung des Systems in der Plattform) |
| `product_rules[]` | je Fremdprodukt `name`, `file` (die Versionsdatei des Produkts, keine Konfigurationsdatei) und `pattern` (regulärer Ausdruck mit genau einer Gruppe für die Version); optional `cpe_vendor` und `cpe_product` |
| `container_list` | optional: Pfad der Containerliste |
| `container_list_max_age_hours` | optional: Ab diesem Alter gilt die Liste als veraltet (`stale`); Standard 36 |
| `containers_keep_registry` | optional: Namen der Registry mitsenden (Standard: nein) |
| `syft` | optional: `path`, `sha256` und `targets[]` (`path`, optional `service`) |
| `state_file`, `log_file`, `max_body_bytes` | optional: andere Orte für Zustand und Protokoll, Größengrenze der Anfrage (Standard 16 MiB) |

Frei konfigurierbare Befehle gibt es nicht, Platzhalter in Pfaden auch nicht.

### Containerliste

Der Collector spricht nicht mit Docker; die Mitgliedschaft in der Docker-Gruppe käme Administratorrechten gleich. Stattdessen schreibt ein eigener Timer des Administrators eine Liste mit Name, Image und Digest, getrennt durch Tabulatoren. Ein Beispiel liegt in `deploy/containers/` (`write-container-list.sh`, Dienst, Timer, `containers.example.tsv`). Das Skript ist ein Beispiel und vor dem Einsatz an die eigene Umgebung anzupassen. Fällt der Timer aus, wird die Liste alt: Nach 36 Stunden meldet der Collector sie als `stale`, und die Plattform zeigt eine Abweichung, statt die alte Liste weiter als gemessen zu führen.

### Lesender SSH-Lauf

Wo keine Installation als Dienst gewünscht ist, kann die Plattform dieselbe Ausgabe über SSH abholen. Dann liegt nur das Programm und seine Konfiguration auf dem Server; es gibt keinen Timer und keine Kennung des Hosts.

```sh
useradd --system --shell /bin/sh --home-dir /nonexistent --no-create-home inventory-read
passwd --lock inventory-read
install -d -o root -g root -m 0755 /etc/ssh/authorized_keys.d
install -o root -g root -m 0644 deploy/ssh/authorized_keys.example /etc/ssh/authorized_keys.d/inventory-read
install -o root -g root -m 0644 deploy/ssh/sshd_config.d-inventory-read.conf /etc/ssh/sshd_config.d/inventory-read.conf
sshd -t && systemctl reload ssh
```

Der Eintrag in `authorized_keys` trägt `restrict`, `command="…"` und `from="…"`; der Abschnitt für `sshd` erzwingt dasselbe Programm noch einmal und schaltet Terminal, Weiterleitungen und Passwortanmeldung ab. Schlüssel und Adresse in den Beispielen ersetzen. Die Schlüsseldatei liegt außerhalb des Benutzerverzeichnisses und gehört `root`. Abnahme: Ein Versuch, ein anderes Kommando, eine Dateiübertragung oder eine Weiterleitung zu starten, liefert nur die Ausgabe von `print` oder einen Fehler.

### Syft (optional)

Für Laufzeiten ohne Paket und für Java-Archive, die weitere Archive enthalten, kann der Collector ein getrennt installiertes Syft aufrufen. Die Konfiguration legt Pfad und SHA-256 des Programms fest. Vor jedem Aufruf öffnet der Collector das Programm und prüft an der geöffneten Datei, dass sie `root` gehört, für niemanden sonst schreibbar ist, in Verzeichnissen liegt, die nur `root` ändern kann, und die Prüfsumme stimmt; ausgeführt wird genau diese geöffnete Datei. Sonst läuft Syft nicht, und die Ziele tragen den Status `checksum_mismatch`: Nach einem Update von Syft müssen Sie die Prüfsumme in der Konfiguration nachziehen. Syft läuft mit leerer Umgebung, nur mit zwei Erkennungsmodulen (Java-Archive, Signaturen von Laufzeit-Programmen) und nur in den konfigurierten Verzeichnissen; jedes Verzeichnis ist ein eigenes Ziel mit eigenem Status.

## Anwendungen finden

`discover` sucht Lockfiles (`composer.lock`, `package-lock.json`, `pnpm-lock.yaml`) unter `/var/www`, `/srv`, `/opt` und `/home`, unter den Dokumentwurzeln, die nginx und Apache nennen, und in den Arbeitsverzeichnissen der systemd-Einheiten, höchstens drei Ebenen tief. Abhängigkeiten, Caches und Historien (`vendor`, `node_modules`, `.git` und ähnliche) bleiben außen vor. Es liest nur diese Dateien und die genannten Konfigurationen der Webserver, führt nichts aus und hat kein Netz. Container zählen nur über die Containerliste; ein gefundenes Docker ohne Liste nennt die Zusammenfassung „nicht erhoben“.

Das Ergebnis liegt in `/var/lib/inventory-collector-discovery` (schreibt nur root, lesen darf der Dienst): `current` zeigt auf die Generation der letzten Suche mit `applications.json`, `summary.txt` und je Anwendung einer Kopie ihrer Lockfiles; ersetzt wird der Verweis in einem Schritt. Erreicht die Suche eine Grenze (64 Anwendungen, 200 MiB, 5.000 Verzeichnisse), läuft sie nicht mehr oder ist Docker ohne Containerliste da, meldet der Lauf das als Ziel `discovery` beziehungsweise `containers`, und die Plattform zeigt den Host als *Bitte prüfen*. Lässt sich ein Lockfile nicht kopieren (es hat sich während der Suche geändert, oder die Kopie ließ sich nicht schreiben), fehlt die Anwendung in dieser Generation; die Zusammenfassung zählt es (`copy_failed`), das Journal der Suche nennt Art, Name und Grund ohne Pfad, und der Lauf meldet `discovery` als unvollständig (`partial`), sodass die Plattform behält, was sie von der Anwendung wusste. Wird die Grenze für den Körper (`max_body_bytes`) überschritten, gehen gefundene Anwendungen ohne ihre Abhängigkeiten hinaus; Betriebssystem und Pakete kommen trotzdem an. Die Installation zeigt die Zusammenfassung. In der Plattform erscheinen die Funde am Host unter *Gefundene Anwendungen* und werden dort einem System zugeordnet; bis dahin übernimmt die Plattform von ihnen nichts. Was nicht mehr gefunden wird, bleibt im Bestand: Fehlend wird eine Komponente nur durch ein Ziel, das vollständig gelesen wurde.

Abschalten, einschränken oder erweitern in `config.json`: `discovery_off: true` (keine Funde mehr im Lauf), `discovery_exclude` (Verzeichnisse, die die Suche auslässt), `discovery_include` (Heimatverzeichnisse von Personen, die sie trotzdem durchsucht, zum Beispiel `["/home/deploy"]` für einen Deploy-Benutzer), `discovery_no_labels: true` (Funde heißen nach ihrem Schlüssel, nicht nach dem Verzeichnis). Heimatverzeichnisse von Personen mit Lockfiles, die weder ein Webserver noch eine Einheit nennt, zählt die Suche, ohne sie zu lesen: Die Installation nennt ihre Zahl, die Plattform zeigt den Host dann als *Bitte prüfen* (Ziel `discovery`, Status `partial`), bis sie freigegeben oder ausgeschlossen sind.

Anwendungen, die in `config.json` unter `applications` eingerichtet sind, bleiben dort am besten stehen: Die Suche lässt ihr Verzeichnis aus. Nimmt man sie heraus, wird die Anwendung ein neuer Fund mit einem neuen Verlauf; nach der Zuordnung übernimmt die Plattform sie als neue Komponente, und die alten Komponenten samt ihren Funden bleiben, bis man sie im System entfernt. In der Plattform lässt sich ein Fund auch *ignorieren* oder eine Zuordnung *lösen*.

Der Schlüssel eines Funds hängt am Pfad und an einem Salz des Hosts (`/var/lib/inventory-collector-discovery/salt`). „Collector aktualisieren“ behält das Salz. Wer den Collector entfernt (`uninstall.sh` löscht das Verzeichnis) und neu einrichtet, bekommt neue Schlüssel: Alle Funde warten dann neu auf ihre Zuordnung, und die Komponenten der alten Zuordnungen bleiben in ihren Systemen, bis sie dort entfernt werden.

## Aktualisieren

Der Collector aktualisiert sich nie selbst. Eine neue Version richtet der Administrator ein, mit dem Befehl, den die Plattform am Host unter „Collector aktualisieren“ zeigt: dieselbe Zeile wie bei der Einrichtung, ohne Einmal-Code, mit denselben Prüfungen (Signatur, wenn die Version signiert ist; Prüfsumme der Liste; jede Datei). Konfiguration und Kennung bleiben. Eine ältere Version als die installierte nimmt `install.sh` nicht an; zurück geht es nur mit `--allow-downgrade` am Ende des Befehls, als bewusste Entscheidung des Administrators.

## Entfernen

Kurz: `sudo sh uninstall.sh` (den Befehl dazu zeigt die Plattform am Host unter „Anleitung zum Entfernen“). Von Hand:

```sh
systemctl disable --now inventory-collector.timer
systemctl stop inventory-collector.service inventory-collector-discover.service
rm -r /etc/systemd/system/inventory-collector.service /etc/systemd/system/inventory-collector.timer \
  /etc/systemd/system/inventory-collector-discover.service /etc/systemd/system/inventory-collector.service.d
rm -f /var/lib/systemd/timers/stamp-inventory-collector.timer
systemctl daemon-reload
rm /usr/local/bin/inventory-collector
rm -r /usr/local/share/doc/inventory-collector
rm -r /etc/inventory-collector /var/lib/inventory-collector /var/log/inventory-collector /var/lib/inventory-collector-discovery
userdel inventory-collector
rm /etc/sysusers.d/inventory-collector.conf
```

Damit ist alles entfernt, was die Installation angelegt hat: Programm, Einheiten (auch die der Suche), `NOTICE`, Konfiguration mit Kennung, `hosts`-Datei und Probelauf (`/etc/inventory-collector`), Zustand, Protokoll, die Kopien der Lockfiles der Suche (`/var/lib/inventory-collector-discovery`), Benutzer.

Für den SSH-Lauf zusätzlich: `/etc/ssh/sshd_config.d/inventory-read.conf` und `/etc/ssh/authorized_keys.d/inventory-read` löschen, `sshd` neu laden, Benutzer `inventory-read` löschen. Für die Containerliste: Timer und Dienst `inventory-container-list` abschalten und löschen, `/var/lib/inventory-collector-admin` löschen.

Danach die Kennung des Hosts in der Plattform sperren lassen.

## Unterbefehle

| Aufruf | Zweck |
| :-- | :-- |
| `inventory-collector run [--config DATEI]` | erheben und senden; verweigert den Start als `root` |
| `inventory-collector print [--config DATEI] [--pretty]` | Trockenlauf: zeigt, was gesendet würde (ohne Zähler) |
| `inventory-collector check-config [--config DATEI]` | prüft Konfiguration, Rechte und die genannten Dateien, ohne Netz |
| `inventory-collector discover [--dry-run] [--config DATEI]` | sucht Anwendungen (nur lesen, nichts ausführen, kein Netz) und legt das Ergebnis in `discovery_dir` ab; läuft als `inventory-collector-discover.service` vor jedem Lauf und bei der Installation |
| `inventory-collector version` | Version des Programms |

Rückgabewert 0 bei Erfolg, 1 bei einem Fehler, 2 bei falschem Aufruf.

## Nachbauen und vergleichen

Der Collector ist ein eigenes Go-Modul ohne fremde Abhängigkeiten. Gebaut und getestet wird in einem per Digest festgelegten Go-Image (`scripts/go.sh`), ohne Netz; nötig ist nur Docker. Der Build ist nachvollziehbar: `-trimpath`, keine Build-Kennung, kein Zeitstempel, `CGO_ENABLED=0`. Ob Sie über Ihren Vertrag mit Logic Joe hinaus nachbauen dürfen, regelt allein `LICENSE`, bis „Lizenz und Beiträge“ eine ausdrückliche Erlaubnis nennt (wird noch geklärt).

```sh
scripts/test.sh           # gofmt, go vet, alle Tests, der Köder-Test noch einmal einzeln
scripts/build.sh          # dist/: Programme für linux/amd64 und linux/arm64, Stückliste, Dateien der Installation, SHA256SUMS
scripts/verify-build.sh   # baut ein zweites Mal von null, in einem leeren Build-Cache, und vergleicht die Prüfsummen
scripts/check-release.sh  # der Bau ist die Veröffentlichung, die release.json festhält; prüft deren Signatur, wenn es eine gibt
```

So vergleichen Sie, was ein Server lädt, mit dem, was dieser Quelltext ergibt:

1. Den Stand der Version auschecken, die die Plattform anbietet (`VERSION` und `release.json` nennen sie).
2. `scripts/build.sh`, dann `scripts/verify-build.sh` (Ausgabe `REPRODUCIBLE=yes`): Ihr Bau ergibt zweimal dieselben Bytes.
3. `scripts/check-release.sh`: `release.json` beschreibt genau Ihren Bau; die Ausgabe nennt die SHA-256 der Liste. Bei einer signierten Version prüft das Skript auch die Signatur mit `release-keys/allowed_signers` und legt sie als `dist/SHA256SUMS.sig` neben den Bau; sonst sagt es „Not signed“.
4. Die Liste des Dienstes laden und mit Ihrem Bau vergleichen (Version einsetzen):

   ```sh
   mkdir -p vergleich && cd vergleich
   curl -fsS --proto '=https' -O https://ingest.logic-joe.com/collector/0.4.2/SHA256SUMS
   cmp SHA256SUMS ../dist/SHA256SUMS && echo "Der Dienst liefert genau diesen Bau."
   ```

   Bei einer signierten Version zusätzlich die Signatur laden und prüfen, mit der Zeile aus Ihrer Kundenunterlage in `allowed_signers`:

   ```sh
   curl -fsS --proto '=https' -O https://ingest.logic-joe.com/collector/0.4.2/SHA256SUMS.sig
   ssh-keygen -Y verify -f allowed_signers -I collector-release -n secmon-collector-release -s SHA256SUMS.sig < SHA256SUMS
   ```

`dist/inventory-collector.cdx.json` ist die Stückliste des Collectors selbst (CycloneDX 1.6), erzeugt aus dem, was die Go-Werkzeuge in den Programmen vermerkt haben.

## Veröffentlichung

Eine Änderung am Collector ist eine neue Version. So entsteht sie:

1. `VERSION` erhöhen, `scripts/build.sh`, `scripts/record-release.sh`: `release.json` hält Version und `SHA256SUMS` fest.
2. Der Inhaber des Veröffentlichungsschlüssels liest die Änderungen seit der letzten signierten Version, baut auf einem eigenen Rechner nach (`scripts/build.sh`, `scripts/verify-build.sh`) und signiert erst dann: `scripts/sign-release.sh -f <Schlüssel> --dist dist`. Ohne eigenen Bau signiert das Skript nicht. Es signiert die Liste aus `release.json` (`ssh-keygen -Y sign`, Namensraum `secmon-collector-release`), prüft die Signatur mit `release-keys/allowed_signers` und schreibt sie nach `release.json` (`sha256sums_signature`).
3. `scripts/check-release.sh` prüft beim Bau: Ohne gültige Signatur eines veröffentlichten Schlüssels bricht der Bau ab, sobald `release-keys/allowed_signers` einen Schlüssel nennt.

Einen neuen Schlüssel (Ersatz bei Verlust, ein zweiter Inhaber) trägt Logic Joe als weitere Zeile in `release-keys/allowed_signers`, in diese README, in `docs/index.html` und in die Kundenunterlage ein; einen Schlüssel, der nicht mehr gelten soll, nimmt es dort heraus.

## Abhängigkeiten

| Was | Wofür | Lizenz |
| :-- | :-- | :-- |
| Standardbibliothek von Go 1.27.5 | im Programm; `go.mod` nennt keine weiteren Module | BSD-3-Clause, Copyright The Go Authors; der Text liegt in `NOTICE` bei |
| Image `golang:1.27.5-bookworm` (per Digest in `scripts/go.sh`) | nur zum Bauen und Testen, nicht im Programm | Go: BSD-3-Clause; Debian-Pakete des Images unter ihren eigenen Lizenzen |
| `curl`, `sha256sum`, `ssh-keygen` (`openssh-client`), systemd | auf dem Server, aus der Distribution; nicht mitgeliefert | Lizenzen der Distribution |
| Syft (optional) | nur, wenn die Konfiguration es nennt; getrennt installiert | Apache-2.0 (Anchore) |
