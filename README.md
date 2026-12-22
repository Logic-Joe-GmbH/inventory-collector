# Inventory Collector

Ein kleines Programm von Logic Joe, das auf einem Linux-Server den Softwarestand erhebt und an die Sicherheitsplattform von Logic Joe meldet. Der Quelltext ist öffentlich, damit jeder sehen kann, was das Programm tut, was es liest und was es sendet.

[Anleitung drucken](https://logic-joe-gmbh.github.io/inventory-collector/#de) · [Print the guide](https://logic-joe-gmbh.github.io/inventory-collector/#en) · Prüfen lassen / Have it checked · <https://logic-joe-gmbh.github.io/inventory-collector/pruefen.html>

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

Vergleichen Sie die Zeile aus dem Befehl (zwischen `printf '%s\n' '` und `' > allowed_signers`) Zeichen für Zeichen mit der Schlüsselzeile in der Kundenunterlage, die Ihnen Logic Joe separat übermittelt hat. Dieselbe Zeile steht hier und auf der Seite <https://logic-joe-gmbh.github.io/inventory-collector/> (aus `docs/index.html` dieses Repositorys). Logic Joe schickt nie einen Befehl per Mail.

**Was die Signatur und der Vergleich belegen, ehrlich:**

- Die Signatur zeigt, dass Skript und Programme die Dateien sind, die der Inhaber des Schlüssels freigegeben hat. Sie schützt gegen einen übernommenen Download-Dienst und gegen Dateien, die unterwegs verändert wurden.
- Gegen eine übernommene Plattform, die einen anderen Befehl mit einer anderen Zeile anzeigt, schützt nur der Vergleich mit der Zeile in der Kundenunterlage, die Ihnen Logic Joe separat übermittelt hat.
- Diese README, die Seite und `release-keys/allowed_signers` liegen alle in diesem Repository bei GitHub. Wer das Repository oder die Organisation `Logic-Joe-GmbH` bei GitHub übernimmt, kann Zeile und Signatur an allen drei Stellen zugleich ändern. Verwenden Sie für den unabhängigen Vergleich nur die Kundenunterlage, die Ihnen Logic Joe separat übermittelt hat.

## Inventory Collector ab 0.6.0 · Anleitung

Logic Joe vergleicht den gemeldeten Softwarestand Ihres Linux-Servers mit bekannten Sicherheitslücken. Prüfen Sie vor der Einrichtung die Auswahl, die Namen und die Rechte. Drucken Sie diese Seite über den Browser. Vergleichen Sie die Schlüsselzeile mit der Angabe in der Kundenunterlage, die Ihnen Logic Joe separat übermittelt hat. Diese Anleitung, ihr Ausdruck, die README und das Repository sind keine unabhängigen Quellen.

### Was Sie auswählen

Der lokale Dienst benötigt systemd ab 249. Für RHEL 8, AlmaLinux 8, Rocky Linux 8, Ubuntu 20.04 und Debian 11 bleiben ein eingeschränkter Abruf per SSH oder ein Auszug. Diese Wege liefern nicht den vollen Umfang des lokalen Dienstes.

Fehlt `/etc/inventory-collector/config.json` und ist keine andere Konfiguration angegeben, bricht der Aufruf ab. Fehlt nur `collect` in einer gültigen Konfiguration, sind alle optionalen Bereiche vorausgewählt. `"collect": []` beschränkt den Bestand auf Betriebssystem, Kernel und Systempakete. Auch dann gehen Serverkennung, Auswahl und Angaben zum Lauf mit.

Sie können Anwendungen, CMS, Container, Laufzeiten, Werkzeuge, Dienstprogramme, Prozesse, Ressourcen und Ports einzeln wählen. Die Tabelle nennt typische Fundorte und die Daten, die bei passender Auswahl den Server verlassen können. Ein Stern steht für wechselnde Namen. Die Namensregeln weiter unten gelten für alle Zeilen.

| Bereich | Lokale Quellen und gemeldete Daten |
| :-- | :-- |
| Betriebssystem | `/etc/os-release` oder `/usr/lib/os-release` liefert Name, Version und Kennungen der Distribution und ihrer Basis. |
| Debian und Ubuntu | `/var/lib/dpkg/status`, Statusfragmente und lokale apt-Listen liefern Pakete, Versionen, Architektur und Quellen. Gehaltene Pakete und angebotene Updates hängen vom örtlichen Stand ab. Die Suche lädt keine Listen nach. |
| Alpine | `/lib/apk/db/installed` liefert installierte Pakete, Version, Architektur und Ursprung, soweit verzeichnet. |
| RPM | `rpmdb.sqlite` oder `Packages` unter `/var/lib/rpm` oder `/usr/lib/sysimage/rpm` liefert Paket, Version, Ausgabe, Architektur und Quellpaket, soweit belegt. Ein uneindeutiger Stand bleibt eine Lücke. |
| Laufzeiten | Versionsköpfe von PHP, Node.js und Python sowie Java-Dateien namens `release`, etwa unter `/usr/local`, `/opt` und `/usr/lib/jvm`, belegen Produkt und Version. Auch nvm und pyenv können Versionen liefern. |
| Java-Archive | Der Collector liest JAR, WAR und EAR direkt im Anwendungsverzeichnis sowie in `/opt/*/webapps` und `/var/lib/tomcat*/webapps`. Aus den Metadaten ermittelt er nach Möglichkeit Anwendung, Bibliotheken und Versionen. Erkennt er ein Quarkus fast-jar, prüft er zusätzlich `lib/boot`, `lib/main` und `app`. Bibliotheken direkt in `lib/` neben dem JAR können fehlen, ohne dass er eine Lücke meldet. |
| Go | Build-Informationen in Programmen etwa in `/usr/local/bin` und `/opt/*/bin` liefern Go-Version, Module und Versionen. Fehlt der Modulpfad in der mitgelieferten Liste der Go Vulnerability Database oder ist die Version ungeklärt, geht nur ein Schlüssel mit. |
| Rust | `.cargo/.crates2.json` belegt mit Cargo installierte Werkzeuge und Versionen. Die Paketquelle kann ein öffentliches Register belegen. |
| JavaScript | Sperrdateien von npm, pnpm, Yarn und Bun sowie `node_modules/.package-lock.json` belegen Paketnamen und Versionen. Ein gesperrter Stand kann vom installierten abweichen. |
| Python | Poetry, uv, `Pipfile.lock`, feste Versionen in `requirements*.txt` und Paketmetadaten in `venv` oder `.venv` liefern Pakete und Versionen. Offene Versionsbereiche sind kein Versionsnachweis. |
| Globale Werkzeuge | Paketangaben etwa in `/usr/lib/node_modules`, `/usr/local/lib/node_modules`, `/opt/pipx/venvs` und den unten genannten Unterpfaden liefern Werkzeug und Version. |
| WordPress | `wp-includes/version.php`, Plugin-Köpfe und `style.css` unter `wp-content` liefern Kern, Erweiterungen und Versionen. Bis 1.000 Plugins und 300 Themes, je Kopf 8 KiB. Von `Update URI` geht nur die Klasse mit. `wp-config.php` bleibt geschlossen. |
| Shopware 6 | Composer-Daten sowie `composer.json` und `manifest.xml` unter `custom/plugins`, `custom/static-plugins` und `custom/apps` belegen Kern, technische Namen, Composer-Namen und Versionen. Bis 300 Erweiterungen, je Manifest 256 KiB. |
| TYPO3 | Composer oder klassisch `typo3/sysext/core/ext_emconf.php` belegen den Kern. Aus `typo3conf/ext` und `public/typo3conf/ext` zusammen bis 1.000 manuelle Erweiterungen mit Kennung und Version. Ein Link muss innerhalb der erlaubten Grenzen bleiben. |
| Drupal | Composer oder `core/lib/Drupal.php` belegen den Kern. Unter `modules/contrib` und `themes/contrib` liefern Metadaten bis zu 1.000 Module und 300 Themes mit Version, soweit angegeben. |
| Magento | Composer belegt Produktausgabe und Version. Unter `app/code` sucht der Collector bis zu 1.000 Module und meldet belegte Kennungen und Versionen. |
| Joomla | `libraries/src/Version.php` und bis zu 1.000 XML-Manifeste aus `administrator/manifests/packages` und `administrator/components` zusammen belegen Kern und Erweiterungen. Auch eine Zeichenreferenz wie `&#33;` im Autor kann die Versionsangabe unlesbar machen. Dann bleibt eine Lücke. Autoren werden nie gesendet. |
| Shopware 5 | Der Kernel und bis zu 300 Erweiterungen aus `engine/Shopware/Plugins/Community` und `custom/plugins` liefern über PHP-Angaben, `plugin.json` oder XML belegte Namen und Versionen. |
| FirstSpirit | Bei eigenen Installationen sucht der Collector unter `server/lib-isolated` nach dem Serverarchiv und unter `data/modules` in bis zu 1.300 Einträgen nach `*.fsm`. Er meldet belegte Server- und Modulversionen. Außer Formcentric und BasicWorkflows erscheinen Modulnamen nur als Schlüssel. Lizenz, Konfiguration und Projekte bleiben unberührt. |
| Container | Laufzeitgruppen, Einhängungen und die lokale Liste belegen laufende Instanzen. Gesendet werden je Dienst Kopienzahl, Vergleichsschlüssel für Images, ggf. Namen sowie Schlüssel und Anzahl für nicht zuordenbare Instanzen. Die Image-ID bleibt lokal. |
| Prozesse | `/proc` liefert Gruppen nach bekanntem Produkt oder Schlüssel und Besitzerklasse. Je Gruppe gehen Anzahl, Speicher, CPU-Zeit und ältester Start mit. |
| Ressourcen | `/proc` und lokale Dateisysteme liefern Speicher, Last, Platz und Belegung mit Einhängepunkt oder Schlüssel. |
| Lauschende Ports | Socket-Tabellen liefern Port, Protokoll und Art der Bindung. IP-Adressen bleiben lokal. |
| Dienstprogramme | `ExecStart=` in systemd-Diensten führt zum Programm. Gesendet werden Name oder Schlüssel, Größe und SHA-256, keine Argumente. |

Zum Grundbestand gehören auch der laufende Kernel, Startzeitpunkt, ein anstehender Neustart und Name und Zustand von Kernel-Livepatches, soweit aus dem System, `/proc` und `/sys/kernel/livepatch` erkennbar. Ist mindestens ein Zusatzbereich aktiv, können eingerichtete Produktregeln aus einer festgelegten Versionsdatei einen Produktnamen und eine Version melden.

### Wo die Suche endet

Für Anwendungen und CMS prüft die Suche unter anderem `/var/www`, `/srv`, `/opt` und `/home` bis zu drei Ebenen tief. Sie berücksichtigt auch eingerichtete Orte, Webwurzeln aus nginx und Apache und `WorkingDirectory` aus systemd. In Containern kommen etwa `/app`, `/usr/src/app` und `/home/node/app` hinzu. Die Verzeichnissuche begrenzt sich auf 5.000 Verzeichnisse, 2.000 Einträge je Verzeichnis und 64 Anwendungen. Art und grobe Herkunft einer Anwendung können mitgehen, ihr Pfad bleibt lokal.

`composer.lock` und `vendor/composer/installed.json` liefern Pakete mit Version. Je nach Nachweis kommen Pakettyp, Installationsname und Plugin-Klasse hinzu. Daraus kann die Plattform auch Ibexa DXP und Erweiterungen erkennen. Für CMS können unabhängig davon Verzeichnisse ohne Sperrdatei zählen. Erweiterungen aus Composer und manuelle Kopien lassen sich bei fehlenden oder widersprüchlichen Angaben nicht immer auseinanderhalten.

Sind Bibliotheken ohne eigene Metadaten in ein JAR eingebaut, können sie fehlen, ohne dass der Collector eine Lücke meldet. Beginnt der Dateiname einer Bibliothek in einem Quarkus fast-jar mit der Maven-Gruppe und fehlt `pom.properties`, kann die Bibliothek im Bestand fehlen oder dort mit Angaben aus dem Manifest, aber ohne Paketkennung erscheinen. In beiden Fällen zählt der Collector eine Lücke und die Plattform gleicht die Bibliothek nicht mit Sicherheitshinweisen ab. Erreicht der Collector bei großen WAR- oder EAR-Dateien mit komprimierten JARs die Lesegrenze, meldet er den betroffenen Bereich als abgeschnitten.

Die Werkzeug- und Laufzeitsuche verwendet feste Unterpfade in den aus der lokalen `/etc/passwd` ermittelten Heimatverzeichnissen, auch außerhalb von `/home` (Benutzerkennungen ab 1000 außer 65534). Im Container zählt dessen eigene Datei. Beispiele sind `.nvm/versions/node`, `.pyenv/versions`, `.npm-global/lib/node_modules`, `.local/share/pnpm/global`, `.config/yarn/global`, `.bun/install/global`, `.local/share/pipx/venvs`, `.config/composer/vendor/composer`, `go/bin` und `.cargo/.crates2.json`. Dafür wird das Heimatverzeichnis selbst nicht aufgelistet.

Bei der Anwendungssuche zählt der Collector übersprungene persönliche Verzeichnisse unter `/home`, in denen er eine Sperrdatei findet. Dafür prüft er lokal Datei- und Verzeichnisnamen, ohne Dateien zu öffnen. Er meldet für diese Zählung nur die Anzahl. Ausdrücklich einbezogene Verzeichnisse oder von Diensten und Webservern genannte Orte können als Anwendungen untersucht werden.

Die Suche prüft Einhängungen und Verweise vor dem Zugriff. Unter anderem Netzwerkdateisysteme, automatische Einhängungen, harte Dateilinks und nicht sicher zuordenbare Ziele können Lücken hinterlassen. Sie erfasst weder Snap, Conda und Nix noch Software, die nur in einer eigenen Dienstwurzel (chroot) liegt. Ein einzelner Verweis außerhalb der Suchorte reicht für ein Programm ohne Paket oder Diensteintrag nicht aus.

### Welche Namen den Server verlassen

Standardmäßig können Namen von Anwendungen, Erweiterungen, Dienstprogrammen, Einhängepunkten, Containerdiensten einschließlich Compose und Images mit privater Registry mitgehen. Auch Verzeichnisnamen von Erweiterungen können Kunden oder Projekte nennen. Die eigene Java-Anwendung, Anwendungspakete und systemweite Werkzeuge erscheinen grundsätzlich mit Namen und Version, auch private. Aus Heimatpfaden entstehen keine Namen. Private Go- und FirstSpirit-Modulnamen bleiben verborgen.

Für Werkzeuge aus Heimatverzeichnissen braucht es einen lokalen Beleg für ein öffentliches Register oder einen Eintrag in der mitgelieferten Liste öffentlicher Pakete mit Sicherheitshinweisen. Die Prüfung des Registerbelegs ist auf npm und Cargo begrenzt. Bei pipx fehlt dieser Beleg. Bei Cargo reicht ein Listeneintrag allein nicht. Der Collector nennt das Paket nur, wenn lokal eindeutig belegt ist, dass die installierte Version von crates.io stammt. Die Suche fragt kein Register ab. Mit „keine Namen“ (`no_names`) treten Schlüssel an die Stelle lokaler Namen. Für Anwendungspakete und Werkzeuge zählt dann nur die feste Liste aus der GitHub Advisory Database. Solange der Collector ein Paket nur mit Schlüssel meldet, kann die Plattform es nicht mit Sicherheitshinweisen abgleichen. Nimmt eine spätere Collector-Version das Paket in die Liste auf, kann das den Abgleich ermöglichen. Belegte Paketversionen bleiben in der Regel sichtbar. Die Ausnahme für Go-Module steht in der Tabelle.

Mit „keine Namen“ ersetzt ein Schlüssel den Namen des äußersten Java-Archivs, selbst wenn seine Maven-Gruppe auf der Liste steht. Sicherheitshinweise zum Produkt selbst bleiben dann unberücksichtigt. Bei einem umbenannten Sammel-JAR wie `app.jar` kann unklar sein, welcher Eintrag die Anwendung bezeichnet. Dann meldet der Collector eine Lücke. Alle ungeklärten Einträge bleiben auch bei gelisteter Gruppe ohne Namen und ohne Abgleich. Eine erkannte Bibliothek nennt er nur, wenn ihre Maven-Gruppe (`groupId`) genau einem Listeneintrag entspricht. So kann er auch den Namen Ihrer eigenen Bibliothek senden. Dasselbe gilt für eigene Pakete, deren vollständiger Name auf der Liste steht. Die Übereinstimmung belegt nicht, woher das Paket stammt.

Namen installierter Systempakete gehen immer mit, auch bei Eigenbauten. `host_label` bleibt im Bestand und Lebenszeichen sichtbar. Bei Einrichtung per Schlüssel ohne eigenen Servernamen ist das der Hostname. Ein zufälliger lokaler Schlüssel dient zum Vergleich über mehrere Läufe. Nur ein Erkennungszeichen (`collector.key_id`) macht seinen Wechsel sichtbar. Der Schlüssel selbst bleibt lokal.

Benutzerlisten, Prozessargumente, Umgebungsvariablen, Protokolle, Nutzdaten, Quelladressen, IP-Adressen, Passwörter, Zertifikate und geheime Schlüssel gehören nicht zum Bericht. Von Konfigurationen gehen nur die beschriebenen Angaben mit. Außer zulässigen Einhängepunkten werden keine lokalen Dateipfade gemeldet.

### Rechte und Restrisiko

Die Einrichtung und das Entfernen laufen als root. Eine getrennte Prüfung unter root ohne zusätzliche Linux-Fähigkeiten und ohne Netzwerk prüft die Absicherung des Suchdienstes. Bei einer Sperre die Ursache vor dem Aktivieren beheben.

Die Suche (`inventory-discovery`) kann mit `CAP_DAC_READ_SEARCH` gewöhnliche Leserechte umgehen und grundsätzlich jede erreichbare Datei lesen. Sie hat kein Netzwerk, kein `CAP_SYS_PTRACE` und schreibt ihre Ergebnisse nur nach `/var/lib/inventory-collector-discovery`. Prozessschutz und die Abschirmung von `/run` können den Einblick einschränken. Suchdienst und Versand laufen mit niedriger Ein-/Ausgabepriorität und je 50 % eines CPU-Kerns. Für die Suche gelten 256 MiB und zehn Minuten. Für die Erfassung zusammen gelten acht Minuten und höchstens 200 Container. Von 1 GiB gezählter Lesemenge dürfen höchstens 256 MiB auf Prüfsummen entfallen.

Der Versand (`inventory-collector`, 512 MiB, 20 Minuten) hat keine besonderen Linux-Rechte und keinen Docker-Zugriff. Er darf Zustand und Protokoll schreiben und die Plattform erreichen. Ist die Suche fehlerhaft oder übernommen, könnte sie vertrauliche Inhalte in erlaubten Feldern wie Paketnamen, Versionen oder Schlüsseln verstecken. Der Versand begrenzt Form, Menge und Ziel, kann diesen Missbrauch aber nicht ausschließen.

Nur bei gewählten Containern und verfügbarem Docker-Socket mit passender Gruppe richtet die Installation `inventory-collector-containers` ein. Dieser getrennte Dienst (384 MiB, 60 Sekunden) fragt alle fünf Minuten über `/run/docker.sock` die laufenden Container und bei Bedarf einzelne Images ab. Er nutzt zwei feste Arten von Leseanfragen. Der Socket kann dennoch volle Systemrechte vermitteln. Die lokale Liste unter `/var/lib/inventory-collector-containers` darf höchstens zehn Minuten alt sein.

Die Suche liest Software nur in einer nachweislich zugeordneten Containerwurzel. Nicht bestätigte Einhängungen oder ein Prozesswechsel können die Erfassung verhindern. Später gestartete Container fehlen bis zur nächsten Suche. Podman ohne root wird nicht unterstützt. Auf Docker-Servern bleiben Prozesse und Ports bei abgewählten Containern unvollständig.

### Wann Daten fließen

Die Einrichtung übermittelt bei der Anmeldung Einmal-Code oder Einrichtungsschlüssel und die Angaben zum Server an Logic Joe. Die Plattform sieht und speichert dabei die Absenderadresse. Der Probelauf vor dem ersten Bestandsversand legt `/etc/inventory-collector/preview.json` für root ab. Mit `--yes` oder bei schon aktivem Betrieb kann der Versand ohne erneute Rückfrage beginnen.

Der Dienst läuft auf Anforderung und täglich mit zufälliger Verzögerung von bis zu sechs Stunden ab Mitternacht. Versäumte Tagesläufe können nachgeholt werden. Änderungen an `/var/lib/dpkg/status`, `/lib/apk/db/installed` oder `Packages` bzw. `rpmdb.sqlite` an den genannten RPM-Orten können nach 30 bis 45 Minuten einen Zusatzlauf auslösen. Änderungen während eines Laufs und ein Neustart können ihn ausfallen lassen. Dann bleibt der Tageslauf.

Pro Lauf gehen höchstens vier fachliche Anfragen per HTTPS an die eingestellte Plattform, zuzüglich Wiederholungen etwa bei Netzfehlern. Ein Versuch dauert höchstens 60 Sekunden. Der Versand folgt keinen Umleitungen. Er wertet den Antwortstatus aus, öffnet keinen Lauschport, nimmt keine Befehle an und aktualisiert sich nicht selbst.

Bei Änderungen geht ein Bestand im Format CycloneDX mit Zielzuständen an `/v1/snapshots` (bis 16 MiB). Sonst reicht meist ein Lebenszeichen an `/v1/heartbeats` (bis 16 KiB). Die Plattform kann einen vollständigen Bestand anfordern. Bestand und Lebenszeichen enthalten unter anderem Collector-Version, Zeit, Zähler und Prüfsummen. Nach erfolgreicher Bestandsmeldung oder Bestätigung des Lebenszeichens sendet der Collector neue Messwerte der gewählten Bereiche separat und ohne Hostnamen an `/v1/observations` (bis 1 MiB).

Die Plattform bewahrt Messwerte zu Prozessen, Ressourcen und Ports 30 Tage auf. Danach bleiben je Prozessgruppe und Port nur Schlüssel, erste und letzte Sichtung und der zulässige Name. Diese Frist gilt für Messwerte. Das Entfernen des Dienstes löscht keine bereits übermittelten Daten.

### Prüfen und entfernen

`inventory-collector print --pretty` zeigt mit den verfügbaren Leserechten lokal den möglichen vollständigen Inhalt ohne Versandzähler. Der tatsächliche Lauf kann stattdessen ein Lebenszeichen senden. `/var/log/inventory-collector/collector.log` nennt Zeitpunkt, Art, Größe und Ergebnis der Anfragen, für Bestand und Lebenszeichen auch Prüfsummen. Schützen Sie den Probelauf wie den Bestand.

Achten Sie auf den Zustand jedes Bereichs. Gelesen ohne Treffer, unlesbar, unvollständig, abgeschnitten, nicht unterstützt und nicht erhoben haben unterschiedliche Bedeutung. Prüfen Sie Lücken und gemeldete Auslassungen. Ein leerer Bestand ist keine Entwarnung.

Vergleichen Sie die Schlüsselzeile vor der Installation, jedem Update und der Entfernung mit der Angabe in der Kundenunterlage, die Ihnen Logic Joe separat übermittelt hat. Verwenden Sie die Anleitung zum Entfernen in der Plattform und das geprüfte Skript `sudo sh uninstall.sh`. Es stoppt die Auslöser und Dienste und entfernt die zugehörigen Programme, Konfiguration, Kennung, lokalen Daten, Konten und den eingerichteten Docker-Listendienst. Fremde Einträge können den Vorgang stoppen. Prüfen Sie diese vor einem erneuten Aufruf. Entfernen Sie einen gesonderten SSH-Zugang separat und sperren Sie die Serverkennung in der Plattform.

## Inventory Collector from 0.6.0 · Guide

Logic Joe compares your Linux server’s software inventory with known vulnerabilities. Check the selection, names and permissions before setup. Use your browser to print this page. Compare the key line with the one in the customer documents Logic Joe sent you separately. This guide, its printout, the README and the repository are not independent sources.

### What you choose

The local service requires systemd 249 or later. For RHEL 8, AlmaLinux 8, Rocky Linux 8, Ubuntu 20.04 and Debian 11, use restricted SSH collection or an extract. These options provide less coverage than the local service.

If `/etc/inventory-collector/config.json` is missing and no other configuration is specified, the command stops. If only `collect` is absent from a valid configuration, all optional areas are selected by default. `"collect": []` limits the inventory to the operating system, kernel and system packages. Server identity, selection and run details still accompany it.

You can select applications, CMS, containers, runtimes, tools, service programs, processes, resources and ports individually. The table shows typical locations and data that may leave the server for the selected areas. An asterisk stands for variable names. The naming rules below apply to every row.

| Area | Local sources and reported data |
| :-- | :-- |
| Operating system | `/etc/os-release` or `/usr/lib/os-release` supplies the name, version and identifiers of the distribution and its base. |
| Debian and Ubuntu | `/var/lib/dpkg/status`, status fragments and local apt lists supply packages, versions, architecture and sources. Holds and available updates reflect local data. The search does not refresh lists. |
| Alpine | `/lib/apk/db/installed` supplies installed packages, versions, architecture and origin where recorded. |
| RPM | `rpmdb.sqlite` or `Packages` under `/var/lib/rpm` or `/usr/lib/sysimage/rpm` supplies package, version, release, architecture and source package where available. Ambiguous state leaves a gap. |
| Runtimes | PHP, Node.js and Python headers and Java `release` files, for example under `/usr/local`, `/opt` and `/usr/lib/jvm`, identify products and versions. nvm and pyenv can also supply versions. |
| Java archives | The collector reads JAR, WAR and EAR files directly in the application directory, `/opt/*/webapps` and `/var/lib/tomcat*/webapps`. It uses their metadata to identify applications, libraries and versions where possible. If it recognises a Quarkus fast-jar, it also checks `lib/boot`, `lib/main` and `app`. It may miss libraries directly in a `lib/` directory alongside the JAR without reporting a gap. |
| Go | Build information in programs such as those in `/usr/local/bin` and `/opt/*/bin` supplies the Go version, modules and versions. If the module path is absent from the bundled Go Vulnerability Database list or the version cannot be verified, only a key is sent. |
| Rust | `.cargo/.crates2.json` identifies tools installed with Cargo and their versions. The package source may establish a public registry. |
| JavaScript | npm, pnpm, Yarn and Bun lockfiles and `node_modules/.package-lock.json` supply package names and versions. Locked and installed versions may differ. |
| Python | Poetry, uv, `Pipfile.lock`, exact pins in `requirements*.txt` and package metadata in `venv` or `.venv` supply packages and versions. Ranges do not establish an exact version. |
| Global tools | Package records in locations such as `/usr/lib/node_modules`, `/usr/local/lib/node_modules`, `/opt/pipx/venvs` and the subpaths below supply tools and versions. |
| WordPress | `wp-includes/version.php`, plugin headers and `style.css` under `wp-content` identify the core, extensions and versions. Up to 1,000 plugins and 300 themes, 8 KiB per header. Only the class of `Update URI` is sent. `wp-config.php` stays closed. |
| Shopware 6 | Composer records and `composer.json` and `manifest.xml` under `custom/plugins`, `custom/static-plugins` and `custom/apps` identify core, technical and Composer names and versions. Up to 300 extensions, 256 KiB per manifest. |
| TYPO3 | Composer or the classic `typo3/sysext/core/ext_emconf.php` identifies the core. Up to 1,000 manual extensions with identifiers and versions across `typo3conf/ext` and `public/typo3conf/ext` combined. Links must stay within allowed locations. |
| Drupal | Composer or `core/lib/Drupal.php` identifies the core. Metadata under `modules/contrib` and `themes/contrib` identifies up to 1,000 modules and 300 themes with versions where given. |
| Magento | Composer establishes product edition and version. Under `app/code` the collector checks up to 1,000 modules and reports identifiers and versions supported by metadata. |
| Joomla | `libraries/src/Version.php` and up to 1,000 XML manifests across `administrator/manifests/packages` and `administrator/components` identify core and extensions. Even a character reference such as `&#33;` in the author field can prevent version detection. This leaves a gap. Authors are never sent. |
| Shopware 5 | Kernel metadata and up to 300 extensions in `engine/Shopware/Plugins/Community` and `custom/plugins` supply names and versions from PHP declarations, `plugin.json` or XML. |
| FirstSpirit | For self-hosted installations the collector checks `server/lib-isolated` for the server archive and up to 1,300 entries in `data/modules` for `*.fsm`. It reports identifiable server and module versions. Only Formcentric and BasicWorkflows may appear by name. Other module names become keys. Licences, configuration and projects are left alone. |
| Containers | Runtime groups, mounts and the local list establish running instances. Reports include copy counts per service, image comparison keys, names where allowed, and keys and counts for unassigned instances. Image IDs stay local. |
| Processes | `/proc` supplies groups by known product or key and owner class. Each group reports count, memory, CPU time and earliest start. |
| Resources | `/proc` and local file systems supply memory, load, capacity and usage with a mount point or key. |
| Listening ports | Socket tables supply port, protocol and binding class. IP addresses stay local. |
| Service programs | `ExecStart=` in systemd services identifies the program. Reports include name or key, size and SHA-256. Arguments stay local. |

The baseline also includes the running kernel, boot time, pending reboot and kernel livepatch names and status where the system, `/proc` and `/sys/kernel/livepatch` provide evidence. With at least one optional area active, configured product rules can report a product name and version from a specified version file.

### Where the search stops

For applications and CMS the search checks locations including `/var/www`, `/srv`, `/opt` and `/home` up to three levels deep. It also considers configured locations, nginx and Apache web roots and systemd `WorkingDirectory` entries. Containers add locations such as `/app`, `/usr/src/app` and `/home/node/app`. Directory discovery is limited to 5,000 directories, 2,000 entries per directory and 64 applications. Application type and broad origin may be sent. The path stays local.

`composer.lock` and `vendor/composer/installed.json` supply packages and versions. Evidence may include package type, installer name and plugin class. The platform can also identify Ibexa DXP and extensions from these records. CMS discovery may include directories without a lockfile. Missing or conflicting metadata can make it impossible to distinguish Composer extensions from manual copies.

If libraries bundled into a JAR lack their own metadata, the collector may miss them without reporting a gap. If a library in a Quarkus fast-jar lacks `pom.properties` and its filename starts with the Maven group, the library may be missing from the inventory or appear with details from its manifest but no package identifier. In either case, the collector counts one gap and the platform does not match the library against security advisories. If the collector reaches its read limit while scanning large WAR or EAR files containing compressed JARs, it marks the affected part of the inventory as truncated.

Tool and runtime discovery uses fixed subpaths in home directories identified from local `/etc/passwd`, including homes outside `/home` (user IDs from 1000 except 65534). Containers use their own file. Examples include `.nvm/versions/node`, `.pyenv/versions`, `.npm-global/lib/node_modules`, `.local/share/pnpm/global`, `.config/yarn/global`, `.bun/install/global`, `.local/share/pipx/venvs`, `.config/composer/vendor/composer`, `go/bin` and `.cargo/.crates2.json`. This step does not list the home directory itself.

When looking for applications, the collector counts skipped personal directories under `/home` where it finds a lockfile. To do so, it checks file and directory names locally without opening files. It reports only the count for this check. Explicitly included directories and locations referenced by services or web servers may be examined as applications.

The search checks mounts and links before access. Network file systems, automounts, hard-linked files and targets that cannot be verified can leave gaps. It does not cover Snap, Conda, Nix or software found only in a service’s private root (chroot). A link outside the search locations is insufficient to identify an unpackaged program without a service entry.

### Which names leave the server

By default, reports may name applications, extensions, service programs, mount points, container services including Compose and images including private registries. Extension directory names can reveal customers or projects. Your own Java application, application packages and system-wide tools normally appear with names and versions, including private ones. Home paths do not supply names. Private Go and FirstSpirit module names remain hidden.

Tools in home directories need local evidence of a public registry or an entry on the bundled list of public packages with security advisories. Only npm and Cargo have supported registry evidence. pipx lacks this evidence. For Cargo, a list entry alone is not enough. The collector names the package only if local evidence clearly shows that the installed version came from crates.io. The search makes no registry requests. With “no names” (`no_names`), keys replace local names. For application packages and tools, only the fixed list from the GitHub Advisory Database counts in this mode. As long as the collector reports a package only by key, the platform cannot match it against security advisories. If a later collector version includes the package in its list, matching may become possible. Verified package versions generally remain visible. See the table for the Go module exception.

With “no names”, a key replaces the name of the outermost Java archive even if its Maven group is listed. The platform cannot match advisories for the product itself. If a JAR combining several libraries is renamed (for example to `app.jar`), the collector may be unable to tell which entry identifies the application. It then reports a gap. Unresolved entries are neither named nor matched against advisories, even for listed groups. It names a recognised library only if its Maven group (`groupId`) exactly matches a list entry. It may therefore send the name of a library you developed yourself. The same applies to in-house packages whose full names appear on the list. A match does not establish where the package came from.

Installed system package names are always sent, including custom builds. `host_label` remains visible in inventory reports and heartbeats. With key-based setup and no explicit server name this is the hostname. A random local key enables comparison across runs. Only an identifier (`collector.key_id`) signals a change of key. The key itself stays local.

User lists, process arguments, environment variables, logs, user data, source URLs, IP addresses, passwords, certificates and secret keys are excluded from reports. Only the described configuration details are included. Local file paths are excluded except for permitted mount points.

### Permissions and residual risk

Setup and removal run as root. A separate check as root without additional Linux capabilities or network access verifies the search service restrictions. If blocked, resolve the cause before activation.

Search (`inventory-discovery`) can bypass ordinary read permissions with `CAP_DAC_READ_SEARCH` and can in principle read any reachable file. It has no network access or `CAP_SYS_PTRACE` and writes results only to `/var/lib/inventory-collector-discovery`. Process protection and isolation of `/run` may restrict visibility. Search and delivery each have low I/O priority and a quota of 50% of one CPU core. Search has 256 MiB and ten minutes. Shared counters limit collection to eight minutes, 1 GiB of metered reads, at most 256 MiB for checksums and 200 containers.

Delivery (`inventory-collector`, 512 MiB, 20 minutes) has no special Linux capabilities or Docker access. It can write state and logs and reach the platform. A faulty or compromised search could hide confidential content in allowed fields such as package names, versions or keys. Delivery limits format, volume and destination but cannot rule out this misuse.

Setup adds `inventory-collector-containers` only if containers are selected and the Docker socket and group are available. Every five minutes this separate service (384 MiB, 60 seconds) queries running containers and, as needed, individual images through `/run/docker.sock`. It uses two fixed types of read request. Socket access can still confer full system privileges. The local list under `/var/lib/inventory-collector-containers` must be at most ten minutes old.

The search reads software only in a verified container root. Unverified mounts or process changes may prevent collection. Containers started during the search can be missed until the next search. Rootless Podman is unsupported. Deselecting containers on Docker servers leaves process and port coverage incomplete.

### When data is transferred

Registration sends a one-time code or setup key and server details to Logic Joe. The platform sees and records the source address at this step. Before the first inventory upload a dry run saves `/etc/inventory-collector/preview.json` for root. With `--yes` or an already active installation, delivery can start without another prompt.

The service runs on demand and daily with a random delay of up to six hours after midnight. Missed daily runs can be caught up. Changes to `/var/lib/dpkg/status`, `/lib/apk/db/installed` or `Packages` or `rpmdb.sqlite` in the RPM locations above can trigger an additional run after 30 to 45 minutes. Changes during a run or a reboot can prevent this extra run. The daily run is the fallback.

Each run makes at most four logical HTTPS requests to the configured platform, plus retries such as those for network failures. Each attempt has a 60-second timeout. Delivery follows no redirects. It checks response status, opens no listening port, accepts no commands and does not update itself.

Changes prompt a CycloneDX inventory with collection status per target to `/v1/snapshots` (up to 16 MiB). Otherwise a heartbeat to `/v1/heartbeats` (up to 16 KiB) usually suffices. The platform can request a full inventory. Inventory reports and heartbeats include collector version, time, sequence and checksums. After successful inventory delivery or heartbeat acknowledgement, the collector sends new measurements for the selected areas in a separate report to `/v1/observations` (up to 1 MiB), without the hostname.

The platform retains process, resource and port measurements for 30 days. After that, only the key, first and last sighting and permitted name remain for each process group and port. This period applies to measurements. Removing the service does not delete data already submitted.

### Verify and remove

`inventory-collector print --pretty` shows the possible full content locally with the available read permissions, without a delivery sequence number. The actual run may send a heartbeat instead. `/var/log/inventory-collector/collector.log` records time, type, size and result of requests, with checksums for inventory and heartbeats. Protect the dry run output like the inventory.

Check each area’s status. A successful read with no matches, unreadable data, incomplete data, truncation, unsupported sources and skipped collection have different meanings. Investigate gaps and reported omissions. An empty inventory does not establish safety.

Before installation, each update and removal, compare the key line with the one in the customer documents Logic Joe sent you separately. Follow the platform’s removal instructions and use the verified script `sudo sh uninstall.sh`. It stops triggers and services and removes the associated programs, configuration, credential, local data, accounts and installed Docker listing service. Foreign entries may stop removal. Check them before rerunning. Remove separately configured SSH access and revoke the server credential on the platform.

## Einrichten und aktualisieren

1. Wählen Sie am Server in der Plattform **Erfassung einrichten**. Legen Sie die Bereiche und die Namenswahl fest. Vergleichen Sie die Schlüsselzeile Zeichen für Zeichen mit der Angabe in der Kundenunterlage, die Ihnen Logic Joe separat übermittelt hat. Halten Sie Befehle mit Einmal-Code aus dem Sitzungsprotokoll und dem Shell-Verlauf heraus.
2. Prüfen Sie vor der Ausführung mit sudo, dass der Befehl für die angebotene Version `SHA256SUMS`, `SHA256SUMS.sig` und `install.sh` in ein leeres Verzeichnis lädt. Prüfen Sie die Signatur mit `ssh-keygen -Y verify`, die SHA-256 der Liste gegen die Vorgabe der Plattform und das Skript gegen die Liste. Bei einer Abweichung abbrechen. Das Skript benötigt `--allowed-signers` und kontrolliert die Downloads für die Installation einschließlich der Dienste.
3. Das Skript installiert die Programme, legt Dienstkonten und Einheiten an und richtet den Versand ein. Es liest den Einmal-Code über `--code-stdin`. Prüfen Sie nach der Suche die für root geschützte Datei `/etc/inventory-collector/preview.json`. Bestätigen Sie den Versand nur bei passender Auswahl. Die Anmeldung hat zu diesem Zeitpunkt bereits stattgefunden.
4. Übertragen Sie den angezeigten Prüfwert, wo die Plattform ihn verlangt. Kontrollieren Sie den Eingang, die Zielzustände und die Zuordnung gefundener Anwendungen. Bei Bedarf können Sie den täglichen Timer und den Änderungsauslöser später mit `sudo systemctl enable --now inventory-collector.timer inventory-collector-changed.path` aktivieren und mit `sudo systemctl start inventory-collector.service` einen Lauf auslösen. Der Änderungstimer wird von der Pfadeinheit gestartet.

Für mehrere Server eines Systems nimmt das Skript anstelle des Codes einen Einrichtungsschlüssel über `--key-stdin` oder `--key-file` an. `--host-label` vermeidet den Hostnamen als Vorgabe. Bei vorhandener Kennung löst das Skript den Schlüssel nicht erneut ein. Prüfen Sie bei abgelaufenen Kennungen zuerst den zugehörigen Server in der Plattform. Schützen Sie die Eingabe, auch in Automatisierungen und Cloud-Metadaten. Widerrufen Sie den Schlüssel nach der Einrichtung.

Verwenden Sie für ein Update den aktuellen Befehl der Plattform ohne neuen Code. Prüfen Sie Signatur, Liste und Dateien erneut. Erhalten Sie die vorhandene Kennung, die lokale Schlüsseldatei und die Installationsvermerke. Prüfen Sie Auswahl, Rechte und Probelauf, insbesondere beim Wechsel von einer älteren Installation. Die alte Containerliste im Tabellenformat genügt nicht. Der neue Listendienst verwendet `containers.v2.json`. Alte Angaben zu Syft starten kein externes Programm.

**Automatische Einrichtung.** Übernehmen Sie Adresse, Version, Prüfsumme von `SHA256SUMS` und geprüfte Schlüsselzeile aus dem Plattformbefehl. Beide Vorlagen prüfen Signatur und Prüfsummen vor `install.sh --yes` (Versand ohne Rückfrage). Für signierte Versionen ab 0.6.0 übergibt `secmon_collect` die Auswahl an `--collect`. `secmon_no_names` setzt bei `true` den Schalter `--no-names`, bei `false` den Schalter `--names`.

- **[Ansible](deploy/ansible/site.example.yml)** erwartet eine Liste (`[]` für den Grundbestand). Bei Updates behält `null` die jeweilige Einstellung. Tragen Sie die öffentliche Schlüsselzeile in `secmon_allowed_signers` ein. Speichern Sie den Einrichtungsschlüssel als `secmon_setup_key` in Ansible Vault. Wenn `sudo` die Ein- oder Ausgabe aufzeichnet, kann der Einrichtungsschlüssel trotz `no_log` im Protokoll stehen. Widerrufen Sie ihn nach dem Ausrollen. Die [Rolle](deploy/ansible/roles/inventory_collector/) prüft auch leere Kennungsdateien (regulär, nur ein Hardlink, Eigentümer `inventory-collector`, Modus `0600`). Fehlt die Datei oder ist sie leer, übergibt die Rolle den Einrichtungsschlüssel über `--key-stdin` mit `no_log` und meldet den Prüfwert unter dem Namen im Ansible-Inventar (`inventory_hostname`). Andernfalls aktualisiert sie ohne Schlüssel. Als Servernamen für die Plattform verwendet `install.sh` bei der Einrichtung den Wert von `secmon_host_label`, sonst den Hostnamen. Bei abgelehnter Kennung erklärt die Rolle die Neueinrichtung. Scheitert Startprüfung A, bleibt der automatische Versand aus. Bei anderen Installationsfehlern prüfen Sie das Dienstprotokoll.
- **[cloud-init](deploy/cloud-init/user-data.example.yaml)** erwartet eine kommagetrennte Liste (leer für den Grundbestand). Die Vorlage übergibt den Schlüssel per `--key-file` aus einer geschützten Datei in `/run` und entfernt sie beim regulären Beenden. Widerrufen Sie den Schlüssel nach dem Ausrollen. Er kann über den Metadatendienst und in `/var/lib/cloud` lesbar bleiben. Der Prüfwert steht in `/var/log/cloud-init-output.log`.

### Konfiguration

Das Skript nimmt `--collect` mit durch Kommas getrennten Bereichen (`--collect ''` für den Grundbestand) und `--names` oder `--no-names` an. In der JSON-Datei steht eine Liste. Dieses Beispiel zeigt nur die beiden Auswahlfelder.

```json
{
  "collect": ["applications", "cms", "runtimes"],
  "no_names": true
}
```

`collect` kennt `applications`, `cms`, `containers`, `runtimes`, `tools`, `programs`, `processes`, `resources` und `ports`. Unbekannte oder doppelte Bereiche sind ungültig. Eine leere Liste ist etwas anderes als das Weglassen des Felds. Die Namenswahl ersetzt keine Abwahl. Die Containerwahl wirkt auch auf die Einrichtung des Listendienstes. Verwenden Sie für Änderungen den Einrichtungsweg und prüfen Sie anschließend die aktiven Einheiten.

| Weitere Felder | Zweck |
| :-- | :-- |
| `platform_url`, `token_file`, `host_label` | HTTPS-Ziel, Datei der Serverkennung und Servername. Standard bei Ersteinrichtung ohne eigene Angabe ist `server` mit Einmal-Code, bei Schlüssel der Hostname. Der Versand liest die geschützte Kennung aus `/etc/inventory-collector/token`. |
| `ca_file` | Optionaler eigener Vertrauensanker für TLS. |
| `applications`, `product_rules` | Feste Anwendungsorte und Regeln für Versionsdateien. Verwenden Sie keine Konfigurationsdateien als Versionsquelle. |
| `discovery_off` | Stoppt die automatische Anwendungssuche. Ausdrücklich eingetragene Anwendungen bleiben bei gewähltem Bereich möglich. |
| `discovery_cms_off`, `cms_content_dirs` | Die Sperre schaltet die CMS-Suche ab. Gewählte Anwendungspakete aus Composer können weiterhin CMS erkennen lassen. Zusätzliche Inhaltsorte außerhalb einer Anwendung nur gezielt freigeben. |
| `discovery_exclude`, `discovery_include`, `discovery_no_labels` | Verzeichnisse von der Anwendungssuche ausnehmen, persönliche Verzeichnisse gezielt einbeziehen oder Verzeichnisnamen als Anwendungsnamen unterdrücken. Diese Einstellungen ersetzen `no_names` nicht. |
| `state_file`, `log_file`, `max_body_bytes` | Zustand, Protokoll und Größenlimit. Die Dienste begrenzen den Schreibzugriff unabhängig von diesen Einstellungen. |

### Betrieb und Fehler

Der Versand liest lokale Daten und das geprüfte Ergebnis der vorgeschalteten Suche. Bei Änderungen kann die Suche einmal innerhalb ihres Budgets neu beginnen. Ein über 15 Minuten altes Suchergebnis reicht nicht aus. Bei fehlender Suche können direkt lesbare Serverdaten mit einer Lücke gemeldet werden. Eine gesperrte Einrichtung nicht durch einen ungeschützten Suchlauf umgehen. Prüfen Sie `systemctl status inventory-collector-discover-check.service inventory-collector-discover.service inventory-collector.service` und bei Docker den getrennten Listendienst.

Der Versand verwendet TLS mit Zertifikatsprüfung ohne Proxy aus der Umgebung. Die Einrichtung bindet die aufgelösten Plattformadressen über eine eigene Hosts-Datei in den Dienst ein. Prüfen Sie diese Bindung bei Adressänderungen. Die Antwort steuert über den Statuscode Annahme, Wiederholung oder erneuten Vollversand. Je Versuch gelten 60 Sekunden. Der Zähler liegt mit dem letzten Stand unter `/var/lib/inventory-collector/state.json`.

Im JSON für Bestand und Lebenszeichen (Schema `2`) stehen `collector`, `collected_at`, `sequence`, `host_label`, `content_sha256` und `host_state_sha256`. Der Vollbestand enthält `targets`, `bom` (CycloneDX 1.6) und `host_state`. Ein Wechsel der Auswahl, ein Neustart oder eine andere Prüfzahl können einen neuen Vollbestand auslösen. Messwerte (Schema `1`) haben eigene Zielzustände, Erhebungszeit und Auswahl. Sie tragen keine Serverbezeichnung und keinen lokalen Schlüsselbezeichner. Ein fehlgeschlagener Messwertversand macht eine empfangene Bestandsmeldung nicht rückgängig.

### Lesender SSH-Lauf und Auszug

Für einen Auszug `inventory-collector print` mit geprüfter Konfiguration und beschränkten Leserechten ausführen, Ausgabe vor der Weitergabe kontrollieren und nur über den vereinbarten Weg übermitteln. Für den eingeschränkten SSH-Abruf das gesonderte Konto `inventory-read` ohne Administratorrechte und ohne Versandkennung verwenden. Begrenzen Sie den Schlüssel auf die vorgesehene Quelle und den festen Befehl. Die Vorlagen `deploy/ssh/authorized_keys.example` und `deploy/ssh/sshd_config.d-inventory-read.conf` sperren Terminal, Weiterleitungen und freie Befehle. Passen Sie die Platzhalter vor dem Einsatz an, prüfen Sie mit `sshd -t` und testen Sie die Sperren. Ohne die lokale Suche und ihren Messwertbestand bleiben Lücken.

## Entfernen

Verwenden Sie vorrangig das verifizierte `uninstall.sh` der Installation. Bei einer Unterbrechung prüfen Sie die genannte Abweichung und rufen dasselbe geprüfte Skript erneut auf. Lassen Sie `/etc/inventory-collector/.installation` bis zum Abschluss intakt. Falls Sie von Hand entfernen müssen, gleichen Sie Eigentümer, Kennungen und jede Datei mit den Installationsvermerken und `deploy/install/uninstall.sh` ab.

1. Zuerst `inventory-collector-changed.path` und `inventory-collector.timer` deaktivieren und stoppen, dann `inventory-collector-changed.timer` stoppen. Den eingerichteten `inventory-collector-containers.timer` ebenfalls deaktivieren und stoppen. Laufende zugehörige Dienste einschließlich Suche und Vorprüfung beenden.
2. Nur eigene Ausgaben unter `/var/lib/inventory-collector-discovery` und `/var/lib/inventory-collector-containers` samt lokalem Vergleichsschlüssel und Liste entfernen. Prüfen Sie vor jedem Schritt auf fremde Dateien, Verweise und Einhängungen. Bei Unklarheit abbrechen.
3. Die zugehörigen Einheiten und Netzvorgaben in `/etc/systemd/system`, die sysusers-Datei und Timerstempel entfernen, dann `systemctl daemon-reload`. Installierte Programme in `/usr/local/bin`, Hilfsdateien in `/usr/local/lib/inventory-collector` und die zugehörigen Lizenzdateien entfernen.
4. Zustand, Protokoll, Probelauf, Serverkennung und Konfiguration nur im Umfang der Installation entfernen. Zuletzt ausschließlich die dafür angelegten Konten und Gruppen nach Abgleich der numerischen Kennungen sowie die Installationsvermerke entfernen. Die Docker-Gruppe bleibt bestehen.
5. Bei eigenem SSH-Zugang die gesondert eingerichteten Schlüssel und Regeln für `inventory-read` entfernen, die SSH-Konfiguration prüfen und neu laden und das nur dafür angelegte Konto entfernen. Sperren Sie die Serverkennung in der Plattform.

## Operator instructions in English

Choose collection areas and name handling on the platform. Compare the release key line character for character with the one in the customer documents Logic Joe sent you separately. The repository, README and public page share a trust boundary. A signature authenticates the files approved by the key holder. It cannot protect against a substituted key if you skip the independent comparison. Never run commands received by email. For releases issued after the key was published, stop if the key line or signature is missing.

Verify `SHA256SUMS.sig` for `SHA256SUMS` with `ssh-keygen -Y verify` and the trusted signer file, check the list digest against the platform and check `install.sh` against the list before running it with sudo. The installer verifies its downloads. Use standard input for a one-time code or `--key-stdin` or `--key-file` for a setup key. Use `--host-label` to choose a server name explicitly. Existing credentials prevent a second key redemption. Revoke the setup key after use. Inspect the dry run and confirm the check value on the platform where requested.

Use `--collect` with comma-separated area names or an empty string for baseline only. `--names` and `--no-names` control disclosure. The JSON example above selects applications, CMS and runtimes. `discovery_off` disables automatic application discovery. Explicit applications remain possible if selected. `discovery_cms_off` disables CMS discovery independently of Composer package collection. Keep the token private. Use the platform’s verified update command without a new code and retain installation records and local keys. Check active services and selection afterwards. An old tab-separated container list cannot establish coverage.

**Automated setup.** Copy the address, version, `SHA256SUMS` digest and verified key line from the platform command. Both templates verify the signature and checksums before running `install.sh --yes` (send without prompting). For signed releases from 0.6.0 onwards, `secmon_collect` supplies the list for `--collect`. Set `secmon_no_names` to `true` for `--no-names` or `false` for `--names`.

- **[Ansible](deploy/ansible/site.example.yml)** takes a list (`[]` for baseline only). On updates, `null` keeps the corresponding setting. Put the key line in `secmon_allowed_signers` and store `secmon_setup_key` in Ansible Vault. If `sudo` records input or output, the setup key may appear in the log despite `no_log`. Revoke it after rollout. The [role](deploy/ansible/roles/inventory_collector/) checks even empty credential files (regular file, one hard link, owner `inventory-collector`, mode `0600`). If the file is missing or empty, the role passes the setup key via `--key-stdin` with `no_log` and reports each server’s check value. The server name defaults to the hostname unless you set `secmon_host_label`. With a non-empty credential file, the role updates without a setup key. If the credential is rejected, the role explains how to repeat setup. If startup check A fails, automatic sending stays off. For other installation failures, check the service log.
- **[cloud-init](deploy/cloud-init/user-data.example.yaml)** takes a comma-separated list (empty for baseline only). The template passes the key via `--key-file` in a protected file under `/run` and removes the file on normal exit. Revoke the key after rollout. It may remain readable through the metadata service and in `/var/lib/cloud`. The check value appears in `/var/log/cloud-init-output.log`.

For SSH, restrict a separate `inventory-read` account to the fixed print command and the authorised source. Disable interactive access, forwarding and password authentication. Use the templates under `deploy/ssh`, run `sshd -t` and check restrictions. Inspect extracts before sharing. Neither route replaces the local service’s measurements.

For manual removal check each file and numeric owner against the installation record and `deploy/install/uninstall.sh`. Disable and stop the change path, daily timer and optional container timer. Stop the pending change timer and associated services. Remove only verified installation outputs, unit files, network settings, sysusers entry and timer stamps. Reload systemd. Remove installed programs, helper files, local keys, state, logs, configuration and credentials, then dedicated accounts, groups and the installation record. Leave unrelated entries and the Docker group intact. Remove separate SSH access and revoke platform credentials.

To compare a build, check the licence first. Check out the exact version, run `scripts/build.sh`, `scripts/verify-build.sh` and `scripts/check-release.sh` and compare the resulting checksum list byte for byte with the one served by the platform. Verify its signature using the key line in the customer documents Logic Joe sent you separately. See the commands below.

## Unterbefehle

| Aufruf | Zweck |
| :-- | :-- |
| `inventory-collector run [--config DATEI]` | erheben und senden; verweigert den Start als `root` |
| `inventory-collector print [--config DATEI] [--pretty]` | Trockenlauf: zeigt, was gesendet würde (ohne Zähler) |
| `inventory-collector check-config [--config DATEI]` | prüft Konfiguration, Rechte und die genannten Dateien, ohne Netz |
| `inventory-collector discover [--dry-run] [--config DATEI]` | sucht die gewählten Bereiche ohne Netzwerkzugriff und legt das Ergebnis außer beim Probelauf in `discovery_dir` ab; läuft als `inventory-collector-discover.service` vor jedem Lauf und bei der Installation |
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
   curl -fsS --proto '=https' -O https://ingest.logic-joe.com/collector/0.6.0/SHA256SUMS
   cmp SHA256SUMS ../dist/SHA256SUMS && echo "Der Dienst liefert genau diesen Bau."
   ```

   Für diese Version zusätzlich die Signatur laden und prüfen, mit der Zeile aus der von Logic Joe separat übermittelten Kundenunterlage in `allowed_signers`:

   ```sh
   curl -fsS --proto '=https' -O https://ingest.logic-joe.com/collector/0.6.0/SHA256SUMS.sig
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
| `curl`, `sha256sum`, `ssh-keygen` (`openssh-client`), systemd | auf dem Server, aus der Distribution; nicht mitgeliefert; nur `install.sh` und der Befehl der Plattform rufen sie auf, das Programm nicht | Lizenzen der Distribution |
| Paketlisten aus der GitHub Advisory Database und der Go Vulnerability Database | lokale Namensprüfung | CC BY 4.0, siehe [NOTICE](NOTICE) |
