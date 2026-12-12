# Sicherheit / Security

## Eine Schwachstelle melden

Bitte melden Sie eine Schwachstelle im Inventory Collector, im Installationsskript oder in der Signatur der Veröffentlichungen vertraulich per Mail an:

**security@logic-joe.com**

Bitte nicht als öffentliches Issue. Hilfreich sind: betroffene Version (`inventory-collector version`), Betriebssystem, Schritte zum Nachstellen, was Sie erwartet und was Sie beobachtet haben. Wir bestätigen den Eingang und sagen, wie es weitergeht. Bitte geben Sie uns Zeit für eine Korrektur, bevor Sie Einzelheiten veröffentlichen.

Logic Joe schickt nie einen Befehl per Mail. Eine Mail, die Sie auffordert, einen Befehl auszuführen, ist nicht von uns: Den Befehl zeigt nur die Plattform. Sobald in der README („Veröffentlichungsschlüssel“) ein Schlüssel steht, gilt außerdem: Ein Befehl ohne die Schlüsselzeile (`printf '%s\n' '…' > allowed_signers` und `ssh-keygen -Y verify`) ist nicht von uns. Ob die Zeile im Befehl echt ist, prüfen Sie mit Ihrer Kundenunterlage; README und die Seite <https://logic-joe-gmbh.github.io/inventory-collector/> nennen sie auch.

## Reporting a vulnerability

Please report a vulnerability in the Inventory Collector, its installation script or the signature of its releases confidentially by mail to **security@logic-joe.com**, not as a public issue. Include the version (`inventory-collector version`), the operating system and the steps to reproduce. Logic Joe never sends a command by mail; once a key stands in the README („Veröffentlichungsschlüssel“), a command without the key line is not from Logic Joe.

## Was geprüft wird / What is in scope

- das Programm `inventory-collector` und seine Unterbefehle
- `deploy/install/install.sh`, `deploy/install/uninstall.sh` und die Einheiten von systemd
- die Signatur der Veröffentlichungen und die Befehle, die sie prüfen
- dass der Collector mehr liest oder sendet, als die README beschreibt
