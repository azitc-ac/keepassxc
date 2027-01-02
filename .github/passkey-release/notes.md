**Inoffizieller Prototyp. Nur mit einer Testdatenbank benutzen.** Dieser Fork stammt nicht vom KeePassXC-Team. Bitte dort keine Fehler dazu melden.

Auf Basis von KeePassXC {UPSTREAM}. Passkeys aus KeePassXC direkt über Windows 11, ohne Browser-Erweiterung. Auf Wunsch erscheint KeePassXC als virtueller USB-Sicherheitsschlüssel, am PC und in Remotedesktop-Sitzungen.

### Neu in Vorabversion {NUMBER}
{NEWS}

### Neu in Vorabversion 7
- **Passkeys am PC ohne zusätzliche App:** KeePassXC kann sich auch dort als virtueller USB-Sicherheitsschlüssel anmelden. In den Einstellungen wählst du zwischen der App KeePassPasskey und dem Schlüssel.
- **Remotedesktop, ohne etwas in der Sitzung zu installieren:** Steckt der Schlüssel an deinem PC und ist die WebAuthn-Umleitung an, meldest du dich in der Sitzung mit den Passkeys von deinem PC an.
- **App abschalten räumt auf:** Windows bietet ihre Passkeys danach nicht mehr an. Vorher führten sie zu "Something went wrong".

### Neu in Vorabversion 6
- **Gleiche Qt-Version wie das offizielle KeePassXC** (6.11.2 statt 6.8.3). Damit sind auch die Sicherheitskorrekturen in dieser Programmbibliothek enthalten. Künftige Vorabversionen übernehmen die Version automatisch.

### Neu in Vorabversion 5
- **Klare Auskunft statt falscher Frage:** Kennt die Website deinen Passkey schon, sagt KeePassXC das und nennt den Eintrag ("No new passkey will be saved"). Vorher fragte es nach einem neuen Passkey oder kündigte an, den alten zu ersetzen, obwohl danach nichts gespeichert wurde.
- **Anleitung** mit den Schritten für einen Cloud-PC (Windows 365).

### Neu in Vorabversion 4
- **Ein neuer Passkey für dasselbe Konto ersetzt den alten.** Vorher blieb der alte als zweiter Eintrag stehen, und die Anmeldung am PC konnte scheitern. Der alte Passkey bleibt im Verlauf des Eintrags. Wer schon zwei Einträge für dasselbe Konto hat, löscht den, den die Website nicht mehr kennt.

### Neu in Vorabversion 3
- **Remotedesktop:** Anmelden klappt jetzt auch auf Websites, die vorher keinen Benutzernamen abfragen.
- **Setup:** ersetzt ein installiertes KeePassXC 2.8.0 vollständig. Nach Vorabversion 2 fehlten dann Programmdateien.

### Neu in Vorabversion 2: Sicherheitskorrekturen
Bitte Vorabversion 1 und 2 nicht mehr benutzen.
- **KeePassXC fragt selbst nach**, bevor ein Passkey benutzt oder angelegt wird. Vorher konnte jedes Programm unter demselben Windows-Konto über die App KeePassPasskey unbemerkt eine Anmeldung auslösen.
- Die Anbindung an Windows ist nach der Installation **aus** und wird unter Browser-Integration > Erweitert eingeschaltet. Im ZIP ist sie an.
- Virtueller USB-Schlüssel: Die Verbindung gilt nur einmal, stille Abfragen verraten keine Konten mehr, Weitertippen bestätigt nicht, ein Tabwechsel ersetzt keine Kennworteingabe, auch getrennte Sitzungen anderer Benutzer zählen.
- Websites können keine Verweise auf andere Einträge mehr in neue Einträge schreiben. Scheitert das Speichern, wird der neue Passkey zurückgenommen.

**Das bleibt:** Programme unter deinem Konto können bei offener Datenbank die Namen deiner Passkeys sehen, aber keine ohne deine Bestätigung benutzen. Der USB-Treiber erlaubt jedem Benutzer des Rechners, virtuelle USB-Geräte einzustecken. Deshalb nur auf einem Rechner installieren, den du allein benutzt.

### Welche Datei?
- **ZIP:** zum Ausprobieren, läuft aus einem Ordner und lässt ein vorhandenes KeePassXC unverändert.
- **Setup:** installiert KeePassXC und auf Wunsch den USB-Treiber USBip für den virtuellen Sicherheitsschlüssel. **Ersetzt ein installiertes KeePassXC 2.8.0.** Bricht ab, wenn ein älteres installiert ist.
- **Zentral verteiltes KeePassXC (z. B. Intune)** kann die Vorabversion wieder durch das Original ersetzen. Den Rechner vorher davon ausnehmen. Ist es schon passiert, das Setup mit `/repair` starten.

### KeePassXC auf einem Cloud-PC (Windows 365)
Windows leitet Passkey-Anfragen dort an dein eigenes Gerät weiter, KeePassXC im Cloud-PC bekommt sie dann nicht. Das schaltet die Richtlinie [„Do not allow WebAuthn redirection“](https://learn.microsoft.com/en-us/azure/virtual-desktop/redirection-configure-webauthn) auf dem Cloud-PC ab, danach neu verbinden (laut Microsoft neu starten). **Folge:** Passkeys, Windows Hello und Sicherheitsschlüssel deines eigenen Geräts gehen dann im Cloud-PC nicht mehr. Vorher einen zweiten Anmeldeweg sicherstellen.

Zuerst `ANLEITUNG.txt` lesen.

### Wichtig
- Die Dateien sind **noch nicht signiert**, Windows SmartScreen kann warnen. Prüfsummen stehen in `SHA256SUMS.txt`.
- Während der Treiberinstallation werden USB-Geräte kurz getrennt. Nicht gleichzeitig auf USB-Laufwerke kopieren. Danach neu starten.

### Geprüft
Vorabversion {NUMBER}: {TESTED}

Vorabversion 7: Virtueller Sicherheitsschlüssel am PC mit Edge, mit und ohne installierte App KeePassPasskey: anlegen und anmelden. Remotedesktop (mstsc) mit Firefox: mit dem Schlüssel am PC über die WebAuthn-Umleitung anlegen und anmelden, mit KeePassXC in der Sitzung anmelden. Umschalten zwischen App, Schlüssel und „Off“, danach Anmeldung über die App. Setup über Vorabversion 6. Alles auf einer lokalen Testseite, Windows 11 in virtuellen Maschinen.

Vorabversion 6: Passkey ersetzen, Website kennt den Passkey schon und anmelden: am PC mit Edge und in einer Remotesitzung (mstsc) mit Firefox, auf einer lokalen Testseite. Setup über Vorabversion 5.

Vorabversion 5: Website kennt den Passkey schon, Passkey ersetzen und anmelden: am PC mit Edge und in einer Remotesitzung (mstsc) mit Firefox, auf einer lokalen Testseite. Setup über Vorabversion 4.

Vorabversion 4: Ein zweiter Passkey für dasselbe Konto ersetzt den ersten, danach anmelden: am PC mit Edge, in einer Remotesitzung (mstsc) mit Firefox, und am PC mit dem in der Remotesitzung angelegten. Setup über KeePassXC 2.8.0 und Vorabversion 3, Reparieren mit `/repair`.

Vorabversion 3: Microsoft-Anmeldung (Entra ID) mit einem Testkonto, Passkey anlegen und ohne Benutzernamen anmelden, am PC mit Edge und in einer Remotesitzung (mstsc) mit Firefox. Windows 11 in virtuellen Maschinen, webauthn.io in Remotesitzungen (mstsc mit Firefox: anlegen, anmelden mit und ohne Benutzernamen; Windows App mit Chrome: anmelden ohne Benutzernamen). PC ohne Remotedesktop mit Edge: anlegen und anmelden. Setup mit USB-Treiber über KeePassXC 2.8.0, mit eingeschalteter Speicherintegrität, und zurück zum Original.

Nur mit Vorabversion 2: Windows App mit Firefox, mstsc mit Edge, zweiter angemeldeter Benutzer. Nur mit Vorabversion 1: Chrome und Firefox am PC.

Ebenfalls mit Vorabversion 4: auf einem echten Cloud-PC (Windows 365) mit Edge und Firefox über webauthn.io: anlegen, anmelden mit und ohne Benutzernamen. Die WebAuthn-Umleitung war dabei per Richtlinie aus.

**Nicht geprüft:** Azure Virtual Desktop mit eigenen Hostpools, private Microsoft-Konten, echte Hardware, mehrere gleichzeitig aktive Benutzer.

### Lizenzen
KeePassXC: GPL-2/GPL-3, der Quelltext gehört zu diesem Tag. USBip ([usbip-win2](https://github.com/vadimgrn/usbip-win2) 0.9.8.1): BSD-2, siehe `USBip-LICENSE.txt`.

---
**English:** Unofficial prototype, not from the KeePassXC team. Use it with a test database only. A new passkey for the same account replaces the old one. Please stop using versions 1 and 2. Passkeys from KeePassXC directly through Windows 11, or as a virtual USB security key, on your PC and in remote desktop sessions. Not signed yet.
