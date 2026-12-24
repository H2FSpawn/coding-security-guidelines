# Erste Schritte

[English version](getting-started.md)

Diese Anleitung erklärt, wie Sie Ihrem KI-Assistenten diese Sicherheitsrichtlinien mitgeben. Sie ist
für alle geschrieben, auch für Menschen, die nicht beruflich Software entwickeln. Für die Chat-Apps
sind keine Programmierkenntnisse nötig.

Die Menünamen der Apps sind hier so angegeben, wie sie in der englischen Oberfläche heißen (geprüft im
Dezember 2026). In der deutschen Oberfläche können sie übersetzt sein; die verlinkten Hilfeseiten der
Anbieter zeigen den aktuellen Stand.

---

## 1. Was das ist und was es bewirkt

KI-Assistenten schreiben Code und Konfigurationen schnell, aber nicht immer sicher. Dieses Repository
ist eine Sammlung von Sicherheitsregeln: keine Passwörter im Code, jede Eingabe prüfen, richtig
verschlüsseln, personenbezogene Daten schützen und vieles mehr. Kennt Ihr Assistent diese Regeln,
hält er sich bei der Arbeit daran und sagt Ihnen, wenn sich etwas nicht sicher umsetzen lässt.

Was es **nicht** leistet: Es macht Ihre Software nicht von sich aus gesetzeskonform, es ist keine
Rechtsberatung, und es ersetzt nicht die Prüfung durch einen Menschen, der sich mit Sicherheit
auskennt.

Die Regeln gelten nur für Code, Konfiguration und Systementwurf. Sie schützen nicht vor versteckten
Anweisungen in E-Mails oder Dokumenten, die Ihr Assistent für Sie liest. Hat Ihr Assistent Zugriff auf
Ihr Postfach oder Ihre Dateien, finden Sie die Einstellungen, die Sie schützen — welchen Zugriff er
bekommt und welche Aktionen er sich von Ihnen bestätigen lassen muss —, in der Dokumentation Ihrer App.

---

## 2. Welcher Weg passt zu Ihnen

| Sie arbeiten mit | Sie nutzen | Abschnitt |
| --- | --- | --- |
| Claude im Browser oder in der Desktop-App | das Skill-Paket | [4](#4-claude-web-und-desktop-app) |
| ChatGPT | das Skill-Paket oder ein Projekt | [5](#5-chatgpt) |
| Gemini im Browser oder in der Mac-App | das Skill-Paket | [6](#6-gemini) |
| Microsoft Copilot | das Skill-Paket | [7](#7-microsoft-copilot) |
| Einem KI-Agenten im Code-Editor (Claude Code, GitHub Copilot, Codex, …) | die Richtlinien im Projekt | [8](#8-code-editoren-und-coding-agenten) |

Ein **Skill** ist ein Ordner mit Anweisungen, den ein KI-Assistent liest, wenn eine Aufgabe ihn
braucht. Claude, ChatGPT, Gemini, Microsoft Copilot und viele Programmierwerkzeuge verstehen dasselbe
Skill-Format. Ein Paket funktioniert deshalb in allen.

### Skill-Paket oder Richtlinien im Projekt?

Für die Arbeit an einem Softwareprojekt sind beide Wege möglich. Sie unterscheiden sich so:

| | Skill-Paket | Richtlinien im Projekt |
| --- | --- | --- |
| Funktioniert in | Chat-Apps und Programmierwerkzeugen | Programmierwerkzeugen, die Projektdateien lesen |
| Wann die Regeln gelesen werden | wenn der Assistent entscheidet, dass die Aufgabe passt | zu Beginn jeder Sitzung |
| Verwendete Version | das hochgeladene Release | ein fester Commit, im Projekt festgehalten |
| Aktualisieren | neues Release herunterladen und den Skill von Hand ersetzen | ein Befehl; eine optionale Prüfung beim Sitzungsstart zeigt neue Versionen |
| Geeignet für | Chats, einzelne Fragen, kleine Skripte | Softwareprojekte, Teams |

Beide Wege enthalten dieselben Regeln. Im Zweifel beginnen Sie mit dem Skill-Paket und wechseln zu den
Richtlinien im Projekt, sobald Sie regelmäßig an einem Projekt arbeiten.

---

## 3. Skill-Paket herunterladen und prüfen

1. Öffnen Sie die [Releases-Seite](https://github.com/H2FSpawn/coding-security-guidelines/releases)
   dieses Repositorys. Ein *Release* ist eine veröffentlichte, nummerierte Version.
2. Laden Sie beim neuesten Release aus der Liste *Assets* zwei Dateien herunter:
   - `coding-security-guidelines-v<Version>.zip` — das Skill-Paket, zum Beispiel
     `coding-security-guidelines-v2026.12.10.zip`
   - `coding-security-guidelines-v<Version>.zip.sha256` — seine Prüfsumme

   Verwenden Sie **nicht** die Einträge *Source code (zip)* oder *Source code (tar.gz)*. GitHub hängt
   sie an jedes Release an; sie enthalten das ganze Repository, und der Skill-Upload lehnt sie ab
   („SKILL.md file must be in the top-level folder“). Das Skill-Paket ist die Datei mit einem „v“ vor
   der Versionsnummer.
3. Prüfen Sie die Prüfsumme. Sie ist ein Fingerabdruck der Datei: Stimmt sie überein, ist die Datei
   genau die veröffentlichte und wurde unterwegs weder verändert noch beschädigt. Öffnen Sie ein
   Terminal im Download-Ordner und führen Sie den Befehl für Ihr System aus:

   ```bash
   # macOS und Linux — gibt "OK" aus, wenn die Datei unverändert ist
   shasum -a 256 -c coding-security-guidelines-*.zip.sha256
   ```

   ```powershell
   # Windows PowerShell — den ausgegebenen Wert mit dem ersten Wort in der .sha256-Datei vergleichen
   Get-FileHash -Algorithm SHA256 .\coding-security-guidelines-v*.zip
   ```

   Weichen die Werte ab, verwenden Sie die Datei nicht und laden Sie sie erneut von der
   Releases-Seite herunter.
4. Optional, wenn Sie die [GitHub CLI](https://cli.github.com/) (`gh`) verwenden: Prüfen Sie, dass die
   Datei wirklich zu diesem Release gehört. Releases nach v2026.12.21 sind unveränderlich — GitHub
   sperrt ihre Dateien und signiert eine Bestätigung (Attestation) dessen, was veröffentlicht wurde:

   ```bash
   # gibt "Verification succeeded!" aus — die Version durch die heruntergeladene ersetzen
   gh release verify-asset v<Version> coding-security-guidelines-v<Version>.zip \
     -R H2FSpawn/coding-security-guidelines
   ```

   Meldet der Befehl einen Fehler, verwenden Sie die Datei nicht.

Laden Sie das Paket nur von der Releases-Seite dieses Repositorys. Kopien von anderen Stellen können
verändert sein.

**Entpacken Sie die Datei nicht** für die Chat-Apps — sie erwarten die ZIP-Datei so, wie sie ist.

---

## 4. Claude (Web und Desktop-App)

In allen Tarifen verfügbar (Stand Dezember 2026). Skills brauchen eingeschaltete Code-Ausführung.

1. Code-Ausführung einschalten: **Settings → Capabilities**, Option „Create and edit files“ (ältere
   Ansicht: „Code execution and file creation“). In Team- und Enterprise-Tarifen muss eventuell
   zuerst ein Owner Skills und Code-Ausführung für die Organisation erlauben.
2. **Customize → Skills** öffnen, auf **+** klicken, dann **Create skill → Upload a skill**.
3. Die ZIP-Datei aus Schritt 3 auswählen.
4. Prüfen, dass der Skill in der Liste eingeschaltet ist.

Quelle: [Using skills in Claude](https://support.claude.com/en/articles/12512180-using-skills-in-claude).

---

## 5. ChatGPT

### Mit Skills (Tarife Business, Enterprise, Edu und Healthcare)

Stand Dezember 2026. Eventuell muss die Administration Ihres Workspace das Hochladen von Skills
erlauben.

1. In der Seitenleiste **Plugins → Plugin Directory** öffnen, dann den Reiter **Skills**.
2. **Add → Upload from your computer** wählen und die ZIP-Datei auswählen.
3. ChatGPT prüft den Skill zuerst. Die meisten Skills sind direkt nach der Prüfung nutzbar; manche
   werden als „Needs Review“ markiert und sind erst nach einer zusätzlichen Prüfung verwendbar.

Quelle: [Skills in ChatGPT](https://help.openai.com/en/articles/20001066-skills-in-chatgpt).

### Ohne Skills (andere Tarife): ein Projekt nutzen

Hat Ihr Tarif keine Skills, erreichen Sie mit einem ChatGPT-Projekt etwas Ähnliches, mit einem
Unterschied: Der Assistent durchsucht die Dateien nach passenden Stellen, statt die richtige Datei
ganz zu lesen. Er kann deshalb gelegentlich eine Regel übersehen.

1. Das Paket auf dem Computer entpacken.
2. In ChatGPT ein Projekt anlegen und `security.md` sowie die Dateien aus `security-docs/` hochladen,
   die zu Ihrer Arbeit passen (die Tabelle in Abschnitt 7 von `security.md` zeigt, welche Datei welches
   Thema abdeckt).
3. Diesen Text in die Projektanweisungen kopieren:

   ```text
   Wende bei jeder Aufgabe mit Code, Skripten, Konfiguration oder Systementwurf die
   Sicherheitsregeln aus den hochgeladenen Dateien an: security.md gilt immer, die anderen Dateien
   je nach Thema (siehe Abschnitt 7 von security.md). Lässt sich eine Regel nicht einhalten, nenne
   sie und den Grund. Nenne die Dateien, die du verwendet hast.
   ```

---

## 6. Gemini

Verfügbar in der Gemini-Web-App (gemini.google.com) und in der Gemini-App für Mac, für Nutzerinnen
und Nutzer ab 18 Jahren (Stand Dezember 2026). In der Smartphone-App ist das Hochladen nicht möglich.

1. In der Seitenleiste **Customize** öffnen (unter **More**, falls nicht sichtbar), dann **Skills**.
2. **Create → Upload** wählen und die ZIP-Datei auswählen.

Quelle: [Create and manage skills for Gemini Apps](https://support.google.com/gemini/answer/17094296).

---

## 7. Microsoft Copilot

Skills brauchen den Tarif Microsoft Copilot (Premium); in Copilot Chat (Basic) gibt es sie nicht
(Stand Dezember 2026). Mit einem Arbeitskonto muss eventuell zuerst die Administration Agenten und
Skills erlauben.

1. In Microsoft Copilot **Home** öffnen.
2. Mit der rechten Maustaste auf **Agents** klicken und **More agents** wählen.
3. Im Menü **Add** den Eintrag **Upload skill** wählen, die ZIP-Datei auswählen, prüfen und speichern.

Quellen: [Create and edit skills in Copilot](https://support.microsoft.com/en-us/microsoft-365-copilot/create-edit-skills-copilot),
[Skills in Copilot Chat](https://learn.microsoft.com/en-us/plugins/build-copilot-chat-skills).

### Mit einem Arbeitskonto: ein Agent mit dem Skill

In Microsoft 365 Copilot können Sie den Skill auch einem Agenten hinzufügen, den Sie mit Agent Builder
erstellen. Laut Microsoft ist dafür keine zusätzliche Microsoft-365-Copilot-Lizenz nötig.

1. Einen neuen Agenten anlegen, **Skip to configure** wählen und den Reiter **Configure** öffnen.
2. **Skills** aufklappen, **Add** wählen und die ZIP-Datei hochladen.

Alle, die den Agenten nutzen dürfen, können seine Dateien sehen. Für diesen öffentlichen Text ist das
unproblematisch; denken Sie daran, bevor Sie demselben Agenten andere Dateien hinzufügen.

Quelle: [Add skills to agents in Agent Builder](https://learn.microsoft.com/en-us/microsoft-365-copilot/extensibility/agent-builder-add-skills).

---

## 8. Code-Editoren und Coding-Agenten

Für Softwareprojekte gibt es zwei Wege. Der erste wird empfohlen: Die Anweisungen werden dann in jeder
Sitzung gelesen, ein Skill dagegen nur, wenn der Assistent entscheidet, dass er zur Aufgabe passt.

### Empfohlen: die Richtlinien im Projekt

Dabei werden die Richtlinien als *Git-Submodule* in Ihr Projekt eingebunden — ein Verweis auf dieses
Repository, der im Ordner `.security/` liegt und sich mit einem Befehl aktualisieren lässt. Dazu kommt
eine kurze Anweisungsdatei, die dem Assistenten sagt, dass er die Richtlinien lesen soll:

- `CLAUDE.md` für Claude Code — Vorlage `templates/CLAUDE.md` kopieren
- `AGENTS.md` für GitHub Copilot, Codex und andere Agenten, die diese Datei lesen — Vorlage
  `templates/AGENTS.md` kopieren

Die Befehle stehen im [README](../README.md#adding-to-a-new-project) (auf Englisch).

### GitHub Copilot

Welche Anweisungsdatei GitHub Copilot liest, hängt davon ab, wo Sie es nutzen (Stand Dezember 2026):

- Der Cloud-Agent, Copilot CLI und Code Review auf GitHub.com lesen `AGENTS.md`.
- Copilot Chat in VS Code, Visual Studio, JetBrains-IDEs, Xcode und auf GitHub.com liest
  `.github/copilot-instructions.md`. Kopieren Sie den Inhalt von `templates/AGENTS.md` zusätzlich in
  diese Datei, damit auch der Chat den Richtlinien folgt.
- Skills funktionieren in VS Code, Copilot CLI und im Cloud-Agenten — siehe die Tabelle unten.

Quelle: [Support for different types of custom instructions](https://docs.github.com/en/copilot/reference/custom-instructions-support).

### Alternative: der Skill-Ordner

Das Paket entpacken und den Ordner `coding-security-guidelines` (Namen beibehalten) in den
Skill-Ordner Ihres Werkzeugs legen. Ein Ordner im Projekt gilt für dieses Projekt, ein Ordner in Ihrem
Benutzerverzeichnis für alle Ihre Projekte.

| Werkzeug | Im Projekt | Für alle Ihre Projekte |
| --- | --- | --- |
| Claude Code | `.claude/skills/` | `~/.claude/skills/` |
| GitHub Copilot (VS Code, CLI, Cloud-Agent) | `.github/skills/` | `~/.copilot/skills/` |
| Codex und andere Werkzeuge nach dem offenen Standard | `.agents/skills/` | `~/.agents/skills/` |

Quellen: [Claude Code skills](https://code.claude.com/docs/en/skills),
[Agent Skills in VS Code](https://code.visualstudio.com/docs/agent-customization/agent-skills),
[Adding skills for GitHub Copilot](https://docs.github.com/en/copilot/how-tos/copilot-on-github/customize-copilot/customize-cloud-agent/add-skills).

---

## 9. Prüfen, ob es wirkt

Bitten Sie Ihren Assistenten um etwas Kleines, zum Beispiel: *„Schreib ein Python-Skript, das einen
Benutzernamen von der Kommandozeile liest und ihn in einer Datenbank sucht.“* Am Ende der Antwort
sollte eine Zeile stehen, die die verwendeten Richtliniendateien nennt, und der Code sollte zum
Beispiel Parameter verwenden, statt den Benutzernamen direkt in die Datenbankabfrage einzufügen.

Scheint der Assistent die Richtlinien nicht zu nutzen, sprechen Sie sie direkt an: *„Nutze den Skill
coding-security-guidelines.“*

---

## 10. Was Sie fragen können

Die Richtlinien wirken im Hintergrund, während der Assistent Code schreibt. Sie können sie auch direkt
ansprechen. Einige Beispiele:

| Sie fragen | Was Sie bekommen sollten |
| --- | --- |
| *„Prüf dieses Skript auf Sicherheitsprobleme, bevor ich es ausführe.“* | eine Liste der Probleme nach Schwere, jeweils mit Lösung |
| *„Meine Website soll ein Kontaktformular bekommen, das die Nachrichten speichert. Schreib es.“* | Eingabeprüfung, Schutz vor Injection und einen Hinweis, welche personenbezogenen Daten es wie lange speichert |
| *„Wie speichere ich die Passwörter meiner Nutzer?“* | ein aktuelles Verfahren zum Passwort-Hashing und warum einfache Hashes nicht reichen |
| *„Darf ich unsere Kundenliste zur Auswertung an einen KI-Dienst schicken?“* | die Datenschutzfragen, die vorher zu klären sind, und wie Sie weniger Daten senden |
| *„Prüf mein Dockerfile anhand der Richtlinien.“* | Befunde mit der Regel, aus der sie stammen |
| *„Ich will dieses Paket in mein Projekt aufnehmen. Was sollte ich prüfen?“* | die Prüfungen aus den Abhängigkeitsregeln: Herausgeber, Alter, bekannte Schwachstellen |

Fügen Sie nur Code und Konfiguration ein, die keine Passwörter, Schlüssel oder personenbezogenen Daten
enthalten (Abschnitt 13).

---

## 11. Auf dem neuesten Stand bleiben

Die Richtlinien ändern sich, wenn neue Risiken oder bessere Vorgehensweisen bekannt werden. Um über
neue Versionen informiert zu werden, klicken Sie oben in diesem Repository auf GitHub auf
**Watch → Custom → Releases** (dafür ist ein kostenloses GitHub-Konto nötig). Bei einer neuen Version
das Paket erneut herunterladen und prüfen (Abschnitt 3) und den alten Skill in Ihrer App ersetzen.

Nutzen Sie die Richtlinien im Projekt, kann die Anweisungsdatei aus `templates/` zu Beginn einer
Sitzung prüfen, ob es neue Versionen gibt, und Sie fragen, bevor sie aktualisiert. Das
[README](../README.md#getting-notified-about-new-versions) (auf Englisch) erklärt, wie Sie das ein- und
ausschalten und wie Sie auch ohne KI-Assistenten benachrichtigt werden.

---

## 12. Die Richtlinien verbessern

Bemerkt der Assistent, dass eine Regel fehlt, falsch oder veraltet ist, bietet er Ihnen einen Entwurf
für eine Verbesserung an. Er kann ihn nicht selbst absenden — Sie entscheiden.

- **Normale Verbesserungen:** das
  [Issue-Formular](https://github.com/H2FSpawn/coding-security-guidelines/issues/new?template=guideline-improvement.yml)
  öffnen und den Entwurf einfügen. Das Formular ist auf Englisch; Beiträge auf Deutsch sind willkommen.
- **Sicherheitsrelevante Funde** (eine Regel, die zu verwundbarem Code führt, veraltete
  Verschlüsselung, offengelegte Daten): vertraulich melden, wie in [SECURITY.md](../.github/SECURITY.md)
  beschrieben, nicht als Issue.

Issues sind öffentlich. Entfernen Sie vor dem Absenden alles, was anderen etwas über Ihre Umgebung
verrät: Namen von Firmen, Kunden oder Produkten, Servernamen, IP-Adressen, Versionen, Kontonamen und
jede Schwachstelle, die noch nicht behoben ist.

---

## 13. Ihre Daten

Das Skill-Paket enthält nur den öffentlichen Richtlinientext. Wenn Sie es hochladen, geben Sie nichts
über sich preis. Was Sie in die Chat-App eingeben, verarbeitet der jeweilige Anbieter nach seinen
Bedingungen. Fügen Sie keine Passwörter, Schlüssel, personenbezogenen Daten anderer oder vertraulichen
Inhalte in einen Chat ein — ob mit oder ohne diese Richtlinien.

---

## 14. Begriffe in dieser Anleitung

| Begriff | Bedeutung |
| --- | --- |
| Repository (Repo) | Ein Projektordner auf GitHub mit seiner vollständigen Geschichte |
| Release | Eine veröffentlichte, nummerierte Version mit Dateien zum Herunterladen |
| Skill | Ein Ordner mit Anweisungen, den ein KI-Assistent lädt, wenn eine Aufgabe ihn braucht |
| ZIP | Eine einzelne Datei, die einen ganzen Ordner gepackt enthält |
| Prüfsumme (SHA-256) | Ein Fingerabdruck einer Datei; er ändert sich, sobald sich ein einziges Byte ändert |
| Attestation | Eine von GitHub signierte Bestätigung, welche Dateien ein Release enthält |
| Submodule | Ein Verweis von einem Git-Repository auf ein anderes, abgelegt in einem Ordner |
| Issue | Ein öffentliches Ticket auf GitHub für Fragen und Vorschläge |
