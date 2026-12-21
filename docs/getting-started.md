# Getting started

[Deutsche Fassung](erste-schritte.md)

This guide explains how to give your AI assistant these security guidelines. It is written for
everyone, including people who do not develop software for a living. No programming knowledge is
needed for the chat apps.

---

## 1. What this is and what it does

AI assistants write code and configuration quickly, but they do not always write it securely. This
repository is a set of security rules: no passwords in code, check all input, encrypt correctly,
protect personal data, and many more. When your assistant knows these rules, it follows them while it
works and tells you when something cannot be done securely.

What it does **not** do: it does not make your software compliant with any law by itself, it is not
legal advice, and it does not replace a review by a person who understands security.

---

## 2. Which way fits you

| You work with | Use | Section |
| --- | --- | --- |
| Claude in the browser or the desktop app | the skill package | [4](#4-claude-web-and-desktop-app) |
| ChatGPT | the skill package, or a project | [5](#5-chatgpt) |
| Gemini in the browser or the Mac app | the skill package | [6](#6-gemini) |
| An AI agent in your code editor (Claude Code, GitHub Copilot in VS Code, Codex, …) | the guidelines in your project | [7](#7-code-editors-and-coding-agents) |

A **skill** is a folder of instructions that an AI assistant reads when a task needs it. Claude,
ChatGPT, Gemini and many coding tools understand the same skill format, so one package works in all
of them.

---

## 3. Download the skill package and check it

1. Open the [releases page](https://github.com/H2FSpawn/coding-security-guidelines/releases) of this
   repository. A *release* is a published, numbered version.
2. Under the newest release, in the list *Assets*, download two files:
   - `coding-security-guidelines-v<version>.zip` — the skill package, for example
     `coding-security-guidelines-v2026.12.10.zip`
   - `coding-security-guidelines-v<version>.zip.sha256` — its checksum

   Do **not** use the entries *Source code (zip)* or *Source code (tar.gz)*. GitHub adds them to every
   release; they contain the whole repository, and the skill upload rejects them ("SKILL.md file must
   be in the top-level folder"). The skill package is the file whose name contains a "v" before the
   version.
3. Check the checksum. A checksum is a fingerprint of the file: if it matches, the file is exactly the
   one that was published and was not changed or damaged on the way. Open a terminal in the download
   folder and run the command for your system:

   ```bash
   # macOS and Linux — prints "OK" when the file is unchanged
   shasum -a 256 -c coding-security-guidelines-*.zip.sha256
   ```

   ```powershell
   # Windows PowerShell — compare the printed value with the first word in the .sha256 file
   Get-FileHash -Algorithm SHA256 .\coding-security-guidelines-v*.zip
   ```

   If the values differ, do not use the file and download it again from the releases page.
4. Optional, if you use the [GitHub CLI](https://cli.github.com/) (`gh`): check that the file really
   belongs to this release. Releases published after v2026.12.21 are immutable — GitHub locks their
   files and signs a confirmation (attestation) of what was published:

   ```bash
   # prints "Verification succeeded!" — replace the version with the one you downloaded
   gh release verify-asset v<version> coding-security-guidelines-v<version>.zip \
     -R H2FSpawn/coding-security-guidelines
   ```

   If the command reports an error, do not use the file.

Download the package only from the releases page of this repository. Copies from other places may
have been changed.

**Do not unzip the file** for the chat apps — they expect the ZIP as it is.

---

## 4. Claude (web and desktop app)

Available on all plans (checked December 2026). Skills need code execution to be switched on.

1. Switch on code execution: **Settings → Capabilities**, option "Create and edit files" (older
   layout: "Code execution and file creation"). In Team and Enterprise plans an owner may have to
   allow skills and code execution for the organization first.
2. Open **Customize → Skills**, click **+**, then **Create skill → Upload a skill**.
3. Choose the ZIP file from step 3.
4. Make sure the skill is switched on in the list.

Source: [Using skills in Claude](https://support.claude.com/en/articles/12512180-using-skills-in-claude).

---

## 5. ChatGPT

### With skills (Business, Enterprise, Edu and Healthcare plans)

Checked December 2026. Your workspace admin may have to allow skill uploads.

1. In the sidebar open **Plugins → Plugin Directory**, then the **Skills** tab.
2. Click **Add → Upload from your computer** and choose the ZIP file.
3. ChatGPT scans the skill first. Most skills are ready right after the scan; some are marked
   "Needs Review" and can only be used after an extra review.

Source: [Skills in ChatGPT](https://help.openai.com/en/articles/20001066-skills-in-chatgpt).

### Without skills (other plans): use a project

If your plan has no skills, a ChatGPT project gives a similar result, with one difference: the
assistant searches the files for matching passages instead of reading the right file in full, so it
may miss a rule now and then.

1. Unzip the package on your computer.
2. Create a project in ChatGPT and upload `security.md` and the files from `security-docs/` that fit
   your work (the table in Section 7 of `security.md` shows which file covers which topic).
3. Copy this text into the project instructions:

   ```text
   For every task that involves code, scripts, configuration or system design, apply the security
   rules in the uploaded files: security.md applies always, the other files by topic (see Section 7
   of security.md). If a rule cannot be met, say which one and why. Name the files you used.
   ```

---

## 6. Gemini

Available in the Gemini web app (gemini.google.com) and the Gemini app for Mac, for users aged 18
and over (checked December 2026). Uploading is not possible in the mobile app.

1. In the sidebar open **Customize** (under **More** if you do not see it), then **Skills**.
2. Click **Create → Upload** and choose the ZIP file.

Source: [Create and manage skills for Gemini Apps](https://support.google.com/gemini/answer/17094296).

---

## 7. Code editors and coding agents

For software projects there are two ways. The first one is recommended, because the instructions are
read in every session, while a skill is only used when the assistant decides it fits the task.

### Recommended: the guidelines inside your project

This adds the guidelines to your project as a *Git submodule* — a reference to this repository that
stays in a folder `.security/` and can be updated with one command. Then you add a short instruction
file that tells the assistant to read them:

- `CLAUDE.md` for Claude Code — copy `templates/CLAUDE.md`
- `AGENTS.md` for GitHub Copilot, Codex and other agents that read it — copy `templates/AGENTS.md`

The commands are in the [README](../README.md#adding-to-a-new-project).

### Alternative: the skill folder

Unzip the package and put the folder `coding-security-guidelines` (keep this name) into the skills
folder of your tool. A folder inside a project applies to that project; a folder in your home
directory applies to all your projects.

| Tool | In a project | For all your projects |
| --- | --- | --- |
| Claude Code | `.claude/skills/` | `~/.claude/skills/` |
| GitHub Copilot (VS Code, CLI, cloud agent) | `.github/skills/` | `~/.copilot/skills/` |
| Codex and other tools following the open standard | `.agents/skills/` | `~/.agents/skills/` |

Sources: [Claude Code skills](https://code.claude.com/docs/en/skills),
[Agent Skills in VS Code](https://code.visualstudio.com/docs/agent-customization/agent-skills),
[Adding skills for GitHub Copilot](https://docs.github.com/en/copilot/how-tos/copilot-on-github/customize-copilot/customize-cloud-agent/add-skills).

---

## 8. Check that it works

Ask your assistant to write something small, for example: *"Write a Python script that reads a
username from the command line and looks it up in a database."* The answer should end with a line
that names the guideline files it used, and the code should, for example, use parameters instead of
pasting the username into the database query.

If the assistant does not seem to use the guidelines, mention them directly: *"Use the
coding-security-guidelines skill."*

---

## 9. Keep it up to date

The guidelines change when new risks or better practices appear. To hear about new versions, click
**Watch → Custom → Releases** at the top of this repository on GitHub (needs a free GitHub account).
For a new version, download and check the package again (Section 3) and replace the old skill in
your app.

---

## 10. Help improve the guidelines

When the assistant notices that a rule is missing, wrong or outdated, it offers you a draft of an
improvement. It cannot send it itself — you decide.

- **Normal improvements:** open the
  [issue form](https://github.com/H2FSpawn/coding-security-guidelines/issues/new?template=guideline-improvement.yml)
  and paste the draft.
- **Security-relevant findings** (a rule that leads to vulnerable code, outdated cryptography, leaked
  data): report them privately as described in [SECURITY.md](../.github/SECURITY.md), not as an issue.

Issues are public. Before you submit, remove everything that tells others about your environment:
company, customer or product names, server names, IP addresses, versions, account names, and any
weakness that is not fixed yet.

---

## 11. Your data

The skill package contains only the public guideline text. Uploading it shares nothing about you.
What you type into the chat app is handled under that provider's terms. Do not paste passwords,
keys, personal data of others or confidential material into a chat, with or without these guidelines.

---

## 12. Words used in this guide

| Word | Meaning |
| --- | --- |
| Repository (repo) | A project folder on GitHub with its full history |
| Release | A published, numbered version with downloadable files |
| Skill | A folder of instructions an AI assistant loads when a task needs it |
| ZIP | A single file that contains a whole folder, packed |
| Checksum (SHA-256) | A fingerprint of a file; it changes if a single byte of the file changes |
| Attestation | A signed confirmation from GitHub of which files a release contains |
| Submodule | A reference from one Git repository to another, kept in a folder |
| Issue | A public ticket on GitHub for questions and suggestions |
