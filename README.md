# coding-security-guidelines

Centrally managed security guidelines for AI-assisted development.
Aligned with IEC 62443 · EU AI Act · CRA · NIS2 · GDPR.

**New here?** [docs/getting-started.md](docs/getting-started.md) explains in plain language how to give
these rules to your AI assistant: Claude, ChatGPT or Gemini (as a skill package from the
[releases page](https://github.com/H2FSpawn/coding-security-guidelines/releases)) or a coding agent in
your editor (as a submodule, described below).
German version: [docs/erste-schritte.md](docs/erste-schritte.md).

---

## Structure

```text
coding-security-guidelines/
├── security.md                   # Main entry point — always loaded first
├── CLAUDE.md                     # Instructions for working on this repository
├── templates/CLAUDE.md           # Instruction file to copy into projects (Claude Code)
├── templates/AGENTS.md           # Same for agents that read AGENTS.md (Copilot, Codex, …)
├── skill/SKILL.md                # Entry point of the skill package for chat apps and agents
├── scripts/build-skill.sh        # Builds and checks the skill package (ZIP + SHA-256)
├── docs/getting-started.md       # Installation guide for all apps, written for non-specialists
├── docs/erste-schritte.md        # The same guide in German
├── .github/SECURITY.md           # How to report a vulnerability in these guidelines
├── .github/workflows/            # Markdown lint; skill package build and release on version tags
├── .github/ISSUE_TEMPLATE/       # Issue form for improvements, link to private reporting
├── .github/dependabot.yml        # Keeps pinned GitHub Actions up to date
├── LICENSE                       # CC BY 4.0 (text)
├── LICENSE-CODE                  # MIT-0 (code examples)
├── .markdownlint.jsonc           # Shared Markdown lint configuration
└── security-docs/
    ├── python-security.md
    ├── powershell-security.md
    ├── javascript-security.md
    ├── typescript-security.md
    ├── dotnet-security.md
    ├── php-security.md
    ├── html-security.md
    ├── css-security.md
    ├── astro-security.md
    ├── secrets-security.md
    ├── auth-security.md
    ├── api-security.md
    ├── sql-security.md
    ├── logging-security.md
    ├── network-security.md
    ├── infrastructure-security.md
    ├── source-hosting-security.md
    ├── dependency-security.md
    ├── yaml-security.md
    ├── ai-agent-security.md
    ├── llm-app-security.md
    ├── blockchain-security.md
    ├── smart-contract-security.md
    ├── os-image-security.md
    ├── system-hardening-security.md
    ├── home-assistant-security.md
    ├── privacy-gdpr.md
    └── cryptography-security.md
```

`security.md` contains the general rules that apply to every project and every language.
The files under `security-docs/` are topic- and language-specific — Claude Code loads only
the ones relevant to the current task. The full mapping is defined in Section 7 of `security.md`.

---

## How it works

There are two ways to use the guidelines:

- **In software projects** (recommended for coding agents): as a Git submodule plus an instruction
  file that the agent reads in every session. This section and the next describe it.
- **In chat apps and as a skill**: as a skill package built from this repository and published on
  the releases page. See [docs/getting-started.md](docs/getting-started.md).

This repo is embedded into projects as a **Git Submodule** under `.security/`.
Each project has a `CLAUDE.md` in its root that instructs Claude Code to read
`.security/security.md` first, then load additional files based on what is in scope.

Claude Code never loads all files at once — only what the current task requires.
This keeps token usage low and context focused.

---

## Adding to a new project

### 1. Add the submodule

```bash
cd ~/Dev/your-project
git submodule add https://github.com/H2FSpawn/coding-security-guidelines .security
git commit -m "Add security guidelines as submodule"
git push
```

### 2. Add the security block to your project's `CLAUDE.md`

For agents that read `AGENTS.md` instead (GitHub Copilot, Codex and others), use
`templates/AGENTS.md` the same way.

If no `CLAUDE.md` exists yet, create one in the project root:

```bash
cp .security/templates/CLAUDE.md ./CLAUDE.md
```

If a `CLAUDE.md` already exists, add the following block to it:

```markdown
## Security Guidelines

Always read `.security/security.md` before writing any code.

Then load additional files from `.security/security-docs/` based on what is in scope
for the current task — the mapping is defined in Section 7 of `security.md`.

Examples:
- Writing a Python script → load `python-security.md`
- Writing a Python script that queries a database → load `python-security.md` + `sql-security.md`
- Writing a REST API in TypeScript → load `typescript-security.md` + `api-security.md` + `auth-security.md`
- Writing a Docker Compose file → load `yaml-security.md` + `infrastructure-security.md`

Do not load files that are not relevant to the current task.
```

### 3. When cloning a project that already has the submodule

```bash
git clone https://github.com/your-org/your-project
cd your-project
git submodule update --init
```

---

## Updating guidelines in an existing project

When this repo is updated and you want to pull the latest version into a project:

```bash
cd ~/Dev/your-project
git submodule update --remote .security
git commit -m "Update security guidelines"
git push
```

To update all projects at once:

```bash
find ~/Dev -name ".gitmodules" -execdir git submodule update --remote .security \;
```

---

## Updating the guidelines themselves (maintainers and forks)

If you maintain this repository or your own fork, make changes, commit and push as usual:

```bash
cd ~/Dev/coding-security-guidelines
# edit files
git add .
git commit -m "Update python-security: add SSRF rules"
git push
```

Changes are not automatically propagated to existing projects —
run `git submodule update --remote .security` in each project when ready.

### Publishing a skill package

Push a version tag named after the date (`v2026.12.05`, a fourth number for a second release on the
same day). The workflow `.github/workflows/skill-package.yml` builds the package with
`scripts/build-skill.sh`, checks it against the upload rules of the apps, and publishes the ZIP and
its SHA-256 file as a release. The build is reproducible: the same commit and version always give
the same checksum.

Releases are immutable: once published, GitHub locks the files and the tag and signs a release
attestation (`gh release verify-asset`). A faulty release cannot be repaired — publish a new one with
a fourth number instead (`v2026.12.05.1`).

```bash
git tag v2026.12.05 && git push origin v2026.12.05
```

### Learnings from project work

When work in a project reveals a missing, wrong or outdated rule, Claude Code proposes an update at
the end of the task (Section 8 of `security.md`). Never edit a project's `.security/` folder — it is a
submodule. Apply the update in the guidelines repository you maintain (this one or your fork), test
changed examples, lint, commit, push, and update the submodule in your projects. If you use someone
else's repository, contribute instead (see below).

---

## Contributing

- **Security-relevant findings** — guidance that leads to vulnerable code, outdated cryptography,
  examples that only look protective, leaked data: report privately as described in
  [`.github/SECURITY.md`](.github/SECURITY.md).
- **Other improvements** — use the [issue form](https://github.com/H2FSpawn/coding-security-guidelines/issues/new?template=guideline-improvement.yml) or open a pull request. Please test changed examples, run the
  Markdown lint, and name the source (standard, advisory, documentation, test result).
- **Using a fork** — apply your own learnings there and send generally useful ones back as a pull request.

---

## Disclaimer

These guidelines are technical security guidance for software development. They are not legal,
financial or tax advice, do not establish compliance with any regulation on their own, and do not
replace an independent security review or audit.

---

## License

This repository is dual-licensed so that the text can be shared with credit and the code examples
can be copied into any project without conditions.

| Content | License | What it means |
| --- | --- | --- |
| Text, tables and structure of all Markdown files | [CC BY 4.0](LICENSE) | Share and adapt, also commercially — with attribution |
| Code examples and configuration snippets (fenced code blocks) | [MIT-0](LICENSE-CODE) | Copy into your projects without attribution or license notice |

Suggested attribution for the text: *"Based on coding-security-guidelines by H2FSpawn, licensed under
CC BY 4.0"* with a link to this repository.

SPDX: `CC-BY-4.0 AND MIT-0`

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443 · EU AI Act · CRA · NIS2 · GDPR*
