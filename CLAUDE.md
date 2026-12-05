# CLAUDE.md — working on this repository

This repository **is** the security guidelines. Read `security.md` first, then the files in
`security-docs/` that are relevant to the change (mapping: Section 7 of `security.md`).

The instruction file for **projects that use** these guidelines is `templates/CLAUDE.md` — not this file.

> **Reading this inside a project's `.security/` submodule?** Then this file does not apply: follow the
> project's own `CLAUDE.md`, and do not edit anything under `.security/` — propose changes as described
> in Section 8 of `security.md`.

## Rules for changes

- Keep every file generic and ready for publication: no personal data, internal hostnames or IP
  addresses, employer-specific content, or product endorsements.
- Test every changed code example: syntax, current library versions, and behaviour — including the
  attack cases a rule claims to prevent. A test must fail against the vulnerable variant.
- Verify configuration keys, APIs and package names against the upstream source or documentation;
  apply the dependency checklist (`security-docs/ai-agent-security.md` Section 7) before installing tools.
- Run the Markdown lint with the repository configuration (`.markdownlint.jsonc`) before committing;
  warnings are fixed, not ignored.
- Never create paths that differ only in letter case — `security.md` and `.github/SECURITY.md` must
  stay where they are.
- `skill/SKILL.md` is the entry point of the skill package. When you move or rename `security.md`,
  files in `security-docs/` or sections it refers to, update it, and run
  `scripts/build-skill.sh v2026.01.01 /tmp/skill-check` to check the package.
- Update the "Last reviewed" date in files whose content you reviewed.
- Describe the reason and the source (standard, advisory, documentation, test result) in the commit message.
