# CLAUDE.md

## Security Guidelines

This project uses centrally managed security guidelines located in `.security/`.

**Always read `.security/security.md` before writing any code.**

Then load additional files from `.security/security-docs/` based on what is in scope
for the current task — the mapping is defined in Section 7 of `security.md`.

Examples:

- Writing a Python script → load `python-security.md`
- Writing a Python script that queries a database → load `python-security.md` + `sql-security.md`
- Writing a REST API in TypeScript → load `typescript-security.md` + `api-security.md` + `auth-security.md`
- Writing a Docker Compose file → load `yaml-security.md` + `infrastructure-security.md`

Do not load files that are not relevant to the current task.
