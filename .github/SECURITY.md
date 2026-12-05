# Security Policy

This repository contains security guidance and code examples that are copied into other projects.
A wrong recommendation can therefore create vulnerabilities in every project that follows it —
reports are very welcome.

## What to report

Please report privately if you find:

- **Guidance that leads to vulnerable code** — e.g., an example that enables an attack it claims to
  prevent, an insecure default, a missing check, or advice that weakens security in a common setup.
- **Outdated cryptography or protocols** recommended as current.
- **Examples that silently fail open** — code that looks protective but does not protect (for example
  a rate limiter or validation that is never applied).
- **Leaked secrets or personal data** anywhere in the repository or its history.

For typos, broken links, unclear wording, or examples that fail loudly (syntax errors, outdated APIs
without security impact), a regular issue or pull request is fine.

## How to report

Use GitHub's **private vulnerability reporting**: open the repository's **Security** tab and choose
**Report a vulnerability**. Please do not open a public issue for findings in the first list above.

Include, as far as possible:

- the file and section (or line),
- why the guidance is unsafe and in which setup,
- a proof of concept or a reference (CVE, advisory, documentation, standard),
- a suggested correction.

## What happens next

This is a small, volunteer-maintained project. On a best-effort basis:

- receipt is acknowledged within **7 days**,
- the finding is assessed and you are told whether it is accepted,
- accepted findings are fixed in `main`, with a commit message that describes the issue; you are
  credited unless you prefer not to be,
- the fix is coordinated with you before details are made public.

## Supported versions

Only the current state of the `main` branch and the newest skill package on the releases page are
maintained. Projects that include these guidelines as
a Git submodule should update it regularly:

```bash
git submodule update --remote .security
```

Users of the skill package replace it with the newest release.

## Out of scope

- Vulnerabilities in projects that **use** these guidelines — please report those to the respective project.
- Vulnerabilities in third-party tools or libraries mentioned here — please report those upstream.
- Differences of opinion on style or strictness without a concrete security impact — open an issue instead.
