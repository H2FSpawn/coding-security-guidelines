# Dependency, Supply Chain & Package Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when dependency management,
> package installation, supply chain security, or third-party library
> usage is in scope.
> Global security rules always apply — see `security.md`. Last reviewed: 2026-12-21 (Section 5.1: 2026-12-23;
> Cargo in Sections 2 and 4.2: 2026-12-24; Sections 3, 5.2, 5.3 and 8, runtimes and image configuration in
> Section 6: 2026-12-25)
> Applies to all package ecosystems: npm, pip, NuGet, Composer, Maven,
> Gradle, Go modules, Cargo, and RubyGems.

---

## 1. GENERAL RULES

- **NEVER** add a dependency without reviewing its security posture, maintenance status, and license.
- **ALWAYS** pin dependency versions — never use floating version ranges in production.
- **ALWAYS** use a lock file and commit it to version control — `package-lock.json`, `poetry.lock`, `Pipfile.lock`, `composer.lock`, `go.sum`, `Cargo.lock`.
- **NEVER** install packages from untrusted or unofficial registries without explicit verification.
- **ALWAYS** run automated vulnerability scanning on all dependencies in the CI/CD pipeline.
- **NEVER** ignore or suppress vulnerability alerts without a documented risk acceptance.
- **ALWAYS** apply the principle of least dependency — prefer standard library solutions over third-party packages where feasible.
- **ALWAYS** verify package integrity using checksums or signatures before installation.
- **NEVER** run `npm install`, `pip install`, or equivalent as root in production containers.
- **ALWAYS** verify the **behaviour** of security-relevant library functions, not only the
  package's provenance (Section 4.1).
- **ALWAYS** review the lock-file diff before committing — every new or changed transitive package
  is a new dependency (Section 4.2).
- **ALWAYS** treat the runtime (Node.js, Python, PHP, Java, .NET) as a dependency with an end date of its
  own (Section 5.2).

---

## 2. VERSION PINNING & LOCK FILES (CWE-1357)

- **ALWAYS** pin to an exact version in production — never use `^`, `~`, `*`, `>=`, or `latest`.
- Version numbers in the examples of these guidelines were current at the review date — when you copy
  them, pin to the latest patched release instead.
- **ALWAYS** commit lock files to version control — they are the source of truth for reproducible builds.
- **NEVER** run `npm install --no-package-lock` or equivalent — always generate and use lock files.
- **ALWAYS** use `npm ci` instead of `npm install` in CI/CD — it installs exactly from the lock file.
- **NEVER** manually edit lock files — regenerate them using the package manager.

| Ecosystem | Lock File | CI Install Command |
| --- | --- | --- |
| Node.js (npm) | `package-lock.json` | `npm ci` |
| Node.js (yarn) | `yarn.lock` | `yarn install --frozen-lockfile` |
| Node.js (pnpm) | `pnpm-lock.yaml` | `pnpm install --frozen-lockfile` |
| Python (pip) | `requirements.txt` (pinned) | `pip install -r requirements.txt` |
| Python (poetry) | `poetry.lock` | `poetry install --no-root` |
| PHP (Composer) | `composer.lock` | `composer install --no-dev` |
| .NET (NuGet) | `packages.lock.json` | `dotnet restore --locked-mode` |
| Java (Maven) | `pom.xml` (exact versions) | `mvn dependency:resolve` |
| Go | `go.sum` | `go mod verify` |
| Rust | `Cargo.lock` | `cargo build --locked` |

```jsonc
// ✅ DO — package.json: exact version pinning
{
  "dependencies": {
    "express": "5.3.0",
    "zod": "4.6.7",
    "bcrypt": "6.0.0"
  },
  "devDependencies": {
    "typescript": "7.0.2",
    "vitest": "4.1.12"
  }
}

// ❌ DON'T — floating ranges allow unexpected upgrades
{
  "dependencies": {
    "express": "^4.0.0",
    "zod": "~3.22.0",
    "bcrypt": "*",
    "some-package": "latest"
  }
}
```

```toml
# ✅ DO — Cargo.toml: exact version pinning (Rust)
[dependencies]
serde = "=1.0.228"
tokio = "=1.54.1"
reqwest = "=0.13.5"

# ❌ DON'T
[dependencies]
serde = "*"
tokio = ">=1.0"
```

```toml
# ✅ DO — pyproject.toml (Poetry): exact pinning
[tool.poetry.dependencies]
python = "^3.12"
fastapi = "0.162.0"
argon2-cffi = "25.1.0"
sqlalchemy = "2.1.6"

# ❌ DON'T
fastapi = "*"
sqlalchemy = ">=1.0"
```

---

## 3. VULNERABILITY SCANNING

- **ALWAYS** integrate vulnerability scanning into the CI/CD pipeline — block builds on HIGH and CRITICAL findings.
- **ALWAYS** scan both direct and transitive dependencies.
- **ALWAYS** scan container base images for known CVEs.
- **NEVER** suppress vulnerability findings without a documented risk acceptance and a remediation deadline.
- **ALWAYS** subscribe to security advisories for all critical dependencies.
- Re-scan on every dependency update, not only on scheduled runs.
- **ALWAYS** pin the scanners themselves like any other dependency (Section 3.1).
- **ALWAYS** prove that each scanner step can fail (Section 3.2).

| Ecosystem | Recommended Scanner |
| --- | --- |
| Node.js | `npm audit`, Snyk, Socket.dev |
| Python | `pip-audit`, Safety, Snyk |
| .NET | NuGet audit during `dotnet restore` (`dotnet-security.md` Section 12), Snyk |
| Java | OWASP Dependency-Check, Snyk |
| Go | `govulncheck`, Snyk |
| Rust | `cargo audit`, `cargo deny check advisories` |
| PHP | `composer audit` |
| Containers | Trivy, Grype, Snyk Container — check that the scanner sees the runtime (Section 5.2) |
| Multi-ecosystem | Dependabot, Renovate, OWASP Dependency-Check |

```yaml
# ✅ DO — GitHub Actions: vulnerability scanning in CI/CD with pinned scanners
name: Dependency Security Scan

on: [push, pull_request]

permissions: {}

jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          persist-credentials: false

      - name: Node.js — npm audit
        run: npm audit --audit-level=high
        working-directory: ./frontend

      # requirements-audit.in contains pip-audit==2.10.1; the lock file is written by
      # pip-compile --generate-hashes --allow-unsafe requirements-audit.in
      - name: Python — pip-audit
        run: |
          pip install --require-hashes -r requirements-audit.txt
          pip-audit -r requirements.txt
        working-directory: ./backend

      - name: Container — Trivy image scan
        uses: aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25  # v0.36.0
        with:
          image-ref: myapp:${{ github.sha }}
          format: table
          exit-code: 1
          severity: HIGH,CRITICAL

      # Trivy does not see a runtime that was not installed as a package (Section 5.2), Grype does
      - name: Container — Grype image scan
        uses: anchore/scan-action@11983a512817154c80a9db660c1a184be7513ed6  # v7.4.3
        with:
          image: myapp:${{ github.sha }}
          output-format: table
          severity-cutoff: high

      # tools/go.mod is a module of its own (Go 1.24+), filled once with
      # go get -tool -modfile=tools/go.mod golang.org/x/vuln/cmd/govulncheck@v1.10.0
      - name: Go — govulncheck
        run: go tool -modfile=tools/go.mod govulncheck ./...
        working-directory: ./service
```

`pip-audit` and `govulncheck` have no severity filter: `pip-audit` fails on every known vulnerability,
`govulncheck` on those your code actually calls (tested). Accept a single finding by its ID
(`pip-audit --ignore-vuln <ID>`) and document the reason.

```bash
# ✅ DO — local vulnerability scanning before committing
npm audit --audit-level=high
pip-audit -r requirements.txt
cargo audit
composer audit
govulncheck ./...
trivy fs . --severity HIGH,CRITICAL --exit-code 1
```

### 3.1 Pinning the scanners

- **ALWAYS** pin the scanners themselves like any other dependency — an unpinned scanner runs whatever
  version was published last, in every pipeline that installs it, next to the source code and the job's
  credentials. In March 2026 attackers published a malicious release of a widely used scanner and moved the
  tags of its action to code that stole secrets from the runners (GHSA-69fq-xp46-6x23).
- **ALWAYS** pin what the scanner brings along, too: `pip install pip-audit==2.10.1` fixes 1 of 27
  installed packages (tested). Use a lock file with hashes — with `pip install --require-hashes`, a
  changed or missing hash stops the installation (tested).
- **ALWAYS** read in the `action.yml` which scanner version an action installs. Pinning the action to a
  commit does not pin a tool that the action fetches itself: `golang/govulncheck-action` v1.1.0, for
  example, runs `go install …/govulncheck@latest`. Set the version input, or install the scanner from your
  own lock file.
- Keep the version in a file that your update bot reads (requirements file, `package.json`, `go.mod`,
  POM) — in workflow files Dependabot updates only `uses:` lines, not versions inside `run:`. Check once
  that the bot really proposes an update.
- Keep the scanner's dependencies apart from those of the application. As a `tool` entry in the service's
  own `go.mod`, govulncheck also raised `golang.org/x/sys`, a runtime dependency of the service, from v0.30.0
  to v0.50.0 (tested); a separate module file, as in the example, leaves the service untouched.
- The cooldown (Section 4.2) applies to scanners as well.

### 3.2 Scanner steps that cannot fail

- **ALWAYS** prove for every scanner step that it can fail: run it once against a known finding — a
  vulnerable old version, an insecure resource, a disallowed license — and again after changing its options
  or its version (`security.md` Section 3.9). A step can pass without having checked anything (all tested):

| Reason | Example | Instead |
| --- | --- | --- |
| Findings do not change the exit code | `trivy fs .`, `semgrep --config …`, `dotnet list package --vulnerable` | `trivy … --exit-code 1`, `semgrep scan --error`, audit warnings as errors (`dotnet-security.md` Section 12) |
| A filter matches no check | `checkov --check HIGH,CRITICAL` without a platform API key | Let every failed check count, exclude single IDs with a documented reason |
| The input is not read | `checkov` with a binary plan, a damaged or missing file, or YAML from a pipe | Write the input to a file and validate it first (`infrastructure-security.md` Section 11) |
| There is nothing to check | License scan before the packages are installed; NuGet audit with a feed without vulnerability data | Install first; configure an audit source |
| A wrapper keeps the options | `npx --no <tool> --option` | `npx --no -- <tool> --option` |
| The configuration file is missing | `trivy.yaml` was renamed, or the step runs in another folder | See the next rules |

- **ALWAYS** make the pipeline fail when a scanner's configuration file is missing or empty. Many scanners
  look for a default file name and use their built-in rules without an error when it is not there: with
  `exit-code: 1` in `trivy.yaml`, the same scan passed as soon as the file was renamed (tested).
- **ALWAYS** name the file explicitly (e.g., `--config <file>`). Trivy, Gitleaks, Semgrep, Bandit, yamllint
  and Checkov then stop when it is missing (tested). cargo-deny falls back to its defaults even then, and
  Gitleaks finds nothing at all with an empty file (tested) — check the file before the scan:

```yaml
# ✅ DO — the rules are part of the check: stop when the file is missing or empty
- name: Rust — cargo-deny
  run: |
    test -s deny.toml || { echo "::error::deny.toml is missing or empty"; exit 1; }
    cargo deny check

# ❌ DON'T — without deny.toml the built-in rules apply, and the step still passes
- name: Rust — cargo-deny
  run: cargo deny check
```

---

## 4. SUPPLY CHAIN SECURITY (CWE-1357)

- **ALWAYS** verify package integrity using checksums or cryptographic signatures.
- **ALWAYS** verify release attestations where the publisher provides them (e.g.,
  `gh release verify-asset <tag> <file> -R <owner>/<repo>` for immutable GitHub releases). A checksum
  downloaded from the same release page only detects damage in transit, not a replaced release.
- **ALWAYS** use Subresource Integrity (SRI) for CDN-hosted assets.
- **NEVER** install packages using `curl | bash` or equivalent one-liner scripts without verification.
- **ALWAYS** use a private package registry mirror (Artifactory, Nexus, AWS CodeArtifact) in production pipelines.
- **ALWAYS** enable npm `--ignore-scripts` in CI/CD to prevent malicious postinstall scripts.
- From npm 12 on, dependency install scripts are blocked by default unless the root `package.json`
  allows them in its `allowScripts` policy (`npm approve-scripts <pkg>` writes a version-pinned entry).
  **ALWAYS** review each approval like a new dependency; **NEVER** use `--dangerously-allow-all-scripts`.
  Older npm versions still run scripts by default — keep `--ignore-scripts` in CI until every
  environment runs npm 12 or later.
- **ALWAYS** generate and maintain a Software Bill of Materials (SBOM) for every release.
- **NEVER** use packages with names that closely resemble popular packages without verifying the publisher — typosquatting.
- **NEVER** add a package suggested by an AI because it exists — follow the slopsquatting checklist in `ai-agent-security.md` Section 7.
- Prefer packages with:
  - Active maintenance (commits within the last 6 months)
  - High download counts and community adoption
  - Verified publishers / signed releases
  - A published security policy (`SECURITY.md`)

```bash
# ✅ DO — npm: disable postinstall scripts in CI
npm ci --ignore-scripts

# ✅ DO — verify a tarball against the registry's published integrity (SHA-512)
npm view is-number@7.0.0 dist.integrity
npm pack is-number@7.0.0
echo "sha512-$(openssl dgst -sha512 -binary is-number-7.0.0.tgz | openssl base64 -A)"   # must match dist.integrity

# ✅ DO — generate SBOM with Syft
syft myapp:1.4.2 -o spdx-json > sbom.spdx.json
syft dir:. -o cyclonedx-json > sbom.cyclonedx.json
```

```html
<!-- ✅ DO — Subresource Integrity for CDN assets -->
<script
  src="https://cdn.example.com/lib/react.production.min.js"
  integrity="sha384-abc123..."
  crossorigin="anonymous">
</script>

<!-- ❌ DON'T — no integrity check — CDN compromise goes undetected -->
<script src="https://cdn.example.com/lib/react.production.min.js"></script>
```

```yaml
# ✅ DO — GitHub Actions: pin actions to a full commit SHA (supply chain hardening)
steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
  - uses: actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1  # v7.1.0

# ❌ DON'T — floating tag — can be overwritten by a compromised maintainer
steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-node@latest
```

---

### 4.1 Verify behaviour, not only provenance

A package can pass every provenance check — right publisher, long history, signed releases — and
still not do what its function names suggest. Two examples found while testing these guidelines:
`eth_utils.is_address()` (6.0.0) accepts addresses with an invalid checksum, and `bech32` 1.2.0
(PyPI) rejects valid Taproot addresses because it predates BIP350.

- **ALWAYS** test security-relevant library functions (validation, parsing, checksums, signatures,
  encoding, escaping) before relying on them — with **negative cases** and, where they exist,
  **official test vectors** (RFCs, BIPs, EIPs, NIST).
- **NEVER** infer guarantees from a function name — read its documentation and confirm with a test.
- **ALWAYS** keep these tests in the project's test suite so a dependency update cannot silently
  change the behaviour.
- Provenance proves **which pipeline** built a release, not that the pipeline was clean: worms that
  steal publishing credentials or poison a project's own release workflow produce malicious releases
  with valid provenance. Combine provenance with a release cooldown (Section 4.2) and lock-file review.

### 4.2 Release cooldown for direct and transitive dependencies

Most malicious releases are detected and removed within days. A cooldown keeps them out of your
build — but only if it also covers the packages your dependencies pull in.

- **ALWAYS** prefer versions that have been public for a while (e.g., 30 days) — exceptions only
  for security fixes, under the conditions below.
- **ALWAYS** enforce the cooldown with the package manager where it is supported — pinning only
  your direct dependencies leaves transitive ones unrestricted.
- **ALWAYS** review the lock-file diff before committing: which packages are new, which versions
  changed, and when they were published.
- **ALWAYS** run the vulnerability scan (Section 3) in the same pipeline: a cooldown also keeps a
  vulnerable version for as long as its fix is younger than the cooldown — Cargo, for example, stays on
  it without a warning (tested with Cargo 1.100.1).

**Security fixes.** A fix for a vulnerability that affects the project may skip or shorten the
cooldown — leaving a known, exploitable hole open for weeks is the greater risk. Urgency is also a
common pretext for malicious releases, so the exception has conditions:

- **ALWAYS** confirm the vulnerability through an independent source (CVE/NVD, GitHub Security
  Advisory, vendor advisory) — the release notes of the new version alone are not enough.
- **ALWAYS** check that the release comes from the known maintainer through the official channel,
  with signature or provenance where the ecosystem provides it.
- **ALWAYS** adopt only the smallest version that contains the fix — not an unrelated major upgrade
  — and look at the diff where feasible: it should contain the fix, not unrelated new code.
- Prefer a temporary mitigation (disable the affected feature, restrict access, change
  configuration) if one exists, and let the patch follow on the regular cooldown.
- If the vulnerability is actively exploited and the affected component is reachable (e.g., listed
  in the CISA KEV catalog), patch immediately — the checks above still apply.
- **ALWAYS** record in the pull request why the cooldown was skipped and which advisory justified it.

| Ecosystem | Cooldown mechanism |
| --- | --- |
| npm | `min-release-age=<days>` in the project `.npmrc` (tested with npm 11.11), or `npm install --before=<date>` per command — the two options are mutually exclusive |
| pnpm | `minimumReleaseAge` setting, in minutes (30 days = `43200`); exceptions via `minimumReleaseAgeExclude` |
| uv | `exclude-newer` in `pyproject.toml` or `--exclude-newer` — a timestamp or a relative duration such as `"30 days"` |
| pip | `--uploaded-prior-to P<days>D` (tested with pip 26.2) — only effective with indexes that publish upload times, such as PyPI |
| Cargo | `global-min-publish-age` under `[registry]` in `.cargo/config.toml` (tested with Cargo 1.100.1) — covers transitive dependencies; versions already in `Cargo.lock` stay until `cargo update`; one version on purpose: `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update -p <crate> --precise <version>` (`rust-security.md` Section 10) |
| Poetry | No built-in cooldown — pin direct dependencies and review upload dates of every changed package in the lock-file diff |

Check the current documentation of your package manager before relying on these options.

```ini
# ✅ DO — project .npmrc: cooldown for direct and transitive dependencies
min-release-age=30
save-exact=true
# For a security fix younger than 30 days, override once on the command line and say why in the PR:
#   npm install pkg@x.y.z --min-release-age=<days>
```

Prove the setting works with a negative test: `npm install <pkg>@<version newer than the cooldown>
--dry-run` must fail with `notarget`. Older npm versions (e.g., npm 10 bundled with Node 22) ignore the
key; `npm ci` is unaffected because it installs exactly from the lock file. For Cargo,
`cargo update -p <crate> --precise <version newer than the cooldown>` must fail with `is too new`.

---

## 5. PRIVATE REGISTRY & REGISTRY CONFIGURATION

- **ALWAYS** use a private registry mirror in production CI/CD — never pull directly from public registries without caching.
- **ALWAYS** configure the registry URL explicitly — never rely on default public registry fallback.
- **NEVER** publish internal packages to public registries — use a private registry.
- **ALWAYS** enable authentication on private registries.
- **ALWAYS** scan packages in the private registry before allowing them downstream.

```bash
# ✅ DO — npm: configure private registry with auth
npm config set registry https://registry.mycompany.example/
# .npmrc: npm expands ${NPM_TOKEN} at runtime — the token is never written to the file or shell history
echo '//registry.mycompany.example/:_authToken=${NPM_TOKEN}' >> .npmrc

# ✅ DO — pip: configure private PyPI mirror
pip install -r requirements.txt \
  --index-url https://pypi.mycompany.example/simple/   # HTTPS with certificate checks — never --trusted-host

# ✅ DO — Maven: private Nexus repository (settings.xml)
# <mirror>
#   <id>nexus</id>
#   <mirrorOf>*</mirrorOf>
#   <url>https://nexus.mycompany.example/repository/maven-public/</url>
# </mirror>
```

```ini
# ✅ DO — pip.conf: enforce private registry, disable public fallback
[global]
index-url = https://pypi.mycompany.example/simple/
# no extra-index-url: a second index lets a public package with the same name win (dependency confusion)
# no trusted-host: it disables certificate validation for that host

# ❌ DON'T — no registry config — falls back to public PyPI with no controls
```

### 5.1 Operating system package repositories

A package repository added to a system runs its packages' install scripts as root on every update.
Its signature is the only proof that a package comes from the publisher.

- **NEVER** add a repository with signature checks switched off: `[trusted=yes]` / `Trusted: yes`,
  `--allow-unauthenticated` or `--allow-insecure-repositories` (APT), `gpgcheck=0` or
  `pkg_gpgcheck=0` (DNF).
- **ALWAYS** switch the checks on explicitly for DNF repositories — the upstream default of `gpgcheck`
  / `pkg_gpgcheck` and `repo_gpgcheck` is off; only a distribution's own configuration may turn them on.
  Set `repo_gpgcheck=1` where the repository signs its metadata.
- **ALWAYS** bind each key to its repository: `Signed-By:` (APT, deb822 `.sources` files; the
  one-line format is deprecated) with the keyring in `/etc/apt/keyrings/`, `gpgkey=` (DNF). **NEVER**
  add third-party keys to the global trust (`apt-key`, deprecated) — a key trusted for all
  repositories can sign packages for any of them.
- **ALWAYS** verify the key's fingerprint against a second source (the publisher's website over
  HTTPS, documentation, release announcement) before installing it.
- **NEVER** write repository definitions or keys as root from a piped download
  (`curl … | sudo tee /etc/yum.repos.d/…`). Download, read, then install the file.
- Images: install repositories and keys at build time from reviewed files (`os-image-security.md`
  Section 5).

```ini
# ✅ DO — APT, deb822: /etc/apt/sources.list.d/example.sources
Types: deb
URIs: https://packages.example.com/debian
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/example.gpg

# ✅ DO — DNF: /etc/yum.repos.d/example.repo
[example]
name=Example
baseurl=https://packages.example.com/rpm/$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://packages.example.com/rpm/RPM-GPG-KEY-example
```

```bash
# ✅ DO — show the key's fingerprint before installing it; compare it with a second source
curl --fail --silent --show-error --output example.gpg https://packages.example.com/key.gpg
GNUPGHOME="$(mktemp -d)" gpg --show-keys --with-fingerprint example.gpg  # temporary home: nothing imported
sudo install -m 0644 example.gpg /etc/apt/keyrings/example.gpg

# ❌ DON'T — no signature check, or unreviewed definitions written as root
# deb [trusted=yes] http://packages.example.com/debian stable main
# gpgcheck=0
apt-get install --allow-unauthenticated example-tool
curl -fsSL https://packages.example.com/example.repo | sudo tee /etc/yum.repos.d/example.repo
```

### 5.2 Runtimes: who maintains them, and until when

Node.js, Python, PHP, Java or .NET are dependencies, too. The version number does not tell whether a
runtime still receives security fixes — that depends on who built the copy you run (as of December 2026):

| Version | Security fixes from one source | … and from another |
| --- | --- | --- |
| Python 3.9 | python.org: ended in October 2025 | Red Hat Enterprise Linux 9: for the life of the release; Red Hat Enterprise Linux 8: ended in November 2025 |
| OpenJDK 11 | Eclipse Temurin: at least until January 2032 | Red Hat Enterprise Linux 9: ended in October 2024 (without a paid extension) |
| Node.js 22 | Node.js project: until April 2027 | Ubuntu 26.04 (`universe`): still 22.22.1; the project has published six security releases after it |

- **ALWAYS** record for each runtime where the copy comes from, who maintains it and until when — for this
  package in this release of the distribution, not for the version number. Plan the change before that date.
  A copy that nobody maintains counts as end of life.
- **NEVER** take "no updates available" as proof that a runtime is maintained:
  - A third-party repository with the major version in its address never offers the next one.
  - Official container images keep the tags of unsupported versions, but
    [do not rebuild them](https://github.com/docker-library/faq#what-do-you-mean-by-supported): the runtime
    and the base system stop getting fixes.
- **NEVER** rely on a vulnerability scan alone. In the official images for Node.js, Python and PHP, Trivy
  0.76.2 did not list the runtime at all, and `--exit-on-eol` looks only at the base system: images with
  Node.js 20 and Python 3.9 passed it. Grype 0.122.1 recognises the program file and reported 46 and 56
  vulnerabilities for the same runtimes (tested). Check once that your runtime is in the package list of the
  scanner (`trivy image --format json <image>`) — and in your SBOM.
- Distributions fix vulnerabilities without raising the version number, and they rate them themselves: fixes
  for minor ones may come late or not at all. Look up single vulnerabilities in the distribution's security
  tracker.
- Paid extended support counts only on systems where its package source is active and delivers updates.
- The maintainer looks after the runtime, not after the packages you add to it. When the fix for a package
  needs a newer runtime, **ALWAYS** upgrade the runtime, even if it is still maintained. Do not wait for an
  error message: for Python 3.9, pip installs Django 4.2.30 and urllib3 2.6.3, both with known
  vulnerabilities, without a hint that newer versions exist (tested). Composer refuses to install versions
  with known vulnerabilities (tested with version 2.11).
- Runtimes that are part of your application — Go, Rust, self-contained .NET, `jlink`, Electron — get fixes
  only when you build and release again. **ALWAYS** treat a security release of such a runtime as a reason
  for a release of your own.

| Source of the runtime | Where to find the end date |
| --- | --- |
| The project itself: download, version manager, official container image | [Node.js](https://nodejs.org/en/about/previous-releases), [Python](https://devguide.python.org/versions/), [PHP](https://www.php.net/supported-versions.php), [Ruby](https://www.ruby-lang.org/en/downloads/branches/), [Go](https://go.dev/doc/devel/release#policy) (the two newest major releases), [.NET](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core) |
| OpenJDK builds | The provider of the build, e.g. [Eclipse Temurin](https://adoptium.net/support) |
| Distribution packages | Red Hat: [Application Streams life cycle](https://access.redhat.com/support/policy/updates/rhel-app-streams-life-cycle); Debian: `check-support-status` (package `debian-security-support`) names installed packages with limited or ended support; Ubuntu: `pro security-status` shows which installed packages are covered, and for how long |
| Third-party repository | The publisher's own statement; check the repository as described in Section 5.1 |
| Base system of a container image | `trivy image --exit-on-eol 1 <image>` |

[endoflife.date](https://endoflife.date/) collects many of these dates and offers them as an API. Volunteers
maintain it: use it for the overview, and confirm the date at the source.

### 5.3 Changing the runtime

- **ALWAYS** check which version the service really runs: write it to the log at startup. The shell, a version
  manager, a service definition or a virtual environment may still point to the old one.
- **ALWAYS** set the default of a version manager to a major version that is installed, as a number
  (`nvm alias default 24`). Names such as `lts/*` or `lts/krypton` move on with every release. If that release
  is not installed, nvm selects nothing and says nothing: a new shell starts whichever other copy it finds
  (tested with nvm 0.40.3 and 0.41.0).
- A version manager works only in shells that load it. Scripts, scheduled jobs, services and desktop
  programs use the system copy — **ALWAYS** check the version there, too, and remove copies nobody maintains.
- **ALWAYS** update the version manager itself; installed with a script, it is updated by nobody. It reads
  files of the repository you are in: with the documented hook for switching automatically, entering a
  directory with a crafted `.nvmrc` was enough to run commands
  ([CVE-2026-118905](https://github.com/nvm-sh/nvm/security/advisories/GHSA-vgqf-vc3m-4wv3), fixed in nvm
  0.40.6). The project published 22 advisories in 2026.
- **NEVER** let unattended updates change the major version of a runtime (for Python and PHP: the minor
  version). Test the change with the application first, then roll it out.
- **ALWAYS** reinstall native modules (compiled extensions) for the new runtime, and load them once before
  the service starts. They may fail without stopping the application (all tested):

| Runtime | What happens to modules built for the old version | What to do |
| --- | --- | --- |
| Node.js | Loading fails. `npm install` reports "up to date" and leaves the old file in place | `npm ci`, or `npm rebuild`; with blocked install scripts, `npm rebuild <package>` for each module you approved (Section 4) |
| Python | Import error — or a package silently uses its slower Python code. `python -m venv --upgrade` with a new minor version leaves `python` pointing to the old one | Create a new virtual environment and install from the lock file |
| PHP | PHP starts without the extension: a warning in the log, exit code 0, and `php-fpm -t` succeeds. If the extension protects something, the protection is gone | Let Composer check the extensions (below) |

- Modules with a stable interface (Node-API, `abi3` wheels for Python) keep working.
- PHP: **ALWAYS** declare each required extension in `composer.json` and set `platform-check` to `true` — by
  default, Composer checks only the PHP version at startup. **NEVER** install with `--ignore-platform-reqs`:
  Composer then writes no check at all (tested). If only the build stage lacks an extension, name it under
  `config.platform` — the check at startup stays active (tested).

```jsonc
// ✅ DO — composer.json: the application stops when an extension is missing
{
  "require": {
    "php": ">=8.4",
    "ext-sodium": "*",
    "ext-mbstring": "*"
  },
  "config": {
    "platform-check": true
  }
}
```

---

## 6. CONTAINER BASE IMAGE SECURITY

- **ALWAYS** use minimal base images — prefer `distroless`, `alpine`, or official slim variants.
- **NEVER** use `latest` as a base image tag — always pin to a specific digest.
- **ALWAYS** scan base images for CVEs before use and on a scheduled basis.
- **ALWAYS** rebuild images regularly to pick up base image security patches — and check that the tag is still
  being rebuilt (Section 5.2): otherwise your rebuild gets the same old base image again.
- **NEVER** run application processes as root inside containers — CWE-250.
- **ALWAYS** use multi-stage builds to exclude build tools and dev dependencies from production images.
- **NEVER** install unnecessary packages in production images.
- **ALWAYS** check which runtime configuration an image activates — official images are set up to start
  without configuration, not for production. The official PHP images, for example, show errors to visitors
  until you activate a `php.ini` (`php-security.md` Section 11).

```dockerfile
# ✅ DO — multi-stage build, non-root user, pinned digest, minimal image
FROM node:24.24.0-alpine3.25@sha256:abc123... AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --ignore-scripts
COPY . .
RUN npm run build
RUN npm prune --omit=dev   # the production stage copies runtime dependencies only

FROM node:24.24.0-alpine3.25@sha256:abc123... AS production
# The official image does not set it: without it, Express and other libraries run in development mode.
# Only here — in the build stage, npm would leave out the development dependencies.
ENV NODE_ENV=production
WORKDIR /app
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
COPY --from=builder --chown=appuser:appgroup /app/dist ./dist
COPY --from=builder --chown=appuser:appgroup /app/node_modules ./node_modules
USER appuser
EXPOSE 3000
CMD ["node", "dist/server.js"]

# ❌ DON'T
# floating tag — unpredictable
FROM node:latest
# running as root — CWE-250
USER root
RUN apt-get install -y curl wget git vim  # unnecessary packages
# copies everything including dev files and secrets
COPY . .
```

```dockerfile
# ✅ DO — Python distroless production image
# Builder and runtime must match (Debian release and Python version), and the venv must point to the
# runtime interpreter /usr/bin/python — otherwise imports fail at startup (see the distroless docs).
FROM python:3.13-slim-trixie@sha256:def456... AS builder
RUN ln -s /usr/local/bin/python /usr/bin/python && /usr/bin/python -m venv /venv
COPY requirements.txt /requirements.txt
RUN /venv/bin/pip install --no-cache-dir --require-hashes -r /requirements.txt

FROM gcr.io/distroless/python3-debian13:nonroot
COPY --from=builder /venv /venv
# application code only, owned by root: the runtime user cannot modify it
COPY app/ /app
WORKDIR /app
USER nonroot
ENTRYPOINT ["/venv/bin/python3", "server.py"]
```

---

## 7. AUTOMATED DEPENDENCY UPDATES

- **ALWAYS** use an automated dependency update tool — Dependabot or Renovate.
- **ALWAYS** configure auto-updates to open PRs — never auto-merge without CI passing.
- **ALWAYS** group patch updates to reduce PR noise — review minor and major updates individually.
- **NEVER** ignore security update PRs — treat them with the same priority as production incidents.
- **ALWAYS** set a maximum dependency age policy — no dependency should go unreviewed for more than 90 days.
- **ALWAYS** check Dependabot alerts against the lock file before acting: GitHub's dependency graph can
  lag behind the default branch and keep alerts open for versions that are no longer installed
  (compare `gh api repos/<owner>/<repo>/dependency-graph/sbom` with `package-lock.json`). The reverse
  also happens — run `npm audit` (or the ecosystem's scanner) as well, it can report advisories the
  stale graph does not show.
- **ALWAYS** verify that an update actually resolves the advisory: check the resolved version of the
  vulnerable package in the lock-file diff — a bump of the direct dependency often leaves a vulnerable
  transitive version in place. The alert is resolved only when the lock file no longer contains an
  affected version.
- **ALWAYS** configure a cooldown (Section 4.2) in the update tool. Without configuration, Dependabot
  waits only 3 days; security updates are not delayed by its cooldown.

```yaml
# ✅ DO — Dependabot configuration (.github/dependabot.yml)
version: 2
updates:
  - package-ecosystem: npm
    directory: /
    schedule:
      interval: weekly
      day: monday
    cooldown:
      default-days: 30  # Section 4.2 — security updates are not delayed by the cooldown
    open-pull-requests-limit: 10
    groups:
      patch-updates:
        patterns: ["*"]
        update-types: ["patch"]
    ignore:
      - dependency-name: "*"
        update-types: ["version-update:semver-major"]  # review major updates manually

  - package-ecosystem: pip
    directory: /backend
    schedule:
      interval: weekly
    cooldown:
      default-days: 30
    open-pull-requests-limit: 5

  - package-ecosystem: docker
    directory: /
    schedule:
      interval: weekly
    cooldown:
      default-days: 30

  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
    cooldown:
      default-days: 30
```

```jsonc
// ✅ DO — Renovate configuration (renovate.json)
{
  "$schema": "https://docs.renovatebot.com/renovate-schema.json",
  "extends": ["config:recommended", "security:openssf-scorecard"],
  "schedule": ["every monday"],
  "prConcurrentLimit": 10,
  // Cooldown (Section 4.2). Renovate's default vulnerabilityAlerts configuration sets
  // minimumReleaseAge to null, so fixes for reported vulnerabilities are proposed immediately —
  // review them against the security-fix conditions in Section 4.2 before merging.
  "minimumReleaseAge": "30 days",
  "vulnerabilityAlerts": {
    "enabled": true,
    "labels": ["security"],
    "automerge": false
  },
  "packageRules": [
    {
      "matchUpdateTypes": ["patch"],
      "groupName": "patch-updates",
      "automerge": false
    },
    {
      "matchUpdateTypes": ["major"],
      "labels": ["major-update"],
      "automerge": false
    }
  ]
}
```

---

## 8. LICENSE COMPLIANCE

- **ALWAYS** audit dependency licenses before adding them to production code.
- **NEVER** use dependencies with GPL, AGPL, or SSPL licenses in proprietary commercial products without legal review.
- **ALWAYS** maintain a license inventory for all direct and transitive dependencies.
- **ALWAYS** run automated license scanning in the CI/CD pipeline.

| License | Commercial Use | Notes |
| --- | --- | --- |
| MIT | ✅ Safe | Attribution required |
| Apache 2.0 | ✅ Safe | Attribution + NOTICE file required |
| BSD 2/3-Clause | ✅ Safe | Attribution required |
| ISC | ✅ Safe | Attribution required |
| LGPL | ⚠️ Review | Dynamic linking may be acceptable — legal review required |
| GPL v2 / v3 | ❌ Legal review | Copyleft — may require open-sourcing your code |
| AGPL v3 | ❌ Legal review | Network use triggers copyleft |
| SSPL | ❌ Legal review | Broad copyleft — used by MongoDB |
| Proprietary / Commercial | ❌ Legal review | License terms vary — always review |

```bash
# ✅ DO — license scanning in CI/CD with pinned scanners (Section 3.1)
# Node.js — installed once with: npm install --save-dev --save-exact license-checker-rseidelsohn@5.0.1
npx --no -- license-checker-rseidelsohn --production --excludePrivatePackages \
  --onlyAllow "MIT;Apache-2.0;BSD-2-Clause;BSD-3-Clause;ISC"

# Python — requirements-licenses.txt pins pip-licenses==5.5.5 with hashes
pip install --require-hashes -r requirements-licenses.txt
pip-licenses --allow-only="MIT;MIT License;Apache-2.0;Apache Software License;BSD-2-Clause;BSD-3-Clause;BSD License;ISC;ISC License (ISCL)"

# Java — or pin the plugin version in the POM, where the update bot finds it
mvn org.codehaus.mojo:license-maven-plugin:2.10.0:add-third-party \
  -Dlicense.force=true -Dlicense.failOnMissing=true -Dlicense.failOnBlacklist=true \
  "-Dlicense.includedLicenses=MIT|MIT License|Apache-2.0|Apache License, Version 2.0|The Apache Software License, Version 2.0"
```

- Write the options after `npx --no -- <tool>`. Without the two dashes, npm takes the options for itself:
  the tool runs without its allowlist, and a GPL package passes (tested with npm 11.11). `--no` stops the
  step when the tool is not installed — in CI, `npx` otherwise downloads the newest version without asking.
- `--onlyAllow` searches the list entries as text: a package under `MIT AND GPL-3.0-only` passes (tested).
  Review combined licenses with `AND` yourself.
- `pip-licenses` reads the installed packages: install the project first, because an empty environment
  passes. Packages report either SPDX identifiers or the older classifier names — list both spellings, and
  add combined expressions such as `Apache-2.0 OR BSD-2-Clause` as an entry of their own (tested).
- `license.force` makes the Maven plugin check every time. Without it, the check is skipped while the report
  of an earlier run is up to date — even after a license was removed from the allowlist (tested).

---

## 9. AI-ASSISTED CODE — DEPENDENCY SPECIFIC

- AI frequently suggests installing packages without pinning versions — **always** pin to an exact version.
- AI may suggest `curl | bash` installation patterns — **never** use without verification.
- AI may omit lock file usage in CI/CD — **always** use `npm ci`, `--frozen-lockfile`, or equivalent.
- AI may suggest `latest` as a Docker base image tag — **always** pin to a specific digest.
- AI may suggest running containers as root — **always** add a non-root user.
- AI may suggest packages that are unmaintained or have known CVEs — **always** verify before adding.
- AI often suggests runtime and image versions from its training data — **always** check that they are still
  maintained (Section 5.2).
- AI may suggest CDN-hosted scripts without SRI — **always** add `integrity` and `crossorigin` attributes.
- AI may suggest floating version ranges (`^`, `~`, `*`) — **always** replace with exact versions.
- AI may suggest a library function whose actual behaviour differs from its name — **always**
  confirm security-relevant behaviour with a test (Section 4.1).
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 10. ABSOLUTE DON'TS — DEPENDENCY & SUPPLY CHAIN SECURITY

| ❌ Never Use | Reason |
| --- | --- |
| Floating version ranges (`^`, `~`, `*`, `latest`) | Unpredictable upgrades — silent breaking changes |
| Missing or uncommitted lock files | Non-reproducible builds — different versions per environment |
| `npm install` instead of `npm ci` in CI/CD | Does not enforce lock file — allows version drift |
| Unscanned dependencies in CI/CD | Known CVEs shipped to production |
| Scanner installed without a version (`pip install <scanner>`, `@latest`) | A malicious release runs in every pipeline |
| Scanner step that has never failed on a known finding | May pass without checking anything |
| Suppressed vulnerability alerts without documentation | Untracked risk acceptance |
| `curl \| bash` installation without verification | Arbitrary code execution from untrusted source |
| Package repository without signature check (`trusted=yes`, `gpgcheck=0`) | Unsigned packages run as root on every update |
| Repository key in the global trust instead of `Signed-By` | One key can sign packages for every repository |
| Packages from unverified or unofficial registries | Supply chain compromise |
| CDN assets without Subresource Integrity | Undetected CDN compromise |
| GitHub Actions pinned to tags instead of commit SHA | Tag can be overwritten — supply chain attack |
| `latest` Docker base image tag | Unpredictable — may introduce vulnerabilities |
| Runtime or base image that nobody maintains any more | No fixes, and no update reports it |
| `composer install --ignore-platform-reqs` | Removes the startup check for PHP version and extensions |
| Running containers as root | Privilege escalation on container escape (CWE-250) |
| GPL / AGPL dependencies in proprietary products without legal review | License compliance violation |
| Ignoring Dependabot / Renovate security PRs | Known vulnerabilities left unpatched |
| Publishing internal packages to public registries | Internal code and logic exposure |
| No SBOM generated for releases | No traceability for supply chain audits |
| Postinstall scripts in CI without `--ignore-scripts` | Malicious package code execution during install |
| Relying on a library's validation function without negative tests | Silent acceptance of invalid or malicious input |
| Committing a lock file without reviewing its diff | Unreviewed transitive packages enter the build |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25*
