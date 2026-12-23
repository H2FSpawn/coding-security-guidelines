# Secrets, Credentials & Key Management Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when secrets, credentials, API keys,
> tokens, certificates, or key management code is in scope.
> Global security rules always apply — see `security.md`.
> Applies to all languages, all environments, and all supported platforms
> (AWS, Azure, GCP, on-premise).

---

## 1. GENERAL RULES

- **NEVER** hardcode secrets, credentials, API keys, tokens, or passwords in source code — CWE-798, CWE-259.
- **ALWAYS** load secrets at runtime from a secrets manager or environment variable — never from the codebase.
- **NEVER** commit secrets to version control — not even in private repositories.
- **ALWAYS** rotate secrets regularly and immediately after any suspected exposure.
- **NEVER** log secrets, tokens, passwords, or key material — CWE-532.
- **ALWAYS** use a dedicated secrets manager in production (e.g., AWS Secrets Manager, Azure Key Vault, HashiCorp Vault).
- **NEVER** share secrets across environments (Development / Staging / Production).
- **ALWAYS** enforce least privilege on secret access — only the service that needs a secret may read it.
- Run **automated secret scanning** (e.g., Gitleaks, Trufflehog, GitHub Secret Scanning) in the CI/CD pipeline.

---

## 2. HARDCODED SECRETS (CWE-798, CWE-259)

- **NEVER** place any secret directly in source code, config files, or Dockerfiles.
- **NEVER** use placeholder secrets that get replaced manually — automate secret injection.
- **NEVER** store secrets in comments — they are still committed to version control.
- This rule applies to: API keys, database passwords, JWT secrets, OAuth client secrets,
  private keys, certificates, webhook secrets, SMTP passwords, and any other credential.

```python
# ✅ DO — Python: load from environment variable
import os
db_password = os.environ["DB_PASSWORD"]

# ✅ DO — Python: load from AWS Secrets Manager
import boto3, json
client = boto3.client("secretsmanager")
secret = json.loads(client.get_secret_value(SecretId="prod/db")["SecretString"])
db_password = secret["password"]

# ❌ DON'T
db_password = "SuperSecret123!"
api_key = "sk-abc123xyz"  # hardcoded API key
# password = "temp123"    # even in comments — still in git history
```

```javascript
// ✅ DO — Node.js: load from environment variable
const dbPassword = process.env.DB_PASSWORD;

// ✅ DO — Node.js: load from AWS Secrets Manager
import { SecretsManagerClient, GetSecretValueCommand } from "@aws-sdk/client-secrets-manager";
const client = new SecretsManagerClient({ region: "eu-central-1" });
const response = await client.send(new GetSecretValueCommand({ SecretId: "prod/db" }));
const secret = JSON.parse(response.SecretString);

// ❌ DON'T
const dbPassword = "SuperSecret123!";
const apiKey = "sk-abc123xyz";
```

```csharp
// ✅ DO — .NET: load from environment variable
var dbPassword = Environment.GetEnvironmentVariable("DB_PASSWORD");

// ✅ DO — .NET: load from Azure Key Vault
// DefaultAzureCredential probes several sources — fine for development; in production prefer a
// specific credential such as ManagedIdentityCredential.
var client = new SecretClient(new Uri("https://<vault-name>.vault.azure.net/"), new DefaultAzureCredential());
var secret = await client.GetSecretAsync("db-password");
var dbPassword = secret.Value.Value;

// ❌ DON'T
var dbPassword = "SuperSecret123!";
var connectionString = "Server=myserver;Password=SuperSecret123!;";
```

```php
// ✅ DO — PHP: load from environment variable
$dbPassword = getenv('DB_PASSWORD');

// ✅ DO — PHP: load via AWS SDK
$client = new SecretsManagerClient(['region' => 'eu-central-1']);
$result = $client->getSecretValue(['SecretId' => 'prod/db']);
$secret = json_decode($result['SecretString'], true);

// ❌ DON'T
$dbPassword = "SuperSecret123!";
define('API_KEY', 'sk-abc123xyz');
```

---

## 3. VERSION CONTROL & GIT HYGIENE

- **NEVER** commit `.env` files containing real secrets — add them to `.gitignore`.
- **ALWAYS** provide a `.env.example` with placeholder values and no real secrets.
- **NEVER** assume a secret is safe because a repository is private.
- **ALWAYS** treat git history as permanent — even deleted secrets may be recoverable.
- If a secret is accidentally committed: **rotate it immediately**, then remove it from history.
- Use `git filter-repo` or BFG Repo Cleaner to purge secrets from history after rotation.
- **ALWAYS** enable secret scanning on all repositories (GitHub Advanced Security, GitLab Secret Detection).

```bash
# ✅ DO — .gitignore
.env
.env.local
.env.production
*.pem
*.key
secrets/
vault-token

# ✅ DO — .env.example (committed to repo — no real values)
DB_PASSWORD=your-database-password-here
API_KEY=your-api-key-here
JWT_SECRET=your-jwt-secret-here

# ❌ DON'T — .env (never committed)
DB_PASSWORD=SuperSecret123!
API_KEY=sk-abc123xyz
```

```bash
# ✅ DO — scan for secrets before committing (pre-commit hook)
gitleaks git --pre-commit --staged

# ✅ DO — scan full repo history
gitleaks git .

# ✅ DO — remove a secret from git history after rotation
git filter-repo --path secrets.txt --invert-paths
```

---

## 4. SECRETS MANAGERS

- **ALWAYS** use a dedicated secrets manager in staging and production.
- **NEVER** use secrets managers as a key-value config store for non-secret data.
- **ALWAYS** enable versioning on secrets to support rotation without downtime.
- **ALWAYS** restrict secret access using IAM policies / RBAC — least privilege per service.
- **NEVER** grant wildcard access (`*`) to secrets in IAM policies.
- Prefer **Managed Identities / Workload Identity** over static credentials to authenticate to the secrets manager itself.

| Platform | Recommended Secrets Manager |
| --- | --- |
| AWS | AWS Secrets Manager + IAM Roles for Service Accounts |
| Azure | Azure Key Vault + Managed Identity |
| GCP | Google Secret Manager + Workload Identity |
| On-Premise / Multi-Cloud | HashiCorp Vault |
| Kubernetes | External Secrets Operator + Vault / ASM / AKV |

```yaml
# ✅ DO — Kubernetes: External Secrets Operator (pull from AWS Secrets Manager)
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: db-credentials
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: aws-secrets-manager
    kind: ClusterSecretStore
  target:
    name: db-credentials
  data:
    - secretKey: DB_PASSWORD
      remoteRef:
        key: prod/db
        property: password

# ❌ DON'T — Kubernetes: hardcoded secret in manifest
apiVersion: v1
kind: Secret
metadata:
  name: db-credentials
data:
  DB_PASSWORD: U3VwZXJTZWNyZXQxMjMh  # base64 — NOT encryption, still exposed
```

---

## 5. ENVIRONMENT VARIABLES — SAFE USAGE

- **ALWAYS** validate that required environment variables are present at application startup — fail fast if missing.
- **NEVER** give a secret a default value in a settings class or config loader — not even `"CHANGE_ME"`.
  A missing variable must stop the application, not silently start it with a publicly known key.
- **ALWAYS** reject placeholders and weak values at startup: minimum length, known placeholder
  markers (including the exact value from `.env.example`), trivially repetitive values. A
  length check alone accepts `CHANGE_ME_GENERATE_WITH_openssl_rand_hex_64`.
- **ALWAYS** hold secrets in a masking type (e.g., Pydantic `SecretStr`) so `repr()`, debug output
  and serialization do not reveal them, and make sure validation errors do not echo the rejected value.
- **NEVER** put API keys into URLs (path or query) when the provider accepts a header — URLs end up
  in exception messages, proxy logs and browser history (see `logging-security.md` Section 3.1).
- **NEVER** print environment variables to logs or stdout.
- **NEVER** expose environment variables through API endpoints or debug pages.
- **NEVER** pass secrets as command-line arguments — they appear in process listings.
- In containerized environments, inject secrets via the secrets manager or orchestrator — never via `ENV` in Dockerfile.

```python
# ✅ DO — validate required secrets at startup (Python)
import os

REQUIRED_ENV_VARS = ["DB_PASSWORD", "JWT_SECRET", "API_KEY"]

missing = [var for var in REQUIRED_ENV_VARS if not os.environ.get(var)]
if missing:
    # Names only — never print values. See python-security.md 2.1 for typed settings with validation.
    raise RuntimeError(f"Required environment variables are not set: {', '.join(missing)}")
```

```javascript
// ✅ DO — validate required secrets at startup (Node.js)
const REQUIRED_ENV_VARS = ["DB_PASSWORD", "JWT_SECRET", "API_KEY"];

for (const key of REQUIRED_ENV_VARS) {
  if (!process.env[key]) {
    throw new Error(`Required environment variable '${key}' is not set.`);
  }
}
```

```dockerfile
# ✅ DO — Dockerfile: no secrets in ENV, none in the build context
FROM node:22-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
# requires a .dockerignore that excludes .env*, *.pem, *.key and .git
COPY . .
USER node
CMD ["node", "server.js"]
# Secrets are injected at runtime via orchestrator / secrets manager

# ❌ DON'T
ENV DB_PASSWORD=SuperSecret123!
ENV API_KEY=sk-abc123xyz
```

---

## 6. SECRET ROTATION

- **ALWAYS** design applications to support secret rotation without downtime.
- **ALWAYS** use versioned secrets — load the current version, not a pinned version.
- **ALWAYS** rotate secrets immediately after:
  - Any suspected or confirmed exposure
  - An employee with access leaves the organization
  - A dependency or service is decommissioned
- Set **maximum secret lifetimes** and enforce automatic rotation:

| Secret Type | Maximum Lifetime | Rotation Strategy |
| --- | --- | --- |
| Database passwords | 90 days | Automated via Secrets Manager |
| API keys (third-party) | 90 days | Manual + alerting |
| JWT signing secrets | 30 days | Versioned, overlap period |
| OAuth client secrets | 180 days | Manual + alerting |
| TLS certificates | 90 days (Let's Encrypt) | Automated (cert-manager) |
| SSH keys | 365 days | Manual + alerting |
| Service account keys | 90 days | Prefer Managed Identity instead |

```python
# ✅ DO — always fetch the current secret version (AWS Secrets Manager)
secret = client.get_secret_value(
    SecretId="prod/db",
    VersionStage="AWSCURRENT"  # always current — supports rotation
)

# ❌ DON'T — pinning a specific version breaks rotation
secret = client.get_secret_value(
    SecretId="prod/db",
    VersionId="abc123-fixed-version-id"
)
```

---

## 7. CRYPTOGRAPHIC KEY MANAGEMENT (CWE-321, CWE-326, CWE-327)

- **NEVER** generate cryptographic keys with weak algorithms or insufficient key lengths.
- **NEVER** use hardcoded or static cryptographic keys — CWE-321.
- **ALWAYS** use a Hardware Security Module (HSM) or KMS for key storage in production.
- **NEVER** store private keys in source code, databases, or unencrypted files.
- **ALWAYS** use separate keys per environment and per purpose.
- **NEVER** use deprecated algorithms: MD5, SHA-1, DES, 3DES, RC4, ECB mode.
- Algorithm details and post-quantum migration: `cryptography-security.md`.

| Key Type | Minimum Standard | Recommended |
| --- | --- | --- |
| Symmetric encryption | AES-128 | AES-256 |
| Asymmetric (signatures, key exchange) | RSA-3072 (BSI: ≥ 3000) or ECDSA P-256 | ECDSA P-384 / RSA-4096; hybrid ML-KEM for key exchange |
| Hashing (data integrity) | SHA-256 | SHA-256 / SHA-3 |
| Password hashing | Argon2id (bcrypt cost ≥ 12 only for existing systems) | Argon2id |
| JWT signing (symmetric) | HMAC-SHA256 | HMAC-SHA256 / RS256 |
| TLS | TLS 1.2 (minimum) | TLS 1.3 |

```python
# ✅ DO — password hashing with Argon2id (Python)
from argon2 import PasswordHasher
ph = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)
hashed = ph.hash(password)
ph.verify(hashed, provided_password)

# ✅ DO — password hashing with bcrypt (Python)
import bcrypt
hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))
bcrypt.checkpw(provided_password.encode(), hashed)

# ❌ DON'T
import hashlib
hashed = hashlib.md5(password.encode()).hexdigest()   # MD5 — broken
hashed = hashlib.sha1(password.encode()).hexdigest()  # SHA-1 — broken for passwords
hashed = hashlib.sha256(password.encode()).hexdigest() # SHA-256 without salt — rainbow table vulnerable
```

```javascript
// ✅ DO — password hashing with bcrypt (Node.js)
import bcrypt from "bcrypt";
const hashed = await bcrypt.hash(password, 12);
const isValid = await bcrypt.compare(providedPassword, hashed);

// ✅ DO — password hashing with Argon2id (Node.js)
import argon2 from "argon2";
const hashed = await argon2.hash(password, { type: argon2.argon2id });
const isValid = await argon2.verify(hashed, providedPassword);

// ❌ DON'T
import crypto from "crypto";
const hashed = crypto.createHash("md5").update(password).digest("hex");
```

```csharp
// ✅ DO — password hashing with ASP.NET Core Identity or BCrypt.Net-Next (C#)
var hashed = new PasswordHasher<AppUser>().HashPassword(user, password);        // PBKDF2-HMAC-SHA512
var bcryptHash = BCrypt.Net.BCrypt.EnhancedHashPassword(password, workFactor: 12); // fully qualified

// ❌ DON'T
var weak = MD5.HashData(Encoding.UTF8.GetBytes(password)); // MD5 — broken
```

---

## 8. JWT & TOKEN SECURITY

- **NEVER** use the `none` algorithm in JWT — CWE-347.
- **NEVER** store JWT secrets in source code.
- **ALWAYS** validate the `alg` header explicitly — never trust the algorithm claimed by the token.
- **ALWAYS** set short expiry times on access tokens (15 minutes recommended).
- **ALWAYS** use refresh tokens with rotation and revocation support.
- **NEVER** store JWTs in `localStorage` — use `HttpOnly`, `Secure`, `SameSite=Strict` cookies.
- **ALWAYS** validate all claims: `exp`, `iss`, `aud`, `nbf`.

```python
# ✅ DO — Python: explicit algorithm, all claims validated
import jwt
payload = jwt.decode(
    token,
    secret,
    algorithms=["HS256"],  # explicit — never ["*"] or omitted
    options={"require": ["exp", "iss", "aud"]}
)

# ❌ DON'T
payload = jwt.decode(token, options={"verify_signature": False})  # no validation
payload = jwt.decode(token, secret, algorithms=["none"])           # none algorithm
```

```javascript
// ✅ DO — Node.js: explicit algorithm, short expiry
import jwt from "jsonwebtoken";
const token = jwt.sign(
  { sub: userId, iss: "myapp", aud: "myapp-api" },
  process.env.JWT_SECRET,
  { algorithm: "HS256", expiresIn: "15m" }
);

const payload = jwt.verify(token, process.env.JWT_SECRET, {
  algorithms: ["HS256"],
  issuer: "myapp",
  audience: "myapp-api",
});

// ❌ DON'T
const token = jwt.sign({ sub: userId }, "hardcoded-secret");
const payload = jwt.verify(token, process.env.JWT_SECRET); // no algorithm restriction
```

---

## 9. SECRETS IN CI/CD PIPELINES

- **NEVER** hardcode secrets in pipeline configuration files (`.github/workflows`, `.gitlab-ci.yml`, `Jenkinsfile`).
- **ALWAYS** use the CI/CD platform's native secret store (GitHub Actions Secrets, GitLab CI Variables, Jenkins Credentials).
- **NEVER** print secrets in pipeline logs — mask all secret variables.
- **ALWAYS** scope secrets to the minimum required jobs and environments.
- **NEVER** pass secrets as pipeline arguments — use environment injection.
- Rotate CI/CD secrets on the same schedule as application secrets.

```yaml
# ✅ DO — GitHub Actions: secrets from GitHub Secrets store
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - name: Deploy
        env:
          DB_PASSWORD: ${{ secrets.DB_PASSWORD }}
          API_KEY: ${{ secrets.API_KEY }}
        run: ./deploy.sh

# ❌ DON'T
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - name: Deploy
        run: ./deploy.sh --db-password="SuperSecret123!"
```

```yaml
# ✅ DO — GitLab CI: masked and protected variables
variables:
  DB_PASSWORD:
    value: $DB_PASSWORD  # set in GitLab CI/CD Variables — masked + protected

# ❌ DON'T
variables:
  DB_PASSWORD: "SuperSecret123!"
```

---

## 10. DEVELOPER KEYS, GIT CREDENTIALS & COMMIT SIGNING

A developer laptop holds the keys to repositories, servers and cloud accounts. A key stored as a
file can be copied by any malware or compromised tool running as the developer — including an AI
agent that reads the wrong file. Keys on a FIDO2 security key or smart card cannot be copied.

### 10.1 SSH keys

- **ALWAYS** prefer hardware-backed SSH keys (`ed25519-sk`, or `ecdsa-sk` for older keys) on a FIDO2
  security key; require the PIN with `verify-required`. Current OpenSSH, including the version shipped
  with macOS, supports these key types.
- **ALWAYS** register **at least two** security keys (one stored safely as backup) and document how
  to revoke a lost one.
- **ALWAYS** use one key per device and purpose — never copy a private key to another machine.
- **ALWAYS** prefer short-lived SSH **certificates** from an SSH CA over long-lived authorized keys for
  servers and automated access.
- **NEVER** enable `ForwardAgent` globally — a compromised jump host can use the forwarded agent;
  use `ProxyJump` instead.
- File-based keys (where hardware keys are impossible): passphrase-protected, `chmod 600`, never in
  synced folders, never readable by AI agents (`ai-agent-security.md` Section 3).

```bash
# ✅ DO — hardware-backed SSH key, PIN required on every use
ssh-keygen -t ed25519-sk -O verify-required -O application=ssh:work -C "dev-laptop work key"

# ✅ DO — server side: enforce user verification for security-key logins (sshd_config)
# PubkeyAuthOptions verify-required
```

```sshconfig
# ✅ DO — ~/.ssh/config: jump hosts without agent forwarding
Host internal-*
    ProxyJump bastion.example.com
    ForwardAgent no
    IdentitiesOnly yes
```

### 10.2 Commit signing

- **ALWAYS** sign commits and tags — SSH signing works with the same hardware-backed key.
- **ALWAYS** verify against an **allowed signers** list, and accept only status `G` (good signature
  from a known key). A signature from an unknown key shows as `U` and still prints
  "Good signature" — do not parse that text.
- **ALWAYS** enable "require signed commits" on protected branches where the platform supports it.

```bash
# ✅ DO — SSH commit signing (git 2.34+)
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_ed25519_sk.pub
git config --global commit.gpgsign true
git config --global tag.gpgSign true
git config --global gpg.ssh.allowedSignersFile ~/.config/git/allowed_signers
# allowed_signers line:  dev@example.com namespaces="git" sk-ssh-ed25519@openssh.com AAAA…

# ✅ DO — CI: fail unless every new commit is signed by a known key
test -z "$(git log --format='%G?' origin/main..HEAD | grep -v '^G$')"
```

```bash
# ❌ DON'T — treat any "Good signature" as trusted
git verify-commit HEAD 2>&1 | grep -q "Good" && echo trusted   # also matches unknown keys
```

### 10.3 Git and cloud credentials

- **NEVER** put tokens into remote URLs (`https://<token>@host/…`) — they end up in `.git/config`,
  shell history and logs. Use the operating system's credential store.
- **ALWAYS** use fine-grained, expiring access tokens scoped to the repositories they need.
- **ALWAYS** use single sign-on / short-lived credentials for cloud CLIs; no long-lived access keys
  on developer machines.
- **ALWAYS** revoke tokens and keys of a lost or decommissioned device immediately.

```bash
# ✅ DO — credentials in the OS keychain, not in the URL
git config --global credential.helper osxkeychain   # macOS; Windows: manager; Linux: libsecret or a credential manager
git remote set-url origin https://github.com/example/repo.git

# ❌ DON'T — token embedded in the remote
git remote set-url origin https://ghp_xxxxxxxxxxxx@github.com/example/repo.git
```

---

## 11. AI-ASSISTED CODE — SECRETS SPECIFIC

- AI frequently suggests hardcoded placeholder secrets — **always** replace with environment variable or secrets manager calls.
- AI may suggest storing secrets in config files — **never** commit config files with real values.
- AI may suggest `localStorage` for JWT storage — **always** use `HttpOnly` cookies instead.
- AI may suggest weak hashing (MD5, SHA-1, plain SHA-256) for passwords — **always** use bcrypt or Argon2id.
- AI may suggest the `none` JWT algorithm for testing — **never** use in any environment.
- AI may suggest printing environment variables for debugging — **never** log secrets.
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 12. ABSOLUTE DON'TS — SECRETS & CREDENTIALS

| ❌ Never Use | Reason |
| --- | --- |
| Hardcoded secrets in source code | Credential exposure (CWE-798, CWE-259) |
| Secrets in `.env` files committed to git | Credential exposure in version control |
| Secrets in Dockerfile `ENV` instructions | Exposed in image layers and registries |
| Secrets as command-line arguments | Visible in process listings and shell history |
| Secrets printed to logs or stdout | Log-based credential exposure (CWE-532) |
| Shared secrets across environments | Blast radius expansion on compromise |
| Wildcard IAM access to secrets | Excessive privilege (CWE-250) |
| MD5 / SHA-1 for password hashing | Cryptographically broken (CWE-327) |
| Plain SHA-256 without salt for passwords | Rainbow table attacks (CWE-916) |
| JWT `none` algorithm | Signature bypass (CWE-347) |
| JWT stored in `localStorage` | XSS-accessible token theft |
| Pinned secret versions | Breaks rotation — stale credentials |
| Static cryptographic keys | Key compromise is permanent (CWE-321) |
| Deprecated algorithms (DES, 3DES, RC4) | Cryptographically broken (CWE-327) |
| Secrets in CI/CD pipeline YAML files | Credential exposure in version control |
| Unrotated secrets older than policy limit | Increased exposure window on compromise |
| Default or placeholder values for secrets in config classes | App starts with a publicly known key (CWE-1188) |
| API keys in URL path or query string | Leaks via exception messages, proxy and access logs |
| Private SSH keys as files copied between machines | Key theft, no revocation per device |
| `ForwardAgent yes` for all hosts | Agent hijacking on compromised hosts |
| Tokens embedded in Git remote URLs | Leak via `.git/config`, history and logs |
| Trusting the text "Good signature" | Also printed for unknown signing keys |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25*
