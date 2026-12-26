# Python-Specific Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when Python code is in scope.
> Global security rules always apply — see `security.md`.
> Last reviewed: 2026-12-25 (Section 1, `DEBUG` in Section 13, vulnerability scan in Section 12)

---

## 1. GENERAL RULES

- **ALWAYS** use a supported Python version — never run end-of-life releases in production. Who maintains
  your copy, and until when: `dependency-security.md` Section 5.2; changing the version: Section 5.3.
- **ALWAYS** use virtual environments (`venv` or `poetry`) to isolate dependencies.
- **NEVER** use `eval()`, `exec()`, or `compile()` with dynamic or user-controlled input — CWE-95 (Code Injection).
- **NEVER** use `__import__()` with user-controlled strings.
- **NEVER** build a regular expression from user-controlled text — escape it with `re.escape()` and
  bound its length, or compare exactly (`casefold()`) where no pattern is needed. `re` has no timeout:
  a nested quantifier such as `(a+)+` on a crafted input blocks the worker (ReDoS, CWE-1333). Never
  accept patterns from users; if a feature requires it, use a linear-time engine (e.g., RE2).
- Run **Bandit** as a mandatory SAST step in every CI/CD pipeline.
- Enable **type hints** and run **`mypy`** in strict mode to catch type-related bugs early.

```python
# ✅ DO — argument list, no shell, bounded runtime, failures raise
import subprocess
result = subprocess.run(["ls", "-la"], capture_output=True, text=True, check=True, timeout=10)
# In privileged contexts, call binaries by absolute path so PATH cannot redirect them.

# ❌ DON'T
user_input = "ls -la; rm -rf /"
eval(user_input)
exec(user_input)
os.system(user_input)
```

---

## 2. SECRETS & CREDENTIALS

- **NEVER** hardcode API keys, passwords, tokens, or certificates in source code.
- **NEVER** commit `.env` files — always add them to `.gitignore`.
- **NEVER** store secrets in `settings.py`, `config.py`, or any committed configuration file.
- Use **`python-dotenv`** for local development only.
- Use **Azure Key Vault** or equivalent for production secrets.
- Use secret scanning tools (**TruffleHog**, **Gitleaks**) in CI to detect accidentally committed secrets.

```python
# ✅ DO
import os
api_key = os.environ.get("MY_API_KEY")
if not api_key:
    raise RuntimeError("MY_API_KEY environment variable is not set.")

# ✅ DO — local dev only
from dotenv import load_dotenv
load_dotenv()  # loads from .env — never commit this file

# ❌ DON'T
api_key = "sk-abc123secret"
DATABASE_PASSWORD = "SuperSecret123"
```

### 2.1 Settings classes (pydantic-settings)

Three defaults work against you: fields with defaults let the app start without the secret,
Pydantic echoes the rejected input in `ValidationError` messages (and thus in startup logs), and a
length check accepts the placeholder copied from `.env.example`.

- **ALWAYS** declare secrets as required `SecretStr` fields — no default value.
- **ALWAYS** set `hide_input_in_errors=True` on settings models that validate secrets.
- **ALWAYS** validate strength at startup: minimum length, placeholder markers, repetitive values.
- **ALWAYS** restrict security-relevant enums (e.g., JWT algorithms) with `Literal[...]`.
- **ALWAYS** give the test suite its own random secret (e.g., in `conftest.py`) — never a shared one.

```python
# ✅ DO — required, masked, validated, never echoed
from typing import Literal

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

MIN_SECRET_LENGTH = 32
PLACEHOLDER_MARKERS = ("change_me", "changeme", "placeholder", "generate_with")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", hide_input_in_errors=True)

    jwt_secret_key: SecretStr                                   # required: no default
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"

    @field_validator("jwt_secret_key")
    @classmethod
    def reject_weak_secret(cls, value: SecretStr) -> SecretStr:
        secret = value.get_secret_value()
        if len(secret) < MIN_SECRET_LENGTH:
            raise ValueError(f"JWT_SECRET_KEY must be at least {MIN_SECRET_LENGTH} characters")
        if any(marker in secret.lower() for marker in PLACEHOLDER_MARKERS):
            raise ValueError("JWT_SECRET_KEY still contains a placeholder")
        if len(set(secret)) < 8:
            raise ValueError("JWT_SECRET_KEY is too repetitive")
        return value


settings = Settings()  # type: ignore[call-arg]  # values come from the environment

# usage: jwt.encode(payload, settings.jwt_secret_key.get_secret_value(), algorithm=settings.jwt_algorithm)
```

```python
# ❌ DON'T — starts with a known key; a rejected value would be printed in the error
class Settings(BaseSettings):
    jwt_secret_key: str = "CHANGE_ME"
    jwt_algorithm: str = "HS256"        # "none" or RS256 accepted from the environment
```

---

## 3. SQL INJECTION (CWE-89)

- **NEVER** build SQL queries by concatenating or formatting user input into strings.
- **ALWAYS** use parameterized queries or an ORM (**SQLAlchemy**, **Django ORM**).
- Apply the **principle of least privilege** to database accounts.
- **NEVER** use `%` string formatting or f-strings to construct SQL queries.

```python
# ✅ DO — parameterized query (psycopg2 / sqlite3)
cursor.execute("SELECT * FROM users WHERE email = %s", (email,))

# ✅ DO — SQLAlchemy ORM (safe by default)
user = session.query(User).filter(User.email == email).first()

# ✅ DO — SQLAlchemy Core with bound parameters
stmt = select(users).where(users.c.email == bindparam("email"))
conn.execute(stmt, {"email": email})

# ❌ DON'T
cursor.execute(f"SELECT * FROM users WHERE email = '{email}'")
cursor.execute("SELECT * FROM users WHERE email = '" + email + "'")
```

---

## 4. COMMAND INJECTION (CWE-78)

- **NEVER** use `os.system()`, `os.popen()`, or `commands.getoutput()` with user input.
- **NEVER** use `shell=True` in `subprocess` calls with user-controlled data.
- **ALWAYS** pass commands as a **list of arguments** to `subprocess.run()`.
- Use `shlex.quote()` if shell string construction is absolutely unavoidable.
- Prefer Python's built-in modules over spawning shell commands wherever possible.

```python
# ✅ DO — list of arguments, no shell
result = subprocess.run(
    ["ping", "-c", "1", hostname],
    capture_output=True,
    text=True,
    timeout=5
)

# ✅ DO — if shell string is unavoidable
import shlex
safe_arg = shlex.quote(user_input)

# ❌ DON'T
os.system(f"ping -c 1 {hostname}")
subprocess.run(f"ping -c 1 {hostname}", shell=True)
subprocess.run("ls " + user_input, shell=True)
```

---

## 5. XSS PREVENTION (CWE-79)

- **ALWAYS** rely on framework-native auto-escaping:
  - **Django**: template engine escapes by default — never use `{{ value|safe }}` with user data.
  - **Flask / Jinja2**: auto-escaping is enabled by default — never use `Markup()` or `|safe` with user data.
- Sanitize rich-text / HTML input server-side with **`nh3`** — `bleach` is deprecated.
- Set a strict **Content Security Policy (CSP)** header.

```python
# ✅ DO — Django template (auto-escaped)
# {{ user_input }}  ← safe by default

# ✅ DO — sanitize HTML input (nh3: Rust "ammonia" bindings; bleach is deprecated)
import nh3
clean = nh3.clean(user_input, tags={"b", "i", "u"})  # strips other tags, keeps their text

# ✅ DO — CSP header in Flask
@app.after_request
def set_security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; object-src 'none';"
    )
    return response

# ❌ DON'T
# {{ user_input|safe }}       ← Django
# {{ user_input|safe }}       ← Jinja2
# Markup(user_input)          ← Flask
```

---

## 6. INSECURE DESERIALIZATION (CWE-502)

- **NEVER** use `pickle`, `shelve`, `marshal`, or `yaml.load()` with untrusted data — they execute arbitrary code during deserialization.
- **ALWAYS** use `json` or `json.loads()` as the default deserialization format.
- If YAML is required, **ALWAYS** use `yaml.safe_load()` — never `yaml.load()`.
- In ML pipelines, cryptographically sign model files before loading with `pickle` — verify the signature before deserialization.
- Validate deserialized data against a schema with **`pydantic`** or **`marshmallow`**.

```python
# ✅ DO — JSON (safe)
import json
data = json.loads(raw_input)

# ✅ DO — safe YAML
import yaml
data = yaml.safe_load(raw_input)

# ✅ DO — schema validation after parsing
from pydantic import BaseModel
class UserInput(BaseModel):
    name: str
    age: int
data = UserInput(**json.loads(raw_input))

# ❌ DON'T
import pickle
data = pickle.loads(user_supplied_bytes)  # Remote Code Execution

import yaml
data = yaml.load(raw_input)  # unsafe — use yaml.safe_load()
```

---

## 7. PATH TRAVERSAL (CWE-22)

- **NEVER** use user input directly to construct file paths.
- **ALWAYS** resolve and validate the canonical path with `Path.resolve()` and verify it is within the allowed base directory.
- Use `Path(user_input).name` to strip directory components from user-supplied file names.
- Maintain an allowlist of permitted file extensions.

```python
# ✅ DO
from pathlib import Path

BASE_DIR = Path("/var/app/uploads").resolve()
safe_name = Path(user_input).name  # strips ../
full_path = (BASE_DIR / safe_name).resolve()

if not str(full_path).startswith(str(BASE_DIR)):
    raise PermissionError("Invalid file path.")

# ❌ DON'T
import os
path = os.path.join("/var/app/uploads", user_input)  # traversal possible
with open(path) as f:
    data = f.read()
```

---

## 8. SSRF PREVENTION (CWE-918)

- **NEVER** make outbound HTTP requests to URLs derived directly from user input.
- **ALWAYS** validate URLs against a strict allowlist of trusted domains and schemes.
- Block requests to private IP ranges (`127.x.x.x`, `10.x.x.x`, `169.254.x.x`, `::1`).
- Disable HTTP redirects or validate redirect targets explicitly.
- Use network segmentation to limit the server's ability to reach internal services.

```python
# ✅ DO — allowlist validation
from urllib.parse import urlparse

ALLOWED_HOSTS = {"api.trusted-partner.com", "data.example.com"}

def fetch_url(url: str) -> bytes:
    parsed = urlparse(url)
    if parsed.scheme not in ("https",):
        raise ValueError("Only HTTPS is allowed.")
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("Host not in allowlist.")
    response = requests.get(url, timeout=5, allow_redirects=False)
    return response.content

# ❌ DON'T
url = request.args.get("url")
response = requests.get(url)  # SSRF — user controls the target
```

---

## 9. AUTHENTICATION & AUTHORIZATION

- **ALWAYS** use proven libraries: **`django-allauth`**, **`Flask-Login`**, **`authlib`**, **`PyJWT`** (not `python-jose` — barely maintained, CVE-2024-33663).
- **NEVER** implement custom password hashing — use **`bcrypt`** or **`argon2-cffi`** with appropriate cost factors.
- **NEVER** store passwords in plaintext or with reversible encryption.
- Sign JWTs with `RS256` or `ES256` — **NEVER** use `alg: none`.
- **ALWAYS** enforce authorization server-side — never rely on client-side checks.
- Implement **MFA** for privileged accounts.

```python
# ✅ DO — Argon2id password hashing (argon2-cffi)
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

ph = PasswordHasher()  # Argon2id, RFC 9106 parameters
hashed = ph.hash(password)
try:
    ph.verify(hashed, provided_password)
except VerifyMismatchError:
    reject_login()
# bcrypt remains acceptable for existing systems. It reads at most 72 bytes: check the length first, since
# version 5.0 raises ValueError for longer passwords (older versions silently ignored the rest).

# ✅ DO — JWT with PyJWT, algorithm fixed on both sides
from datetime import UTC, datetime, timedelta

import jwt  # PyJWT — not python-jose (barely maintained, CVE-2024-33663)

token = jwt.encode(
    {"sub": user_id, "exp": datetime.now(UTC) + timedelta(minutes=15)},
    private_key,
    algorithm="RS256",
)
claims = jwt.decode(token, public_key, algorithms=["RS256"])  # never take the algorithm from the token

# ❌ DON'T
import hashlib
hashed = hashlib.md5(password.encode()).hexdigest()  # broken

jwt.encode(payload, "", algorithm="none")  # auth bypass
```

---

## 10. CRYPTOGRAPHY

- **NEVER** use broken algorithms: MD5, SHA-1, DES, RC4, ECB mode.
- **ALWAYS** use: AES-256-GCM, RSA-3072+ (BSI: ≥ 3000 bit), ECDSA P-256+, SHA-256+ — full list and
  post-quantum guidance: `cryptography-security.md`.
- Use the **`cryptography`** library (by PyCA) — **never** use `pycrypto` (unmaintained, vulnerable).
- **NEVER** implement custom cryptographic algorithms.
- Use **`secrets`** module (not `random`) for all security-sensitive random values.
- **ALWAYS** pass `context=ssl.create_default_context()` to `smtplib`, `imaplib`, `poplib` and `ftplib`.
  Without it, `starttls()`, `SMTP_SSL()` and their counterparts accept any certificate, so the password can
  go to any server on the way (tested with Python 3.14 and 3.15) — `network-security.md` Section 2.1.

```python
# ✅ DO — cryptographically secure random token
import secrets
token = secrets.token_urlsafe(32)

# ✅ DO — AES-256-GCM with PyCA cryptography
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
key = secrets.token_bytes(32)
aesgcm = AESGCM(key)
nonce = secrets.token_bytes(12)
ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)

# ✅ DO — check the mail server's certificate before the password is sent
import smtplib
import ssl

with smtplib.SMTP("smtp.example.com", 587, timeout=10) as server:
    server.starttls(context=ssl.create_default_context())
    server.login(smtp_user, smtp_password)

# ❌ DON'T
server.starttls()  # accepts any certificate

import random
token = str(random.randint(0, 999999))  # NOT cryptographically secure

import hashlib
hashlib.md5(data).hexdigest()  # broken algorithm
```

---

## 11. ERROR HANDLING & LOGGING

- **NEVER** expose stack traces, internal paths, or configuration details to the client.
- Use generic error messages externally — log details internally, without secrets or personal data (`logging-security.md` Section 3.1).
- **ALWAYS** close a caught `urllib.error.HTTPError` (`exc.close()`): it is also the open response, and unclosed it is reported as a `ResourceWarning` with its repr, which can contain the request URL (`logging-security.md` Section 3.1).
- **NEVER** log passwords, tokens, or PII.
- Use structured logging with **`structlog`** or Python's built-in `logging` module.
- Log all security-relevant events: authentication failures, authorization denials, unexpected input.

```python
# ✅ DO
import logging

logger = logging.getLogger(__name__)


def handle(data):
    try:
        return process(data), 200
    except Exception:
        # Traceback stays internal — but only where the exception text cannot carry secrets or
        # personal data. For HTTP and database clients log the type only (logging-security.md 3.1).
        logger.error("Processing failed", exc_info=True)
        return {"error": "An internal error occurred."}, 500

# ❌ DON'T
def handle(data):
    try:
        return process(data), 200
    except Exception as e:
        return {"error": str(e), "trace": traceback.format_exc()}, 500

logger.info("User password: %s", password)
```

---

## 12. DEPENDENCIES & SUPPLY CHAIN (IEC 62443 / CRA)

- **Pin all dependency versions exactly** in `requirements.txt` or `pyproject.toml` — no open ranges.
- Use **`pip-audit`** in every CI/CD pipeline — it fails the build on every known vulnerability and has no
  severity filter (tested with 2.10.1). Pin it like any other package (`dependency-security.md` Section 3.1).
- Use **`pip install --require-hashes`** to enforce integrity of downloaded packages.
- Enable **Dependabot** or **Renovate** for automated security updates.
- Maintain an **SBOM** for all Python dependencies.
- **NEVER** import AI-suggested packages without verifying them on pypi.org — existence alone proves nothing (slopsquatting; checklist in `ai-agent-security.md` Section 7).
- Run **Bandit** (`bandit -r . -ll`) in CI on every pull request.

```text
# ✅ DO — requirements.txt with exact versions
Django==5.2.18
cryptography==50.0.2
bcrypt==5.0.0
```

```bash
# ✅ DO — in CI
pip install --require-hashes -r requirements.txt
pip-audit --strict
bandit -r . -ll
```

---

## 13. DJANGO-SPECIFIC RULES

- **ALWAYS** set `DEBUG = False` in production. If it comes from the environment, compare with the one value
  that switches it on — `DEBUG = os.environ.get("DJANGO_DEBUG") == "1"`. Every non-empty string is true in
  Python, `"False"` included, and a missing variable must mean off (`security.md` Section 3.4).
- **ALWAYS** define `ALLOWED_HOSTS` explicitly — never use `['*']`.
- Use a strong, randomly generated `SECRET_KEY` — store it in an environment variable.
- Enable Django's security middleware settings:

```python
# ✅ DO — Django production settings
DEBUG = False
ALLOWED_HOSTS = ["app.example.com"]
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]

SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_SECURE = True
X_FRAME_OPTIONS = "DENY"
SECURE_CONTENT_TYPE_NOSNIFF = True
```

---

## 14. FLASK-SPECIFIC RULES

- **NEVER** run Flask with `debug=True` in production.
- Use **`Flask-Talisman`** for security headers and HTTPS enforcement.
- Use **`Flask-WTF`** for CSRF protection.
- Store `SECRET_KEY` in an environment variable — never in source code.

```python
# ✅ DO
from flask_talisman import Talisman
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["FLASK_SECRET_KEY"]

Talisman(app, content_security_policy={
    "default-src": "'self'",
    "script-src": "'self'",
    "object-src": "'none'"
})
CSRFProtect(app)

# ❌ DON'T
app.run(debug=True)
app.config["SECRET_KEY"] = "hardcoded-secret"
```

---

## 15. AI-ASSISTED CODE — PYTHON SPECIFIC

- AI frequently suggests `eval()` or `exec()` — **always** replace with safe alternatives.
- AI may suggest `pickle.loads()` for deserialization — **always** replace with `json` or `pydantic`.
- AI may suggest `yaml.load()` — **always** replace with `yaml.safe_load()`.
- AI may suggest `shell=True` in `subprocess` — **always** remove it.
- AI may suggest `random` for security tokens — **always** replace with `secrets`.
- AI may suggest `md5` or `sha1` for security purposes — **always** use SHA-256 or stronger.
- **Always** verify AI-suggested PyPI packages on pypi.org — existence alone proves nothing (slopsquatting; checklist in `ai-agent-security.md` Section 7).
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 16. ABSOLUTE DON'TS — PYTHON

| ❌ Never Use | Reason |
| --- | --- |
| `eval()` / `exec()` with dynamic input | Code Injection (CWE-95) |
| `pickle.loads()` / `marshal` on untrusted data | Insecure Deserialization — RCE (CWE-502) |
| `yaml.load()` without `Loader=yaml.SafeLoader` | Insecure Deserialization (CWE-502) |
| `os.system()` / `shell=True` with user input | Command Injection (CWE-78) |
| String-formatted SQL queries | SQL Injection (CWE-89) |
| `random` for security-sensitive values | Not cryptographically secure |
| MD5 / SHA-1 for security purposes | Broken cryptography |
| `pycrypto` library | Unmaintained, vulnerable |
| Hardcoded secrets in source code | Credential exposure |
| `DEBUG = True` in production (Django/Flask) | Information disclosure |
| `ALLOWED_HOSTS = ['*']` in Django | Security misconfiguration |
| `{{ value\|safe }}` / `Markup()` with user data | XSS (CWE-79) |
| Path construction from raw user input | Path traversal (CWE-22) |
| Outbound requests to user-supplied URLs | SSRF (CWE-918) |
| Open dependency ranges in `requirements.txt` | Supply chain risk |
| Unverified AI-suggested PyPI packages | Slopsquatting / typosquatting |
| Default values for secrets in settings classes | App starts with a publicly known secret (CWE-1188) |
| Settings models validating secrets without `hide_input_in_errors` | Rejected secret printed in startup logs |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25*
