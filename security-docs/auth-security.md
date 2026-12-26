# Authentication & Authorization Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when authentication, authorization,
> session management, access control, or identity management code is in scope.
> Global security rules always apply — see `security.md`.
> Applies to all languages and all supported frameworks
> (Express, FastAPI, ASP.NET Core, Laravel, Spring Boot, etc.).
> Last reviewed: 2026-12-26 (Sections 1, 2 and 7 only)

---

## 1. GENERAL RULES

- **NEVER** implement custom cryptographic authentication schemes — use established standards — CWE-327.
- **ALWAYS** use battle-tested authentication libraries and frameworks — never roll your own auth.
- **NEVER** store passwords in plaintext or with reversible encryption — CWE-256, CWE-257.
- **ALWAYS** enforce Multi-Factor Authentication (MFA) for privileged accounts and sensitive operations.
- **NEVER** expose authentication errors that reveal whether a username or email exists — CWE-204.
- **ALWAYS** enforce the principle of least privilege for every role and permission — CWE-250.
- **NEVER** perform authorization checks only on the client side — always enforce server-side.
- **ALWAYS** invalidate sessions and tokens immediately on logout and password change.
- Run **automated auth testing** (e.g., OWASP ZAP, Burp Suite) in the CI/CD pipeline.
- **NEVER** ship an application with a shared default account or password (CWE-1392, CWE-798) — a
  password printed in the manual is known to everyone. Generate a unique credential per installation,
  or let the operator set one in a setup step that is the **only** thing the service answers until an
  administrator exists. The setup step disappears once it is done (CRA Annex I Part I (2)(b) and (d)).
- **ALWAYS** document every pre-configured account, key and certificate the product ships, and how
  to replace or disable it. Images and devices: `os-image-security.md` Section 5.

```python
# ✅ DO — no default account: until an administrator exists, only the setup step answers
import hmac
import os
import secrets
from pathlib import Path

SETUP_TOKEN_FILE = Path("/var/lib/myapp/setup-token")  # in the service's own data directory


def ensure_setup_token() -> None:
    """At startup without an administrator: create a one-time setup token for the operator.

    The file is readable only by the service account; the token is never logged.
    """
    if admin_exists() or SETUP_TOKEN_FILE.exists():
        return
    fd = os.open(SETUP_TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as file:
        file.write(secrets.token_urlsafe(32))


def setup_gate(path: str) -> int | None:
    """Return a status code that blocks the request, or None to let it through."""
    if admin_exists():
        return 404 if path == "/setup" else None  # setup disappears once it is done
    return None if path == "/setup" else 503      # nothing else answers before setup


def complete_setup(token: str, username: str, password: str) -> None:
    expected = SETUP_TOKEN_FILE.read_text().strip()
    if not hmac.compare_digest(token.encode(), expected.encode()):
        raise PermissionError("invalid setup token")
    validate_new_password(password)                     # length and breach check (Section 2)
    create_first_admin(username, hash_password(password))  # atomic: fails if an admin exists
    SETUP_TOKEN_FILE.unlink()                            # single use

# ❌ DON'T — the same account on every installation
create_first_admin("admin", hash_password("admin"))  # documented in the manual = known to everyone
```

---

## 2. PASSWORD STORAGE (CWE-256, CWE-916)

- **NEVER** store passwords in plaintext, Base64, or with reversible encryption.
- **NEVER** use MD5, SHA-1, or plain SHA-256 for password hashing — they are cryptographically broken for this purpose.
- **ALWAYS** use a dedicated password hashing algorithm: **Argon2id** (preferred) or **bcrypt** (minimum cost factor 12).
- **ALWAYS** use a unique, cryptographically random salt per password — modern libraries handle this automatically.
- **ALWAYS** make a password check return a plain true or false, and test the login with a **wrong** password.
  A tuple, a result object or a promise without `await` counts as true in a condition: the login then accepts
  every password (CWE-253).
- **ALWAYS** re-hash passwords on login if the hash parameters are outdated. Pass your parameters to the check and
  to the new hash: without them, PHP's `password_needs_rehash()` and `needsRehash()` of the npm package `argon2`
  compare with their defaults, and a stronger hash is replaced with a default one (tested).
- **NEVER** truncate passwords before hashing — hash the full input. bcrypt reads only 72 bytes: PHP and the npm
  package `bcrypt` silently ignore the rest and accept a different ending, the Python package throws (tested).
  Reject longer passwords with bcrypt, or use Argon2id.
- Enforce a minimum password length of **15 characters** where the password is the only factor and
  **8 characters** where it is always combined with a second factor; permit at least 64 characters.
  Check every new password against known breached password lists (NIST SP 800-63B-4, Section 3.1.1.2).
- **NEVER** send a password or its full hash to an external breach-check service. Use a k-anonymity range
  query — only the first characters of the hash leave, and padded responses hide which prefix matched —
  or a self-hosted copy of the list. The SHA-1 hash there is only the list's lookup key; it is never
  stored or used to protect the password.
- **ALWAYS** decide what happens when the breach check is unavailable: reject the change and ask the user
  to retry, or check against the self-hosted copy — never accept the password silently (`security.md` 3.4).
- **NEVER** force password changes on a fixed schedule; force a change only on evidence of compromise.
  **NEVER** impose composition rules (mixtures of character types) — length and the breach check do the
  work (NIST SP 800-63B-4, Section 3.1.1.2).

| Algorithm | Acceptable | Notes |
| --- | --- | --- |
| Argon2id | ✅ Preferred | OWASP recommended — memory-hard |
| bcrypt | ✅ Acceptable | Minimum cost factor 12, at most 72 bytes |
| scrypt | ✅ Acceptable | Memory-hard — configure carefully |
| PBKDF2-HMAC | ⚠️ Acceptable (FIPS) | FIPS environments only — at least 600 000 iterations with SHA-256, 220 000 with SHA-512 (OWASP) |
| SHA-256 / SHA-512 | ❌ Never | Not designed for passwords |
| MD5 / SHA-1 | ❌ Never | Cryptographically broken |
| Plaintext / Base64 | ❌ Never | No protection whatsoever |

```python
# ✅ DO — Argon2id password hashing (Python)
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

ph = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)


def hash_password(password: str) -> str:
    return ph.hash(password)


def verify_password(stored_hash: str | None, password: str) -> bool:
    """True only for the right password. Pass None if there is no account or it has no password."""
    if stored_hash is None:
        ph.hash(password)  # same work as a real check: the response time reveals nothing (Section 7.1)
        return False
    try:
        return ph.verify(stored_hash, password)  # True, or an exception
    except VerifyMismatchError:
        return False


def needs_rehash(stored_hash: str) -> bool:
    """Ask after a successful login: True if the hash has outdated parameters and must be replaced."""
    return ph.check_needs_rehash(stored_hash)

# ❌ DON'T — returns a tuple: `if verify_password(...)` is always true and accepts every password
def verify_password(stored_hash, password):
    try:
        return ph.verify(stored_hash, password), None
    except VerifyMismatchError:
        return False, None

# ❌ DON'T
import hashlib
hashed = hashlib.md5(password.encode()).hexdigest()
hashed = hashlib.sha256(password.encode()).hexdigest()
stored_password = password  # plaintext
```

```python
# ✅ DO — breach check by k-anonymity: only the first 5 characters of the hash leave the server
import hashlib
import urllib.request


def is_breached(password: str) -> bool:
    """True if the password appears in the Pwned Passwords list.

    SHA-1 serves only as the list's lookup key here, never to store or protect the password.
    Raises on network errors: the caller rejects the change and asks to retry (fail closed).
    """
    digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    request = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"Add-Padding": "true", "User-Agent": "password-policy-check"},
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        for line in response.read().decode("ascii").splitlines():
            candidate, _, count = line.partition(":")
            if candidate == suffix and int(count) > 0:  # padding entries have count 0
                return True
    return False

# ❌ DON'T — the full hash leaves; anyone logging the request can crack or match it
urllib.request.urlopen(f"https://breach-check.example/api/check?sha1={digest}")
```

```javascript
// ✅ DO — Argon2id password hashing (Node.js)
import argon2 from "argon2";

const hashPassword = async (password) =>
  argon2.hash(password, { type: argon2.argon2id, memoryCost: 65536, timeCost: 2, parallelism: 2 });

const verifyPassword = async (hash, password) =>
  argon2.verify(hash, password);

// ✅ DO — bcrypt fallback (Node.js)
import bcrypt from "bcrypt";
const hashed = await bcrypt.hash(password, 12);
const isValid = await bcrypt.compare(password, hashed);

// ❌ DON'T
import crypto from "crypto";
const hashed = crypto.createHash("sha256").update(password).digest("hex");
const stored = password;  // plaintext
```

```csharp
// ✅ DO — ASP.NET Core Identity PasswordHasher (PBKDF2-HMAC-SHA512): 220 000 iterations instead of the
// default 100 000. With dependency injection: services.Configure<PasswordHasherOptions>(o => …);
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

var hasher = new PasswordHasher<AppUser>(Options.Create(new PasswordHasherOptions { IterationCount = 220_000 }));
var hashed = hasher.HashPassword(user, password);
var result = hasher.VerifyHashedPassword(user, hashed, providedPassword);
var isValid = result != PasswordVerificationResult.Failed;  // on SuccessRehashNeeded store a new hash

// ✅ DO — bcrypt (BCrypt.Net-Next) where Identity is not used
// Fully qualified: with "using BCrypt.Net;" the name BCrypt resolves to the namespace and does not compile.
// Enhanced* pre-hashes with SHA-384, so passwords longer than 72 bytes are not truncated.
var bcryptHash = BCrypt.Net.BCrypt.EnhancedHashPassword(password, workFactor: 12);
var bcryptValid = BCrypt.Net.BCrypt.EnhancedVerify(providedPassword, bcryptHash);

// ❌ DON'T — fast unsalted hash
var weak = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(password)));
```

```php
// ✅ DO — PHP built-in password hashing (Argon2id)
const HASH_OPTIONS = ['memory_cost' => 65536, 'time_cost' => 4, 'threads' => 1];
$hashed = password_hash($password, PASSWORD_ARGON2ID, HASH_OPTIONS);
$isValid = password_verify($providedPassword, $hashed);

// ✅ DO — after a successful login: renew an outdated hash, with the same options in both calls
if ($isValid && password_needs_rehash($hashed, PASSWORD_ARGON2ID, HASH_OPTIONS)) {
    $hashed = password_hash($providedPassword, PASSWORD_ARGON2ID, HASH_OPTIONS);
}

// ❌ DON'T
$hashed = md5($password);
$hashed = sha1($password);
$stored = $password;  // plaintext
```

---

## 3. SESSION MANAGEMENT (CWE-384, CWE-613)

- **ALWAYS** regenerate the session ID after successful login — prevent session fixation — CWE-384.
- **ALWAYS** invalidate the session completely on logout — do not just clear the client cookie.
- **ALWAYS** set session cookies with `HttpOnly`, `Secure`, and `SameSite=Strict` flags.
- **NEVER** store sensitive data (passwords, tokens, PII) in session storage.
- **ALWAYS** enforce an absolute session timeout and an idle session timeout.
- **NEVER** use predictable or sequential session IDs — use cryptographically random values.
- **ALWAYS** invalidate all active sessions on password change or account compromise.

| Session Cookie Attribute | Required Value |
| --- | --- |
| `HttpOnly` | `true` — prevents JavaScript access |
| `Secure` | `true` — HTTPS only |
| `SameSite` | `Strict` (preferred) or `Lax` |
| `Path` | `/` or most restrictive applicable path |
| `Max-Age` / `Expires` | Set to session timeout value |
| `Domain` | Set explicitly — never wildcard |

```python
# ✅ DO — FastAPI: secure session cookie settings
from fastapi import Response

def set_session_cookie(response: Response, session_id: str):
    response.set_cookie(
        key="session_id",
        value=session_id,
        httponly=True,
        secure=True,
        samesite="strict",
        max_age=3600,  # 1 hour absolute timeout
        path="/",
    )

# ❌ DON'T
response.set_cookie(key="session_id", value=session_id)  # no security flags
```

```javascript
// ✅ DO — Express: secure session with express-session + Redis store
import session from "express-session";
import { RedisStore } from "connect-redis"; // named export since v8

app.use(session({
  store: new RedisStore({ client: redisClient }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  name: "__Host-session",  // __Host- prefix enforces Secure + Path=/
  cookie: {
    httpOnly: true,
    secure: true,
    sameSite: "strict",
    maxAge: 60 * 60 * 1000,  // 1 hour
  },
}));

// Regenerate session ID after login — prevent session fixation
app.post("/auth/login", async (req, res) => {
  const user = await authenticate(req.body);
  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: "Session error" });
    req.session.userId = user.id;
    res.json({ success: true });
  });
});

// ❌ DON'T
app.use(session({ secret: "hardcoded-secret", cookie: { secure: false } }));
```

---

## 4. MULTI-FACTOR AUTHENTICATION (MFA)

- **ALWAYS** enforce MFA for: admin accounts, privileged roles, sensitive operations (payment, data export).
- **ALWAYS** support TOTP (RFC 6238) as the minimum MFA method — prefer passkeys / FIDO2 (Section 4.1).
- **ALWAYS** reject a TOTP code that was already accepted — store the last used time step per user;
  otherwise an intercepted code can be replayed within its validity window.
- **NEVER** use SMS OTP as the sole MFA factor — it is vulnerable to SIM swapping.
- **ALWAYS** enforce MFA re-verification for sensitive actions even within an active session.
- **ALWAYS** generate backup codes using a cryptographically random source — store them hashed.
- **NEVER** allow MFA bypass through account recovery without equivalent security controls.

| MFA Method | Security Level | Notes |
| --- | --- | --- |
| Passkeys / FIDO2 security keys (WebAuthn) | ✅ Highest | Phishing-resistant, bound to the site's origin — preferred (Section 4.1) |
| TOTP (Authenticator App) | ✅ Strong | RFC 6238 — widely supported, but phishable |
| Push notification with number matching | ✅ Strong | Without number matching: MFA fatigue attacks; still phishable |
| Email OTP | ⚠️ Moderate | Depends on email account security |
| SMS OTP | ⚠️ Weak | SIM swap vulnerable — avoid as sole factor |
| Security Questions | ❌ Never | Easily guessable or researchable |

```python
# ✅ DO — TOTP verification (Python, pyotp)
import pyotp

def verify_totp(user_secret: str, provided_code: str) -> bool:
    totp = pyotp.TOTP(user_secret)
    return totp.verify(provided_code, valid_window=1)  # ±30 second window only

# ✅ DO — backup codes: generate, hash, store
import secrets, bcrypt

def generate_backup_codes(count: int = 8) -> list[str]:
    codes = [secrets.token_hex(8) for _ in range(count)]
    hashed = [bcrypt.hashpw(c.encode(), bcrypt.gensalt(12)).decode() for c in codes]
    store_hashed_backup_codes(hashed)
    return codes  # return plaintext only once — never store plaintext

# ❌ DON'T
def verify_totp(user_secret, provided_code):
    totp = pyotp.TOTP(user_secret)
    return totp.verify(provided_code, valid_window=10)  # too wide — replay window
```

### 4.1 Passkeys & WebAuthn (FIDO2)

Passkeys and FIDO2 security keys sign a challenge with a private key that never leaves the
authenticator, and the browser binds every signature to the **origin** of the site. A look-alike
phishing domain therefore cannot use them — unlike passwords, TOTP codes or push approvals.

- **ALWAYS** offer passkeys — as passwordless login or as second factor — for every account type
  that supports them; require them (or security keys) for administrators.
- **NEVER** implement WebAuthn verification (CBOR, COSE keys, attestation) yourself — use a maintained
  library: ASP.NET Core Identity (built-in passkey support in current versions), `webauthn`
  (Python), `@simplewebauthn/server` (Node.js), `web-auth/webauthn-lib` (PHP). Verify each one before
  adding it (`ai-agent-security.md` Section 7).
- **ALWAYS** fix the relying party ID and the expected origin in server configuration — never derive
  them from request headers.
- **ALWAYS** generate the challenge on the server, store it server-side, accept it **once**, and let it
  expire after a few minutes.
- **ALWAYS** require user verification (PIN, biometrics) for passwordless login.
- **ALWAYS** store per credential: credential ID, public key, signature counter, backup state, and the
  time of last use; allow several passkeys per account and let users name and revoke them.
- **ALWAYS** use a random user handle (up to 64 bytes) — never the e-mail address or database ID;
  it is visible to the authenticator.
- **ALWAYS** reject signature counter regressions for counters above zero; synced passkeys report
  `0`, which is not an error.
- **NEVER** request attestation in consumer applications (`attestation: none`) — it identifies device
  models; request it only where an allowlist of authenticator models is a real requirement.
- **ALWAYS** design account recovery so that it is not weaker than the passkey: no SMS-only fallback;
  use backup codes or a second registered passkey.

```python
# ✅ DO — passkey registration and login with py_webauthn (server side)
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

RP_ID = "example.com"                  # fixed in configuration, never from the request
EXPECTED_ORIGIN = "https://example.com"


def take_challenge(session: dict) -> bytes:
    """Return the stored challenge exactly once."""
    challenge = session.pop("webauthn_challenge", None)
    if challenge is None:
        raise PermissionError("No pending WebAuthn challenge")
    return challenge


def start_registration(session: dict, user) -> str:
    options = generate_registration_options(
        rp_id=RP_ID,
        rp_name="Example",
        user_id=user.webauthn_handle,   # random bytes, not the e-mail or database ID
        user_name=user.username,
        attestation=AttestationConveyancePreference.NONE,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=p.credential_id) for p in user.passkeys],
    )
    session["webauthn_challenge"] = options.challenge
    return options_to_json(options)


def finish_registration(session: dict, user, credential: dict) -> None:
    verified = verify_registration_response(
        credential=credential,
        expected_challenge=take_challenge(session),
        expected_origin=EXPECTED_ORIGIN,
        expected_rp_id=RP_ID,
        require_user_verification=True,
    )
    user.add_passkey(
        credential_id=verified.credential_id,
        public_key=verified.credential_public_key,
        sign_count=verified.sign_count,
        backed_up=verified.credential_backed_up,  # synced passkey vs. device-bound key
    )


def start_login(session: dict) -> str:
    options = generate_authentication_options(
        rp_id=RP_ID,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    session["webauthn_challenge"] = options.challenge
    return options_to_json(options)


def finish_login(session: dict, credential: dict, passkey) -> None:
    verified = verify_authentication_response(
        credential=credential,
        expected_challenge=take_challenge(session),
        expected_origin=EXPECTED_ORIGIN,
        expected_rp_id=RP_ID,
        credential_public_key=passkey.public_key,
        credential_current_sign_count=passkey.sign_count,
        require_user_verification=True,
    )
    passkey.sign_count = verified.new_sign_count
```

```python
# ❌ DON'T — relying party taken from the request, challenge reusable
expected_origin = request.headers["Origin"]          # a phishing site sends its own origin
challenge = session["webauthn_challenge"]             # never removed — replayable
```

---

## 5. ACCESS CONTROL & RBAC (CWE-250, CWE-862, CWE-863)

- **ALWAYS** enforce Role-Based Access Control (RBAC) or Attribute-Based Access Control (ABAC) server-side.
- **NEVER** make access control decisions based on client-supplied role claims without server-side verification.
- **ALWAYS** deny by default — explicitly grant access, never explicitly deny.
- **NEVER** use flat boolean flags (`isAdmin: true`) in JWTs or sessions as the sole access control mechanism.
- **ALWAYS** check both authentication (who are you?) and authorization (what are you allowed to do?).
- **ALWAYS** log all access control failures for audit purposes — see `logging-security.md`.
- Enforce the principle of least privilege — grant only the minimum permissions required.

```python
# ✅ DO — FastAPI: RBAC with dependency injection
from enum import StrEnum
from typing import Annotated

from fastapi import Depends, HTTPException, status


class Role(StrEnum):
    USER = "user"
    ADMIN = "admin"
    AUDITOR = "auditor"


def require_role(*roles: Role):
    def checker(current_user: Annotated[User, Depends(get_current_user)]) -> User:
        if current_user.role not in roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN)
        return current_user
    return checker


@app.delete("/users/{user_id}", status_code=204)
async def delete_user(
    user_id: UUID,
    current_user: Annotated[User, Depends(require_role(Role.ADMIN))],
) -> None:
    await delete_user_by_id(user_id)

# ❌ DON'T — role check from client-supplied JWT claim without server verification
@app.delete("/users/{user_id}")
async def delete_user(user_id: UUID, is_admin: bool = Query(False)):
    if not is_admin:
        raise HTTPException(status_code=403)
    await delete_user_by_id(user_id)
```

```javascript
// ✅ DO — Express: RBAC middleware
const requireRole = (...roles) => (req, res, next) => {
  if (!req.user || !roles.includes(req.user.role)) {
    return res.status(403).json({ error: "Forbidden" });
  }
  next();
};

router.delete("/users/:id",
  authMiddleware,
  requireRole("admin"),
  deleteUserHandler
);

// ❌ DON'T — trusting client-supplied role
router.delete("/users/:id", (req, res) => {
  if (req.body.role !== "admin") return res.status(403).json({ error: "Forbidden" });
  deleteUser(req.params.id);
});
```

```csharp
// ✅ DO — ASP.NET Core: policy-based authorization
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("AdminOnly", policy => policy.RequireRole("Admin"));
    options.AddPolicy("AuditorOrAdmin", policy =>
        policy.RequireRole("Admin", "Auditor"));
});

[HttpDelete("{id}")]
[Authorize(Policy = "AdminOnly")]
public async Task<IActionResult> DeleteUser(Guid id)
{
    await _userService.DeleteAsync(id);
    return NoContent();
}

// ❌ DON'T
[HttpDelete("{id}")]
public async Task<IActionResult> DeleteUser(Guid id, [FromQuery] bool isAdmin)
{
    if (!isAdmin) return Forbid();
    await _userService.DeleteAsync(id);
    return NoContent();
}
```

---

## 6. OAUTH 2.0 & OIDC

- **ALWAYS** use the Authorization Code Flow with PKCE for public clients — never Implicit Flow.
- **NEVER** use the Resource Owner Password Credentials (ROPC) flow — it exposes user credentials to the client.
- **ALWAYS** validate the `state` parameter to prevent CSRF attacks on the OAuth callback.
- **ALWAYS** validate the `nonce` in OIDC ID tokens to prevent replay attacks.
- **ALWAYS** validate all token claims: `iss`, `aud`, `exp`, `nbf`.
- **NEVER** store access tokens or refresh tokens in `localStorage` — use `HttpOnly` cookies.
- **ALWAYS** use short-lived access tokens (15 minutes) with refresh token rotation.
- **ALWAYS** validate the redirect URI against a strict allowlist — never allow open redirects.
- **ALWAYS** register only the redirect URIs a client actually uses and remove stale ones (old app
  schemes, `localhost` development URIs) — every registered URI is a place where an authorization
  code can be delivered. Keep development and production clients separate.

```javascript
// ✅ DO — PKCE Authorization Code Flow (Node.js)
import crypto from "crypto";

function generatePKCE() {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto
    .createHash("sha256")
    .update(verifier)
    .digest("base64url");
  return { verifier, challenge };
}

// Store verifier in server-side session — never in client storage
const { verifier, challenge } = generatePKCE();
req.session.pkceVerifier = verifier;

const authUrl = new URL("https://auth.example.com/authorize");
authUrl.searchParams.set("response_type", "code");
authUrl.searchParams.set("client_id", process.env.OAUTH_CLIENT_ID);
authUrl.searchParams.set("redirect_uri", "https://app.example.com/callback");
authUrl.searchParams.set("code_challenge", challenge);
authUrl.searchParams.set("code_challenge_method", "S256");
authUrl.searchParams.set("state", req.session.oauthState);  // CSRF protection

// ❌ DON'T — Implicit Flow (deprecated and insecure)
const authUrl = `https://auth.example.com/authorize?response_type=token&...`;
```

---

## 7. ACCOUNT SECURITY

- **NEVER** reveal whether a username or email exists during login, registration or password reset — neither by
  the message or status code (CWE-204) nor by the response time (CWE-208): Section 7.1.
- **ALWAYS** implement account lockout or exponential backoff after repeated failed login attempts.
- **ALWAYS** send email notifications on: password change, MFA change, new device login.
- **ALWAYS** verify email addresses before activating accounts.
- **ALWAYS** use cryptographically random, time-limited tokens for password reset and email verification.
- **NEVER** use security questions as an account recovery mechanism.
- **ALWAYS** implement a secure account deletion process that revokes all active sessions and tokens.

```python
# ✅ DO — secure password reset token (Python)
import hashlib
import secrets
from datetime import UTC, datetime, timedelta


def generate_reset_token() -> tuple[str, str, datetime]:
    """Return (token for the e-mail link, hash to store, expiry). The plaintext token is never stored."""
    token = secrets.token_urlsafe(32)
    # A 256-bit random token needs no salt or slow hash — SHA-256 is sufficient here (not for passwords).
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    expires_at = datetime.now(UTC) + timedelta(minutes=15)
    return token, token_hash, expires_at

# ❌ DON'T
import uuid
token = str(uuid.uuid4())  # not specified as a CSPRNG source — use the secrets module explicitly
token = str(user.id) + str(int(time.time()))  # predictable
```

### 7.1 Login without revealing accounts (CWE-204, CWE-208)

The same error message is not enough. Password hashes are slow on purpose, so a login that skips the hash for
unknown names answers many times faster — and shows anyone which accounts exist (OWASP ASVS 5.0, 6.3.8).

- **ALWAYS** compute exactly one password hash per failed login, with the function and parameters of the real
  hashes — also when the account does not exist, has no password (single sign-on, passkey), is locked or not
  yet confirmed.
- **NEVER** write a dummy hash into the code as text. Some libraries reject an invalid one at once, without
  computing anything (tested with bcryptjs 3.0.3: 0.02 ms instead of 213 ms). A valid one keeps its old
  parameters when yours change, or when a runtime update raises the default: PHP 8.4 did so for bcrypt, cost 12
  instead of 10, four times the work. Hash the entered password instead, or create the dummy at startup.
- Stored hashes with older parameters take a different time until a login renews them (Section 2). **ALWAYS**
  set a deadline after a change of parameters: then delete the remaining old hashes and let these users set a
  new password through the reset process. Or answer failed logins only after a fixed minimum time that is
  longer than the slowest hash under load.
- **ALWAYS** check length and characters of the password before looking up the account. With bcrypt, some
  libraries throw on more than 72 bytes or on a NUL byte; if only one of the two paths throws, the error
  reveals the account (CVE-2025-22234 in Spring Security).
- **ALWAYS** count failed attempts per entered name, whether or not the account exists: a lockout that only
  real accounts can reach reveals them. Store a keyed hash of the name, not the name itself — people sometimes
  type their password into that field.
- **ALWAYS** answer registration and reset requests the same way for known and unknown addresses, and tell the
  rest by mail. Send the mail from a background job: sending takes time and can fail, and both show whether
  there was something to send.
- **ALWAYS** cover every way to log in — API, administration, web server authentication — and check what your
  framework does. Django and Spring Security compute a hash for unknown names. Laravel answers failed logins
  after 200 ms at the earliest; raise `auth.timebox_duration` if your hash takes longer. ASP.NET Core Identity
  does neither (example below, tested with .NET 11).
- **ALWAYS** test it, also after a change of parameters or runtime: compare the median time of several failed
  logins, and take turns between the accounts, so that other load on the machine slows all of them alike. Then
  the limits 0.7 and 1.4 are stable enough for a pipeline. **NEVER** widen them to 0.5 and 2: one bcrypt cost
  step more or less is exactly a factor of two and passes unnoticed most of the time.
- **ALWAYS** start the server under test as a process of its own if the hash blocks the main thread (bcryptjs).
  In the process of the test, an answer sent before the hash is ready — a forgotten `await` — looks just as slow
  as a correct one (tested with bcryptjs 3.0.3: ratio 0.96 in the same process, 0.32 in a separate one).

These are not theoretical cases. Django needed security updates for older parameters (CVE-2016-2513), accounts
without a password (CVE-2024-39329), mail errors during a reset (CVE-2024-45231) and a login path that had been
forgotten (CVE-2025-13473).

```python
# ✅ DO — same answer and same work, whether or not the account exists (Python)
@app.post("/auth/login")
def login(body: LoginRequest):  # no "async": FastAPI then runs the slow hash in a worker thread
    user = get_user_by_email(body.email)
    password_ok = verify_password(user.password_hash if user else None, body.password)  # Section 2
    if user is None or not password_ok:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials.",  # same message for both cases
        )
    if needs_rehash(user.password_hash):
        store_password_hash(user, hash_password(body.password))
    return create_session(user)

# ❌ DON'T — message, status code and the missing hash reveal whether the account exists
@app.post("/auth/login")
def login(body: LoginRequest):
    user = get_user_by_email(body.email)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")  # answers at once
    if not verify_password(user.password_hash, body.password):
        raise HTTPException(status_code=401, detail="Wrong password.")
```

```python
# ✅ DO — test (pytest): a wrong password never logs in, and no answer is clearly faster or slower.
# `client` is a test client without rate limit; its database holds known@ with a password, sso-only@ without.
import statistics
import time

import pytest


def failed_login_time(client, email: str) -> float:
    start = time.perf_counter()
    response = client.post("/auth/login", json={"email": email, "password": "wrong"})
    duration = time.perf_counter() - start
    assert response.status_code == 401
    return duration


@pytest.mark.parametrize("email", ["nobody@example.com", "sso-only@example.com"])
def test_login_time_reveals_no_account(client, email):
    times, known_times = [], []
    for _ in range(9):  # take turns: other load on the machine then slows both alike
        times.append(failed_login_time(client, email))
        known_times.append(failed_login_time(client, "known@example.com"))
    ratio = statistics.median(times) / statistics.median(known_times)
    assert 0.7 < ratio < 1.4  # half or twice the work must fail
```

```csharp
// ✅ DO — ASP.NET Core Identity: add the hash where Identity answers without one
var user = await userManager.FindByNameAsync(model.UserName);
var result = user is null
    ? SignInResult.Failed
    : await signInManager.PasswordSignInAsync(user, model.Password, isPersistent: false, lockoutOnFailure: true);
if (user?.PasswordHash is null || result.IsLockedOut || result.IsNotAllowed)
{
    passwordHasher.HashPassword(user ?? new AppUser(), model.Password);  // IPasswordHasher<AppUser>
}
// Show the same message for Failed, LockedOut and NotAllowed.

// ❌ DON'T — for an unknown name this returns at once, without computing a hash
var quick = await signInManager.PasswordSignInAsync(model.UserName, model.Password, false, true);
```

---

## 8. PRIVILEGE ESCALATION PREVENTION (CWE-269)

- **NEVER** allow users to modify their own role or permissions through any API endpoint.
- **ALWAYS** re-authenticate before allowing privilege escalation operations (e.g., sudo-style confirmation).
- **NEVER** grant elevated permissions based on client-supplied parameters.
- **ALWAYS** audit and log all privilege changes — see `logging-security.md`.
- **NEVER** allow JWT claims to be modified client-side and trusted without re-verification.

```python
# ✅ DO — prevent self-role escalation (Python)
@app.patch("/users/{user_id}")
async def update_user(
    user_id: UUID,
    body: UpdateUserRequest,
    current_user: Annotated[User, Depends(get_current_user)],
):
    if body.role is not None and current_user.role != Role.ADMIN:
        raise HTTPException(status_code=403, detail="Cannot modify role.")
    if user_id != current_user.id and current_user.role != Role.ADMIN:
        raise HTTPException(status_code=403, detail="Cannot modify other users.")
    await update_user_in_db(user_id, body)

# ❌ DON'T — user can escalate their own role
@app.patch("/users/{user_id}")
async def update_user(user_id: UUID, body: UpdateUserRequest):
    await update_user_in_db(user_id, body)  # role field accepted without check
```

---

## 9. AI-ASSISTED CODE — AUTH SPECIFIC

- AI frequently omits `session.regenerate()` after login — **always** regenerate session IDs post-login.
- AI may suggest MD5 or SHA-256 for password hashing — **always** use Argon2id or bcrypt.
- AI may suggest the OAuth Implicit Flow — **always** use Authorization Code + PKCE.
- AI may suggest different error messages for wrong password vs. unknown user, or skip the password hash for
  unknown users — **always** use a single generic message and the same work (Section 7.1).
- AI may omit MFA enforcement on privileged routes — **always** add MFA checks for admin/sensitive operations.
- AI may suggest storing tokens in `localStorage` — **always** use `HttpOnly` cookies.
- AI may suggest client-side role checks only — **always** enforce authorization server-side.
- AI may suggest security questions for account recovery — **never** use security questions.
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 10. ABSOLUTE DON'TS — AUTHENTICATION & AUTHORIZATION

| ❌ Never Use | Reason |
| --- | --- |
| Plaintext or reversible password storage | Credential exposure (CWE-256, CWE-257) |
| Password or full hash sent to a breach-check service | Disclosure of the password to a third party |
| Forced password changes on a fixed schedule | Weaker, predictable passwords (NIST SP 800-63B-4) |
| Shared default account or password shipped with the product | Every installation is open with a known password (CWE-1392) |
| MD5 / SHA-1 / plain SHA-256 for passwords | Cryptographically broken (CWE-916) |
| Custom cryptographic auth schemes | Unvetted implementation (CWE-327) |
| Different error messages for wrong password vs. unknown user | Username enumeration (CWE-204) |
| Login that skips the password hash for unknown users | Username enumeration by response time (CWE-208) |
| Password check that returns a tuple, object or promise | Every password is accepted (CWE-253) |
| Session IDs not regenerated after login | Session fixation (CWE-384) |
| Sessions not invalidated on logout | Session persistence after logout (CWE-613) |
| Client-side only authorization checks | Bypassable access control (CWE-602) |
| Client-supplied role claims without server verification | Privilege escalation (CWE-269) |
| OAuth Implicit Flow | Token exposure in URL fragment |
| OAuth ROPC Flow | Credential exposure to client |
| Missing PKCE on public OAuth clients | Authorization code interception |
| Missing `state` parameter in OAuth | CSRF on OAuth callback |
| JWT `none` algorithm | Signature bypass (CWE-347) |
| Tokens or sessions stored in `localStorage` | XSS-accessible credential theft |
| SMS OTP as sole MFA factor | SIM swap vulnerability |
| Security questions for account recovery | Easily guessable — no real security |
| Predictable password reset tokens | Account takeover via token prediction |
| Self-role escalation via API | Privilege escalation (CWE-269) |
| Wildcard permissions (`*`) in RBAC | Excessive privilege (CWE-250) |
| WebAuthn origin or RP ID taken from the request | Phishing sites pass their own origin |
| Reusable or non-expiring WebAuthn challenges | Assertion replay |
| Self-implemented WebAuthn / CBOR / COSE verification | Signature and parsing bugs |
| Accepting a TOTP code twice | Replay of intercepted codes |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25*
