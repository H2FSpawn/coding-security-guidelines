# JavaScript / Node.js-Specific Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when JavaScript or Node.js code is in scope.
> Global security rules always apply — see `security.md`.
> Last reviewed: 2026-12-23 (Sections 3, 12 and 13 only); 2026-12-25 (Section 7, Node.js version in Section 1)

---

## 1. STRICT MODE & GENERAL RULES

- **ALWAYS** set `'use strict';` at the top of every module / file.
- **NEVER** use `eval()`, `Function()`, `setTimeout(string)`, `setInterval(string)` with dynamic or user-controlled strings — CWE-95 (Code Injection).
- **NEVER** use `document.write()` — XSS risk (CWE-79).
- **NEVER** populate `innerHTML` with unsanitized data — use `textContent` or `DOMPurify` instead.
- **NEVER** use `with()` — creates uncontrolled scope.
- Node.js: use an LTS version that still receives security fixes (`typescript-security.md` Section 1,
  `dependency-security.md` Section 5.2).

```javascript
// ✅ DO
"use strict";
element.textContent = userInput;

// ❌ DON'T
eval(userInput);
element.innerHTML = userInput;
document.write(userInput);
```

---

## 2. SECRETS & CREDENTIALS

- **NEVER** hardcode API keys, tokens, passwords, or certificates in source code.
- **NEVER** embed secrets in frontend (browser-side) code — they are visible to everyone.
- Retrieve secrets exclusively via **environment variables** (`process.env`) or **Azure Key Vault**.
- **NEVER** commit `.env` files — always add them to `.gitignore`.
- **NEVER** store secrets in `package.json`, `config.json`, YAML, or any other committed file.

```javascript
// ✅ DO
const apiKey = process.env.MY_API_KEY;

// ❌ DON'T
const apiKey = "sk-abc123secret";
```

---

## 3. INPUT VALIDATION & OUTPUT ENCODING

- Treat **all** external input (HTTP parameters, headers, query strings, JSON body, WebSocket messages) as untrusted.
- Validate inputs against an **allowlist** — not a blocklist.
- Use libraries such as **`validator.js`** or **`joi`** for structured validation.
- Sanitize HTML output with **`DOMPurify`** (browser) or **`sanitize-html`** (Node.js).
- **NEVER** embed raw user data directly into SQL, shell commands, HTML, or URLs.
- **NEVER** build a regular expression from user-controlled text (CWE-1333). `.*` then matches
  every value, `admin|alice` several, and a pattern like `(a+)+$` blocks the event loop for seconds
  (ReDoS). To find an equal value, compare exactly (normalised, case-folded) — no pattern is needed.
  Where a pattern is really needed (search), escape the input with `RegExp.escape()` (Node.js 24+,
  Baseline 2025 in browsers) and bound its length.
- **NEVER** accept regular expressions from users. If a feature requires it, use a linear-time engine
  (e.g., RE2) with limits on pattern and input length.
- Check your own patterns for nested quantifiers (`(a+)+`, `(a|a)*`) when they run on external input —
  they can backtrack exponentially even without user-supplied patterns.

```javascript
// ✅ DO — validate input
const { body, validationResult } = require("express-validator");

app.post(
  "/action",
  [body("name").isAlphanumeric().isLength({ max: 64 }).trim().escape()],
  (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty())
      return res.status(400).json({ errors: errors.array() });
    // ...
  },
);

// ✅ DO — sanitize HTML
const clean = DOMPurify.sanitize(dirtyHtml);

// ❌ DON'T
element.innerHTML = req.body.userInput;
```

```javascript
// ✅ DO — equality: exact, case-insensitive comparison, no pattern at all
const wanted = name.normalize("NFC").toLowerCase();
const match = profiles.find((p) => p.name.normalize("NFC").toLowerCase() === wanted);

// ✅ DO — search: escape and bound the input before it becomes part of a pattern
if (term.length > 64) throw new RangeError("search term too long");
const re = new RegExp(RegExp.escape(term), "i");

// ❌ DON'T — the user's text becomes part of the pattern
const re = new RegExp(`^${name}$`, "i"); // ".*" matches every name; "(a+)+" can block the event loop
```

---

## 4. XSS PREVENTION (CWE-79 — #1 CWE Top 25 2024)

- **NEVER** use `innerHTML`, `outerHTML`, or `insertAdjacentHTML` with unsanitized data.
- **ALWAYS** prefer `textContent` or `createElement` for DOM manipulation.
- Set a **Content Security Policy (CSP)** as an HTTP header — `script-src 'self'` as a minimum.
- **NEVER** use inline event handlers (`onclick="..."`) with dynamic data.
- Leverage framework-native escape mechanisms (React: JSX escapes automatically; Angular: interpolation `{{ }}` is safe).

```javascript
// ✅ DO
element.textContent = userInput;

const p = document.createElement("p");
p.textContent = userInput;
container.appendChild(p);

// ✅ DO — CSP Header (Node.js / Express)
const helmet = require("helmet");
app.use(
  helmet.contentSecurityPolicy({
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      objectSrc: ["'none'"],
      upgradeInsecureRequests: [],
    },
  }),
);

// ❌ DON'T
element.innerHTML = userInput;
element.insertAdjacentHTML("beforeend", userInput);
```

---

## 5. CSRF PREVENTION (CWE-352 — #4 CWE Top 25 2024)

- **ALWAYS** use CSRF tokens for all state-changing requests (POST, PUT, PATCH, DELETE).
- Use a maintained CSRF middleware such as **`csrf-csrf`** — **`csurf` is archived and unmaintained**.
- Additionally reject state-changing requests whose `Origin` (or `Sec-Fetch-Site`) is not your own site.
- Configure cookies with `SameSite=Strict` or `SameSite=Lax`.
- **NEVER** perform state-changing operations via GET requests.

```javascript
// ✅ DO — CSRF token (signed double-submit cookie) with csrf-csrf
const cookieParser = require("cookie-parser");
const { doubleCsrf } = require("csrf-csrf");

const { doubleCsrfProtection, generateCsrfToken } = doubleCsrf({
  getSecret: () => process.env.CSRF_SECRET,       // required, from the environment
  getSessionIdentifier: (req) => req.session.id,  // binds the token to the session
});

app.use(cookieParser());
app.use(doubleCsrfProtection);                    // checks POST, PUT, PATCH, DELETE

app.get("/api/v1/csrf-token", (req, res) => {
  // The client sends the token back in the "x-csrf-token" header.
  res.json({ csrfToken: generateCsrfToken(req, res) });
});
```

```javascript
// ✅ DO — SameSite Cookie
res.cookie("sessionId", token, {
  httpOnly: true,
  secure: true,
  sameSite: "Strict",
});
```

---

## 6. PROTOTYPE POLLUTION (CWE-1321)

- **NEVER** accept `__proto__`, `constructor`, or `prototype` as object keys.
- Create objects without a prototype using `Object.create(null)` when user data is used as keys.
- Apply `Object.freeze(Object.prototype)` in security-critical modules.
- Use `Map` or `Set` instead of plain objects when keys originate from user input.
- Only use libraries such as **`lodash`** in verified, up-to-date versions (known Prototype Pollution CVEs exist).

```javascript
// ✅ DO
const safeObj = Object.create(null);

// ✅ DO — check keys
const FORBIDDEN_KEYS = ["__proto__", "constructor", "prototype"];
if (FORBIDDEN_KEYS.includes(userKey)) throw new Error("Invalid key");

// ❌ DON'T
obj[userControlledKey] = value; // without validation
```

---

## 7. ERROR HANDLING & LOGGING

- **NEVER** return stack traces, internal paths, or configuration details to the client.
- **ALWAYS** run every deployment with `NODE_ENV=production`, staging included, and refuse to start with an
  unknown value. Express sends the stack trace to the client for every other value, also when the variable
  is missing, empty or misspelled (tested with Express 5.3.0), and other libraries fall back to development
  settings in the same way. The official Node.js container images do not set it. Put the name of the stage
  into a variable of its own.
- **ALWAYS** register the error handler last. Express does not call it for errors of routes registered after
  it: the built-in handler answers them.
- Send generic error messages externally — log details internally.
- **NEVER** write passwords, tokens, or PII to logs.
- Use structured logging with **`winston`** or **`pino`**.
- Log all security-relevant events (auth failures, access denials, unexpected input).

```javascript
// ✅ DO — at startup: stop instead of running in development mode unnoticed
const ENVIRONMENTS = ["production", "development", "test"];
if (!ENVIRONMENTS.includes(process.env.NODE_ENV)) {
  throw new Error("NODE_ENV must be production, development or test");
}

// ✅ DO — after all routes and other middleware
app.use((err, req, res, next) => {
  logger.error({ err, requestId: req.id }); // internal
  if (res.headersSent) return next(err); // response already started: Express closes the connection
  res.status(500).json({ message: "An internal error occurred." }); // generic externally
});

// ❌ DON'T
res.status(500).json({ error: err.stack });
console.log("Password:", password);
```

---

## 8. NETWORK & HTTP SECURITY (Node.js)

- **ALWAYS** use HTTPS — **NEVER** set `rejectUnauthorized: false` in production.
- Use **`helmet`** for all Express applications (sets secure HTTP headers).
- Limit request sizes (`express.json({ limit: '10kb' })`).
- Implement rate limiting with **`express-rate-limit`**.
- **NEVER** configure CORS with `origin: '*'` for authenticated endpoints.

```javascript
// ✅ DO
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");

app.use(helmet());
app.use(express.json({ limit: "10kb" }));
app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 100 }));

// ❌ DON'T
https.request({ rejectUnauthorized: false });
app.use(cors({ origin: "*" }));
```

---

## 9. AUTHENTICATION & AUTHORIZATION

- **ALWAYS** use established libraries: **`passport.js`**, **`jsonwebtoken`**, **`bcrypt`**.
- Sign JWT tokens with a strong algorithm (`RS256` or `ES256`) — **NEVER** use `alg: 'none'`.
- **ALWAYS** set JWT expiry (`exp`) — use short lifetimes for access tokens.
- **NEVER** store passwords in plaintext — use **`bcrypt`** with `saltRounds >= 12`.
- **ALWAYS** enforce authorization server-side — never rely on client-side checks alone.

```javascript
// ✅ DO
const bcrypt = require("bcrypt");
const hash = await bcrypt.hash(password, 12);

const token = jwt.sign(payload, privateKey, {
  algorithm: "RS256",
  expiresIn: "15m",
});

// ❌ DON'T
jwt.verify(token, secret, { algorithms: ["none"] });
db.save({ password: plainTextPassword });
```

---

## 10. DEPENDENCIES & SUPPLY CHAIN (IEC 62443 / CRA)

- **Pin all package versions exactly** in `package.json` — no open ranges (`^`, `~`) in production.
- **Always** commit `package-lock.json` or `yarn.lock` and verify them in CI.
- Integrate **`npm audit`** into every CI/CD pipeline — fail the build on High/Critical CVEs.
- Enable **Dependabot** for automated security updates.
- Maintain an **SBOM** for all npm dependencies.
- **NEVER** import AI-suggested packages without verification — existence alone proves nothing (slopsquatting; checklist in `ai-agent-security.md` Section 7).

```jsonc
// ✅ DO — exact versions in package.json
{
  "dependencies": {
    "express": "5.3.0",
    "helmet": "8.3.0"
  }
}
```

```bash
# ✅ DO — in CI
npm ci
npm audit --audit-level=high
```

---

## 11. SECURE DESERIALIZATION

- **NEVER** apply `JSON.parse()` to untrusted data without schema validation.
- **NEVER** use `node-serialize` or similar insecure deserialization libraries.
- Perform schema validation with **`ajv`** or **`joi`** after parsing.

```javascript
// ✅ DO
const Joi = require("joi");
const schema = Joi.object({ name: Joi.string().max(64).required() });
const { error, value } = schema.validate(JSON.parse(rawInput));
if (error) throw new Error("Invalid input");

// ❌ DON'T
const data = require("node-serialize").unserialize(userInput);
```

---

## 12. AI-ASSISTED CODE — JAVASCRIPT SPECIFIC

- AI frequently suggests `eval()` or `innerHTML` — **always** replace with safe alternatives.
- **Always** verify AI-suggested npm packages on npmjs.com — existence alone proves nothing (slopsquatting; checklist in `ai-agent-security.md` Section 7).
- AI may suggest `rejectUnauthorized: false` — **always** remove it.
- AI may suggest CORS with `origin: '*'` — **always** restrict it.
- AI often builds ``new RegExp(`^${input}$`, "i")`` for case-insensitive lookups — **always** replace it
  with an exact comparison or escape the input.
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 13. ABSOLUTE DON'TS — JAVASCRIPT / NODE.JS

| ❌ Never Use                                         | Reason                           |
| ---------------------------------------------------- | -------------------------------- |
| `eval()` / `Function(string)` with dynamic input     | Code Injection (CWE-95)          |
| `innerHTML` / `outerHTML` with unsanitized data      | XSS (CWE-79)                     |
| `document.write()`                                   | XSS risk                         |
| `rejectUnauthorized: false`                          | MitM attack                      |
| `alg: 'none'` in JWT                                 | Auth bypass                      |
| Hardcoded secrets in source code                     | Credential exposure              |
| Secrets in frontend code                             | Publicly visible                 |
| Accepting `__proto__` / `constructor` as object keys | Prototype Pollution (CWE-1321)   |
| `new RegExp()` with unescaped user input             | ReDoS, injection (CWE-1333)      |
| `origin: '*'` for authenticated endpoints            | CSRF / data leak                 |
| Open dependency ranges (`^`, `~`) in production      | Supply chain risk                |
| Unverified AI-suggested npm packages                 | Slopsquatting / typosquatting    |
| Storing passwords in plaintext                       | Credential exposure              |
| Sending stack traces to the client                   | Information Disclosure (CWE-209) |
| Running a deployment without `NODE_ENV=production`   | Libraries fall back to debugging |

---

_Maintained by: H2FSpawn
_Compliance: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25_
