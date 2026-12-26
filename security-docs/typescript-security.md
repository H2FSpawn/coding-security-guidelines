# TypeScript / Node.js–Specific Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when TypeScript or Node.js code is in scope.
> Global security rules always apply — see `security.md`.
> Last reviewed: 2026-12-23 (Section 5 only); 2026-12-25 (Node.js version in Section 1)

---

## 1. GENERAL RULES

- **ALWAYS** enable TypeScript strict mode — never disable it for convenience.
- **NEVER** use `any` for security-relevant data — use `unknown` and narrow the type explicitly.
- **NEVER** use `eval()`, `new Function()`, or `vm.runInNewContext()` with dynamic or user-controlled input — CWE-95.
- Run **`npm audit`** and **ESLint** with security plugins as mandatory steps in every CI/CD pipeline.
- Use **Node.js LTS** versions that still receive security fixes. "LTS" alone is not enough: Node.js 20 was
  an LTS version and ended in April 2026. Who maintains your copy, and until when: `dependency-security.md`
  Section 5.2; changing the version: Section 5.3.
- Always use `npm ci` in CI environments — never `npm install` — to enforce lockfile integrity.

```jsonc
// ✅ DO — tsconfig.json strict mode
{
  "compilerOptions": {
    "strict": true,
    "noImplicitAny": true,
    "strictNullChecks": true,
    "noUncheckedIndexedAccess": true,
    "exactOptionalPropertyTypes": true
  }
}

// ✅ DO — unknown instead of any for external data
function processInput(data: unknown): string {
  if (typeof data !== "string") throw new TypeError("Expected string");
  return data.trim();
}

// ❌ DON'T
function processInput(data: any): string {
  return data.trim(); // no type safety
}

// ❌ DON'T
eval(userInput);
new Function("return " + userInput)();
```

---

## 2. SECRETS & CREDENTIALS

- **NEVER** hardcode API keys, tokens, passwords, or connection strings in source code.
- **NEVER** commit `.env` files — always add them to `.gitignore`.
- Use **`dotenv`** for local development only — use **Azure Key Vault** or equivalent in production.
- Use secret scanning tools (**TruffleHog**, **Gitleaks**) in CI to detect accidentally committed secrets.
- **NEVER** log secrets, tokens, or PII — sanitize log output explicitly.

```typescript
// ✅ DO
import "dotenv/config";
const apiKey = process.env.MY_API_KEY;
if (!apiKey) throw new Error("MY_API_KEY is not set.");

// ❌ DON'T
const apiKey = "sk-abc123secret";
const DB_PASSWORD = "SuperSecret123!";
console.log("Token:", authToken); // logs sensitive data
```

---

## 3. INPUT VALIDATION WITH ZOD

- **ALWAYS** validate all external data at runtime with **Zod** or **class-validator** — TypeScript types are compile-time only and provide zero runtime protection.
- Validate at every trust boundary: HTTP request bodies, query parameters, headers, environment variables, external API responses, and message queue payloads.
- **NEVER** trust `req.body`, `req.query`, or `req.params` without schema validation.
- Use `.strict()` in Zod schemas to reject unknown keys — prevents mass assignment.
- **NEVER** use `z.any()` for security-sensitive fields.

```typescript
// ✅ DO — Zod schema validation on request body
import { z } from "zod";

const CreateUserSchema = z.object({
  name: z.string().min(1).max(100).trim(),
  email: z.email().max(254),
  age: z.number().int().min(0).max(150),
  role: z.enum(["user", "viewer"]), // allowlist — never accept "admin" from client
}).strict(); // reject unknown keys

app.post("/users", (req, res) => {
  const result = CreateUserSchema.safeParse(req.body);
  if (!result.success) {
    return res.status(400).json({ error: z.treeifyError(result.error) });
  }
  const data = result.data; // fully typed and validated
});

// ❌ DON'T
app.post("/users", (req, res) => {
  const { name, email, role } = req.body; // unvalidated
  db.createUser({ name, email, role });
});
```

---

## 4. SQL INJECTION (CWE-89)

- **NEVER** build SQL queries by concatenating or interpolating user input.
- **ALWAYS** use parameterized queries or an ORM (**Prisma**, **TypeORM**, **Drizzle**).
- Apply the **principle of least privilege** to database accounts.
- **NEVER** use raw query methods with user-supplied strings.

```typescript
// ✅ DO — parameterized query (node-postgres)
const result = await client.query(
  "SELECT * FROM users WHERE email = $1",
  [email]
);

// ✅ DO — Prisma ORM (safe by default)
const user = await prisma.user.findUnique({
  where: { email },
});

// ✅ DO — TypeORM with parameters
const user = await userRepository.findOne({
  where: { email },
});

// ❌ DON'T
const result = await client.query(
  `SELECT * FROM users WHERE email = '${email}'`
);
```

---

## 5. NOSQL INJECTION (CWE-943)

- **NEVER** pass unsanitized user input directly into MongoDB query objects.
- **ALWAYS** validate query parameters with Zod before using them in queries.
- **NEVER** use MongoDB `$where` or server-side JavaScript evaluation with user data.
- **NEVER** pass user input as a `$regex` value. For case-insensitive equality use an exact match on a
  field or index with a case-insensitive collation; for search, escape the input (`RegExp.escape()`) and
  bound its length. Unescaped, `.*` matches the first document and nested quantifiers tie up the
  database (`javascript-security.md` Section 3).
- Use `mongoose` schema validation as an additional layer — not as the sole defense.
- Sanitize inputs with **`mongo-sanitize`** or equivalent to strip `$` operators.

```typescript
// ✅ DO — validated and sanitized MongoDB query
import sanitize from "mongo-sanitize";
import { z } from "zod";

const QuerySchema = z.object({
  username: z.string().min(1).max(50).regex(/^[a-zA-Z0-9_]+$/),
});

const { username } = QuerySchema.parse(req.query);
const user = await User.findOne({ username: sanitize(username) });

// ❌ DON'T — operator injection
const user = await User.findOne({ username: req.body.username });
// attacker sends: { "username": { "$gt": "" } }
// → returns all users

// ❌ DON'T —$where with user input
await User.findOne({ $where: `this.username === '${req.body.username}'` });

// ❌ DON'T — user text as $regex: ".*" returns the first user, "(a+)+$" ties up the database
await User.findOne({ username: { $regex: `^${username}$`, $options: "i" } });
```

---

## 6. COMMAND INJECTION (CWE-78)

- **NEVER** use `child_process.exec()` or `shell: true` with user-controlled data.
- **ALWAYS** use `child_process.execFile()` or `spawn()` with an argument array — no shell.
- Prefer Node.js built-in APIs over spawning shell commands wherever possible.
- **NEVER** use `child_process.execSync()` with dynamic input in production code.

```typescript
// ✅ DO — execFile with argument array (no shell)
import { execFile } from "child_process";
import { promisify } from "util";
const execFileAsync = promisify(execFile);

const { stdout } = await execFileAsync("ping", ["-c", "1", hostname], {
  timeout: 5000,
});

// ✅ DO — spawn with argument array
import { spawn } from "child_process";
const proc = spawn("ls", ["-la", "/var/app"], { shell: false });

// ❌ DON'T
import { exec } from "child_process";
exec(`ping -c 1 ${hostname}`, callback); // command injection

import { execSync } from "child_process";
execSync("ls " + userInput); // command injection
```

---

## 7. PATH TRAVERSAL (CWE-22)

- **NEVER** construct file paths from user input without canonicalization and boundary checks.
- **ALWAYS** resolve paths with `path.resolve()` and verify they remain within the allowed base directory.
- Use `path.basename()` to strip directory components from user-supplied file names.
- Maintain an allowlist of permitted file extensions.

```typescript
// ✅ DO
import path from "path";
import fs from "fs/promises";

const BASE_DIR = path.resolve("/var/app/uploads");
const safeName = path.basename(userInput); // strips ../
const fullPath = path.resolve(BASE_DIR, safeName);

if (!fullPath.startsWith(BASE_DIR + path.sep)) {
  throw new Error("Invalid file path.");
}

const ALLOWED_EXTENSIONS = new Set([".pdf", ".png", ".jpg"]);
if (!ALLOWED_EXTENSIONS.has(path.extname(safeName).toLowerCase())) {
  throw new Error("File type not allowed.");
}

const data = await fs.readFile(fullPath);

// ❌ DON'T
const filePath = path.join("/var/app/uploads", req.params.filename);
const data = await fs.readFile(filePath); // traversal possible
```

---

## 8. SSRF PREVENTION (CWE-918)

- **NEVER** make outbound HTTP requests to URLs derived directly from user input.
- **ALWAYS** validate URLs against a strict allowlist of trusted hostnames and schemes.
- Block requests to private IP ranges (`127.x.x.x`, `10.x.x.x`, `169.254.x.x`, `::1`).
- Disable HTTP redirects or validate redirect targets explicitly.
- Be aware of CVE-2024-29415 (`ip` package) and CVE-2024-24806 (`uv_getaddrinfo`) — keep dependencies updated.

```typescript
// ✅ DO — allowlist validation before fetch
import { URL } from "url";

const ALLOWED_HOSTS = new Set(["api.trusted-partner.com", "data.example.com"]);

async function safeFetch(rawUrl: string): Promise<Response> {
  const parsed = new URL(rawUrl); // throws on invalid URL

  if (parsed.protocol !== "https:") {
    throw new Error("Only HTTPS is allowed.");
  }
  if (!ALLOWED_HOSTS.has(parsed.hostname)) {
    throw new Error("Host not in allowlist.");
  }

  return fetch(rawUrl, { redirect: "error" }); // no redirects
}

// ❌ DON'T
const url = req.query.url as string;
const response = await fetch(url); // SSRF
```

---

## 9. PROTOTYPE POLLUTION (CWE-1321)

- **NEVER** use `Object.assign()` or deep-merge functions with untrusted nested objects.
- **ALWAYS** validate and strip `__proto__`, `constructor`, and `prototype` keys from user input.
- Use `Object.create(null)` for dictionaries that must not inherit from `Object.prototype`.
- Use Zod's `.strict()` to reject unknown keys — prevents pollution via unexpected properties.
- **NEVER** use `lodash.merge`, `deepmerge`, or similar with unvalidated user data.

```typescript
// ✅ DO — Object.create(null) for safe key-value store
const store = Object.create(null) as Record<string, string>;
store[validatedKey] = validatedValue;

// ✅ DO — strip dangerous keys before merge
function safeMerge(target: object, source: unknown): object {
  if (typeof source !== "object" || source === null) return target;
  const safe = Object.fromEntries(
    Object.entries(source as object).filter(
      ([k]) => !["__proto__", "constructor", "prototype"].includes(k)
    )
  );
  return Object.assign(target, safe);
}

// ❌ DON'T — merge with unvalidated user input
const config = {};
Object.assign(config, req.body); // prototype pollution

// attacker sends: { "__proto__": { "isAdmin": true } }
```

---

## 10. AUTHENTICATION & AUTHORIZATION

- **ALWAYS** use proven libraries: **`passport`**, **`jose`**, **`jsonwebtoken`** (with explicit algorithm).
- **NEVER** implement custom JWT verification or password hashing.
- Sign JWTs with `RS256` or `ES256` — **NEVER** use `alg: none` or `HS256` with a weak secret.
- **ALWAYS** validate `iss`, `aud`, `exp`, and `nbf` claims on every JWT verification.
- Store JWTs in **`HttpOnly` cookies** — **NEVER** in `localStorage` or `sessionStorage`.
- Enforce authorization **server-side** on every request — never rely on client-side role checks.
- Use **RBAC** — validate resource ownership by comparing the JWT `sub` with the resource owner.

```typescript
// ✅ DO — JWT verification with explicit algorithm and claim validation
import jwt from "jsonwebtoken";

const payload = jwt.verify(token, publicKey, {
  algorithms: ["RS256"],       // explicit — never omit
  issuer: "https://auth.example.com",
  audience: "example-app",
}) as JwtPayload;

// ✅ DO — resource ownership enforced in the query (foreign and missing look identical)
app.get("/orders/:id", authenticate, async (req, res) => {
  const order = await prisma.order.findFirst({ where: { id: req.params.id, userId: req.user.sub } });
  if (!order) {
    return res.status(404).json({ error: "Not found" }); // 404, not 403: do not reveal existence
  }
  res.json(order);
});

// ❌ DON'T
jwt.verify(token, secret); // no algorithm specified — algorithm confusion
jwt.verify(token, secret, { algorithms: ["none"] }); // auth bypass

// ❌ DON'T — client-side role check only
if (localStorage.getItem("role") === "admin") { /* … */ }
```

---

## 11. CRYPTOGRAPHY

- **NEVER** use `Math.random()` for security-sensitive values — use `crypto.randomBytes()` or `crypto.randomUUID()`.
- **NEVER** use MD5 or SHA-1 for security purposes — use SHA-256 or stronger.
- **NEVER** use the `crypto` npm package (deprecated shim) — use Node.js built-in `node:crypto`.
- Use **`bcrypt`** or **`argon2`** for password hashing — never SHA or MD5.
- **NEVER** implement custom cryptographic algorithms.

```typescript
// ✅ DO — cryptographically secure random token
import { randomBytes, randomUUID } from "node:crypto";
const token = randomBytes(32).toString("hex");
const id = randomUUID();

// ✅ DO — password hashing with bcrypt
import bcrypt from "bcrypt";
const hash = await bcrypt.hash(password, 12);
const valid = await bcrypt.compare(password, hash);

// ✅ DO — password hashing with argon2
import argon2 from "argon2";
const hash = await argon2.hash(password);
const valid = await argon2.verify(hash, password);

// ❌ DON'T
import { createHash } from "node:crypto";
const hash = createHash("md5").update(password).digest("hex"); // broken

const token = Math.random().toString(36); // not cryptographically secure
```

---

## 12. ERROR HANDLING & LOGGING

- **NEVER** expose stack traces, internal paths, or configuration details in API responses.
- Use generic error messages externally — log details internally with a structured logger.
- **ALWAYS** run deployments with `NODE_ENV=production` and register the error handler last — reasons and
  startup check in `javascript-security.md` Section 7.
- **NEVER** log passwords, tokens, PII, or secrets.
- Use **`pino`** or **`winston`** for structured logging — never `console.log` in production.
- Log all security-relevant events: auth failures, authorization denials, validation errors.

```typescript
// ✅ DO
import type { NextFunction, Request, Response } from "express";
import pino from "pino";
const logger = pino();

app.use((err: Error, req: Request, res: Response, next: NextFunction) => {
  logger.error({ err, path: req.path }, "Unhandled error"); // internal
  res.status(500).json({ error: "An internal error occurred." }); // generic
});

// ✅ DO — log security events
logger.warn({ userId, ip: req.ip }, "Authentication failed");

// ❌ DON'T
res.status(500).json({ error: err.message, stack: err.stack }); // leaks internals
console.log("User token:", token); // logs sensitive data
```

---

## 13. DEPENDENCIES & SUPPLY CHAIN

- **Pin all dependency versions exactly** in `package.json` — no open ranges (`^`, `~`).
- Run **`npm audit --audit-level=high`** in CI — fail the build on High/Critical CVEs.
- Use **`npm ci`** in CI — never `npm install` — to enforce lockfile integrity.
- Enable **Dependabot** or **Renovate** for automated security updates.
- Use **`socket.dev`** or **Snyk** for real-time supply chain monitoring.
- Maintain an **SBOM** for all Node.js dependencies.
- **NEVER** install AI-suggested packages without verifying them on npmjs.com — existence alone proves nothing (slopsquatting; checklist in `ai-agent-security.md` Section 7).
- Run **ESLint** with `eslint-plugin-security` and `eslint-plugin-security-node` on every pull request.

```jsonc
// ✅ DO — package.json with exact versions
{
  "dependencies": {
    "express": "5.3.0",
    "zod": "4.6.7",
    "bcrypt": "6.0.0",
    "prisma": "7.10.1"
  }
}
```

```bash
# ✅ DO — in CI
npm ci
npm audit --audit-level=high
npx eslint . --ext .ts
```

---

## 14. EXPRESS / FASTIFY HARDENING

- **ALWAYS** use **`helmet`** to set secure HTTP headers automatically.
- **ALWAYS** implement rate limiting with **`express-rate-limit`** or **`@fastify/rate-limit`**.
- **NEVER** expose the `X-Powered-By` header — disable it explicitly.
- Validate `Content-Type` headers before parsing request bodies.
- Set explicit body size limits to prevent DoS via large payloads.

```typescript
// ✅ DO — Express hardening
import express from "express";
import helmet from "helmet";
import { rateLimit } from "express-rate-limit";

const app = express();

app.use(helmet()); // sets CSP, HSTS, X-Frame-Options, etc.
app.disable("x-powered-by");

app.use(express.json({ limit: "100kb" })); // body size limit

app.use(
  rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    limit: 100,                // max 100 requests per window (`max` is deprecated since v7)
    standardHeaders: true,
    legacyHeaders: false,
  })
);

// ❌ DON'T
app.use(express.json()); // no size limit — DoS risk
// missing helmet() — no security headers
```

---

## 15. AI-ASSISTED CODE — TYPESCRIPT SPECIFIC

- AI frequently suggests `eval()` or `new Function()` — **always** replace with safe alternatives.
- AI may suggest `any` types for external data — **always** use `unknown` and validate with Zod.
- AI may suggest `exec()` with template literals — **always** replace with `execFile()` + argument array.
- AI may suggest `Object.assign(target, req.body)` — **always** validate with Zod first.
- AI may suggest `Math.random()` for tokens — **always** replace with `crypto.randomBytes()`.
- AI may suggest `jwt.verify()` without specifying `algorithms` — **always** add explicit algorithm.
- AI may suggest `md5` or `sha1` for passwords — **always** use `bcrypt` or `argon2`.
- **NEVER** install AI-suggested npm packages without verifying them on npmjs.com.
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 16. ABSOLUTE DON'TS — TYPESCRIPT / NODE.JS

| ❌ Never Use | Reason |
| --- | --- |
| `eval()` / `new Function()` with dynamic input | Code Injection (CWE-95) |
| `any` for external / user-controlled data | Bypasses type safety |
| `child_process.exec()` / `shell: true` with user input | Command Injection (CWE-78) |
| String-interpolated SQL / NoSQL queries | Injection (CWE-89 / CWE-943) |
| `Object.assign()` / `deepmerge` with unvalidated input | Prototype Pollution (CWE-1321) |
| `__proto__`, `constructor`, `prototype` as object keys | Prototype Pollution (CWE-1321) |
| `Math.random()` for security tokens | Not cryptographically secure |
| MD5 / SHA-1 for password hashing | Broken cryptography |
| `jwt.verify()` without explicit `algorithms` | Algorithm confusion attack |
| `alg: none` in JWT | Authentication bypass |
| JWTs stored in `localStorage` | XSS token theft |
| `path.join()` with user input without boundary check | Path Traversal (CWE-22) |
| Outbound `fetch()` to user-supplied URLs | SSRF (CWE-918) |
| `req.body` / `req.query` without Zod validation | Unvalidated input |
| Open version ranges in `package.json` (`^`, `~`) | Supply chain risk |
| `npm install` in CI (use `npm ci`) | Lockfile bypass |
| Missing `helmet()` in Express/Fastify | Missing security headers |
| No body size limit on `express.json()` | DoS via large payload |
| Unverified AI-suggested npm packages | Slopsquatting / typosquatting |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25*
