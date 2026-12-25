# REST / GraphQL / gRPC API Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when API design, REST endpoints,
> GraphQL schemas, or gRPC services are in scope.
> Global security rules always apply — see `security.md`.
> Applies to all languages and all supported API frameworks
> (Express, FastAPI, ASP.NET Core, Laravel, Spring Boot, Apollo, etc.).
> Last reviewed: 2026-12-25 (Sections 9 and 12); 2026-12-23 (Sections 2, 5, 13 and 14)

---

## 1. GENERAL RULES

- **NEVER** expose internal implementation details through API responses — CWE-209.
- **ALWAYS** authenticate and authorize every non-public endpoint — CWE-306, CWE-862.
- **NEVER** trust client-supplied data — validate and sanitize all input — CWE-20.
- **ALWAYS** enforce rate limiting on all endpoints — CWE-770.
- **NEVER** expose sensitive data in URLs, query parameters, or logs — CWE-598.
- **ALWAYS** version your API and deprecate old versions with a defined sunset policy.
- **ALWAYS** enforce HTTPS — never allow plaintext HTTP in staging or production.
- **NEVER** return stack traces, internal error messages, or database errors to the client — CWE-209.
- Run **automated API security scanning** (e.g., OWASP ZAP, 42Crunch, Burp Suite) in the CI/CD pipeline.

---

## 2. AUTHENTICATION & AUTHORIZATION (CWE-306, CWE-862, CWE-863)

- **ALWAYS** require authentication on every non-public endpoint.
- **ALWAYS** enforce authorization checks — verify the authenticated user owns or has access to the requested resource.
- **NEVER** rely on obscurity (hidden endpoints, non-standard ports) as a security control.
- **NEVER** perform authorization checks only on the client side.
- **ALWAYS** use middleware/guards for auth — never inline ad-hoc checks scattered across handlers.
- **NEVER** make a check depend on whether its configuration exists (`if (secret && …)`): a missing secret,
  policy or allowlist must stop the start or deny the request, never switch the check off (`security.md` 3.4).
  This applies especially to endpoints for schedulers, webhooks and other machines.
- For detailed authentication rules see `auth-security.md`.

```python
# ✅ DO — FastAPI: dependency-based auth on every protected route
from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")


async def get_current_user(token: Annotated[str, Depends(oauth2_scheme)]) -> User:
    user = verify_token(token)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]  # reusable, FastAPI's recommended style


@app.get("/users/me")
async def read_me(current_user: CurrentUser):
    return current_user

# ❌ DON'T — no auth on sensitive endpoint
@app.get("/users/me")
async def read_me():
    return get_user_from_db()
```

```javascript
// ✅ DO — Express: auth middleware applied globally to protected routes
import { verifyToken } from "./auth.js";

const authMiddleware = (req, res, next) => {
  const token = req.headers.authorization?.split(" ")[1];
  const user = verifyToken(token);
  if (!user) return res.status(401).json({ error: "Unauthorized" });
  req.user = user;
  next();
};

router.use("/api/v1/protected", authMiddleware);

// ❌ DON'T — auth check only in one handler, skipped elsewhere
app.get("/api/v1/admin/users", (req, res) => {
  // no auth check — anyone can call this
  res.json(getAllUsers());
});
```

```javascript
// ✅ DO — endpoint for a scheduler, protected by a shared secret; a missing secret stops the start
import { createHash, timingSafeEqual } from "node:crypto";

const schedulerSecret = process.env.SCHEDULER_SECRET;
if (!schedulerSecret || schedulerSecret.length < 32) {
  throw new Error("SCHEDULER_SECRET must be set (at least 32 characters)"); // fail at startup
}
// Hash both sides to equal-length digests so timingSafeEqual can compare them in constant time
const expected = createHash("sha256").update(`Bearer ${schedulerSecret}`).digest();

export function isScheduler(authorizationHeader) {
  const given = createHash("sha256").update(authorizationHeader ?? "").digest();
  return timingSafeEqual(given, expected);
}

router.post("/api/v1/jobs/cleanup", (req, res) => {
  if (!isScheduler(req.headers.authorization)) return res.status(401).end();
  runCleanup();
  res.status(204).end();
});

// ❌ DON'T — a missing secret switches the check off
const secret = process.env.SCHEDULER_SECRET;
if (secret && req.headers.authorization !== `Bearer ${secret}`) {
  return res.status(401).end(); // SCHEDULER_SECRET unset → every caller gets through
}
```

```csharp
// ✅ DO — ASP.NET Core: [Authorize] on controllers/actions, ownership enforced in the query
[ApiController]
[Route("api/v1/[controller]")]
[Authorize]  // applied to entire controller
public class UsersController : ControllerBase
{
    [HttpGet("{id}")]
    public async Task<IActionResult> GetUser(int id)
    {
        // WHERE Id = @id AND OwnerId = @ownerId — foreign and missing records look identical
        var user = await _userService.GetForOwnerAsync(id, ownerId: User.GetUserId());
        if (user is null)
            return NotFound();  // 404, not 403: do not reveal that the record exists
        return Ok(user);
    }
}

// ❌ DON'T — no [Authorize], no ownership check
[HttpGet("{id}")]
public async Task<IActionResult> GetUser(int id)
{
    return Ok(await _userService.GetByIdAsync(id));  // any user can fetch any record
}
```

### 2.1 Inbound webhooks

A webhook endpoint is public by design: anyone who knows the URL can send a request that looks like
the provider's. The signature is the only proof of origin.

- **ALWAYS** verify the provider's signature on every webhook request before using its content.
  Compute it over the **raw body exactly as received** — parsing and re-serializing JSON changes the
  bytes — and compare in constant time. Reject requests with a missing, malformed or invalid signature.
- **ALWAYS** reject replays: check the signed timestamp against a short window (minutes, in both
  directions) and store the IDs of processed events at least that long, so that a repeated event is
  ignored. Process events idempotently.
- **NEVER** treat fields in the payload (sender phone number, e-mail address, user or account ID) as
  identity until the signature has been verified — before that, they are whatever the caller wrote.
- Use the scheme the provider documents. Where you send webhooks yourself, follow an open
  specification such as [Standard Webhooks](https://github.com/standard-webhooks/standard-webhooks)
  instead of inventing one.
- Keep the signing secret in the secrets manager, one per endpoint, and rotate it like any other
  credential; accept the old and the new signature only during the rotation. A missing secret stops
  the start (see above).
- In frameworks that parse the body automatically, read the raw bytes for the webhook route
  (e.g., `express.raw({ type: "application/json" })` instead of `express.json()`).

```python
# ✅ DO — verify a webhook signature (Standard Webhooks scheme, HMAC-SHA256) before using the body
import base64
import binascii
import hashlib
import hmac
import os
import time
from collections.abc import Mapping

TOLERANCE_SECONDS = 300  # reject older or future-dated requests (replay)

_secret = os.environ.get("WEBHOOK_SECRET", "")
if not _secret.startswith("whsec_"):
    raise RuntimeError("WEBHOOK_SECRET must be set")  # stop the start, never skip the check
try:
    _key = base64.b64decode(_secret.removeprefix("whsec_"), validate=True)
except binascii.Error as exc:
    raise RuntimeError("WEBHOOK_SECRET is not valid base64") from exc


def verify_webhook(headers: Mapping[str, str], raw_body: bytes) -> str:
    """Return the message ID if the request is authentic; raise PermissionError otherwise.

    headers must be case-insensitive (as in most frameworks); raw_body are the bytes as received.
    """
    msg_id = headers.get("webhook-id", "")
    timestamp = headers.get("webhook-timestamp", "")
    signatures = headers.get("webhook-signature", "")
    if not msg_id or not (timestamp.isascii() and timestamp.isdigit()) or not signatures:
        raise PermissionError("missing or malformed signature headers")
    if abs(time.time() - int(timestamp)) > TOLERANCE_SECONDS:
        raise PermissionError("timestamp outside tolerance")
    signed = f"{msg_id}.{timestamp}.".encode() + raw_body
    expected = base64.b64encode(hmac.new(_key, signed, hashlib.sha256).digest())
    for entry in signatures.split(" "):  # several signatures during secret rotation
        version, _, value = entry.partition(",")
        if version == "v1" and hmac.compare_digest(value.encode(), expected):
            return msg_id
    raise PermissionError("invalid signature")


# Caller: verify first, then de-duplicate, then act on the content
msg_id = verify_webhook(request.headers, raw_body)
if already_processed(msg_id):  # IDs kept for at least TOLERANCE_SECONDS
    return 204
event = json.loads(raw_body)

# ❌ DON'T — sender taken from the unverified payload, signature over re-serialized JSON
event = json.loads(raw_body)
user = find_user(event["from"])  # anyone can post any sender
expected = hmac.new(key, json.dumps(event).encode(), hashlib.sha256).hexdigest()
if headers["x-signature"] == expected:  # other bytes than signed; == is not constant time
    ...
```

---

## 3. INPUT VALIDATION & SANITIZATION (CWE-20)

- **ALWAYS** validate all incoming data: type, length, format, range, and allowed values.
- **NEVER** trust client-supplied IDs, enum values, or flags without server-side validation.
- **ALWAYS** reject requests that fail validation with `400 Bad Request` — never silently coerce.
- **NEVER** use client-supplied data directly in file paths, shell commands, or system calls — CWE-22, CWE-78.
- **ALWAYS** validate `Content-Type` headers and reject unexpected media types.
- Use a schema validation library — do not write manual validation logic for complex inputs.

```python
# ✅ DO — FastAPI + Pydantic: schema-based validation
from pydantic import BaseModel, EmailStr, constr

class CreateUserRequest(BaseModel):
    email: EmailStr
    username: constr(min_length=3, max_length=32, pattern=r"^[a-zA-Z0-9_]+$")
    age: int  # Field(ge=0, le=150)

@app.post("/users")
async def create_user(body: CreateUserRequest):
    ...

# ❌ DON'T — no validation, raw dict access
@app.post("/users")
async def create_user(request: Request):
    body = await request.json()
    create_in_db(body["email"], body["username"])
```

```javascript
// ✅ DO — Express + Zod: schema validation middleware
import { z } from "zod";

const CreateUserSchema = z.object({
  email: z.email(),
  username: z.string().min(3).max(32).regex(/^[a-zA-Z0-9_]+$/),
  age: z.number().int().min(0).max(150),
});

app.post("/api/v1/users", (req, res) => {
  const result = CreateUserSchema.safeParse(req.body);
  if (!result.success) return res.status(400).json({ error: z.treeifyError(result.error) });
  createUser(result.data);
});

// ❌ DON'T
app.post("/api/v1/users", (req, res) => {
  createUser(req.body.email, req.body.username);  // no validation
});
```

```csharp
// ✅ DO — ASP.NET Core: Data Annotations + ModelState validation
public class CreateUserRequest
{
    [Required]
    [EmailAddress]
    public string Email { get; set; }

    [Required]
    [StringLength(32, MinimumLength = 3)]
    [RegularExpression(@"^[a-zA-Z0-9_]+$")]
    public string Username { get; set; }
}

[HttpPost]
public IActionResult CreateUser([FromBody] CreateUserRequest request)
{
    if (!ModelState.IsValid) return BadRequest(ModelState);
    // … create the user
    return Ok();
}
```

---

## 4. BROKEN OBJECT LEVEL AUTHORIZATION — BOLA / IDOR (CWE-862)

BOLA (also known as IDOR) is the #1 API vulnerability — always verify
that the authenticated user is authorized to access the specific object
being requested, not just that they are authenticated.

- **ALWAYS** check resource ownership on every request — authentication alone is not enough.
- **NEVER** use sequential or predictable IDs for sensitive resources — use UUIDs.
- **NEVER** expose internal database IDs directly in the API response if avoidable.
- **ALWAYS** perform the ownership check server-side — never trust client-supplied ownership claims.
- **ALWAYS** answer `404` for objects that exist but belong to someone else — a `403` tells an attacker
  which IDs exist. Enforce ownership in the query itself where possible.

```python
# ✅ DO — ownership enforced in the query; foreign and missing orders look identical (Python)
@app.get("/orders/{order_id}")
async def get_order(order_id: UUID, current_user: CurrentUser):
    # SELECT … WHERE id = :order_id AND owner_id = :owner_id
    order = await get_order_for_owner(order_id, owner_id=current_user.id)
    if order is None:
        raise HTTPException(status_code=404)  # 404, not 403: do not reveal that the order exists
    return order

# ❌ DON'T — authenticated but no ownership check
@app.get("/orders/{order_id}")
async def get_order(order_id: int, current_user: CurrentUser):
    return await get_order_by_id(order_id)  # any user can fetch any order
```

```javascript
// ✅ DO — ownership check (Node.js)
app.get("/api/v1/orders/:orderId", authMiddleware, async (req, res) => {
  // ownership in the query: foreign and missing orders are indistinguishable
  const order = await Order.findOne({ _id: req.params.orderId, ownerId: req.user.id });
  if (!order) return res.status(404).json({ error: "Not found" });
  res.json(order);
});

// ❌ DON'T
app.get("/api/v1/orders/:orderId", authMiddleware, async (req, res) => {
  res.json(await Order.findById(req.params.orderId));  // no ownership check
});
```

---

## 5. RATE LIMITING & THROTTLING (CWE-770)

- **ALWAYS** apply rate limiting to all endpoints — especially authentication, registration, and password reset.
- **ALWAYS** apply stricter limits to sensitive endpoints (login, OTP, password reset).
- **NEVER** rely solely on client IP for rate limiting — authenticated rate limiting per user is stronger.
- **ALWAYS** return `429 Too Many Requests` with a `Retry-After` header.
- Use a distributed rate limiter (e.g., Redis-backed) in multi-instance deployments.
- **NEVER** take the client IP from `X-Forwarded-For`, `Forwarded` or similar headers unless the request
  came through a proxy you trust. The client can send these headers itself: whoever rotates a fake
  first entry gets a fresh limit on every request. Use the entry your own proxy added — counted from the
  right — and make the application reachable only through that proxy.
- **ALWAYS** configure the trusted proxies in the framework instead of parsing the header yourself: the
  number of proxy hops or their addresses (Express `trust proxy`, ASP.NET Core `ForwardedHeadersOptions`
  with `KnownProxies` / `KnownNetworks`, Werkzeug `ProxyFix(x_for=1)`). Behind a proxy **without** this
  setting, every client has the proxy's address — one client exhausts the limit for all.
- The same applies wherever the client IP is used for a decision or recorded as evidence: IP allowlists,
  bans, geo rules and audit logs.

```javascript
// ✅ DO — Express: rate limiting with express-rate-limit + Redis store
import { rateLimit } from "express-rate-limit";
import { RedisStore } from "rate-limit-redis";

// Exactly one reverse proxy in front of the app: req.ip is the address that proxy added.
// Use the proxy's address or subnet instead of a count if the path can differ.
app.set("trust proxy", 1);

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,  // 15 minutes
  limit: 10,                  // 10 attempts per window (`max` is deprecated since v7)
  standardHeaders: true,
  legacyHeaders: false,
  // node-redis v4+: rate-limit-redis takes a sendCommand function, not the client
  store: new RedisStore({ sendCommand: (...args) => redisClient.sendCommand(args) }),
  handler: (req, res) =>
    res.status(429).json({ error: "Too many requests. Please try again later." }),
});

app.post("/api/v1/auth/login", authLimiter, loginHandler);

// ❌ DON'T — no rate limiting on auth endpoint
app.post("/api/v1/auth/login", loginHandler);

// ❌ DON'T — trusts every X-Forwarded-For entry: req.ip is the client-supplied first one
app.set("trust proxy", true);
```

```python
# ✅ DO — FastAPI: rate limiting with slowapi
from slowapi import Limiter
from slowapi.util import get_remote_address

limiter = Limiter(key_func=get_remote_address)

@app.post("/auth/login")
@limiter.limit("10/15minutes")
async def login(request: Request, body: LoginRequest):
    ...
```

```csharp
// ✅ DO — ASP.NET Core 7+: built-in rate limiting middleware
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;  // default is 503
    options.AddFixedWindowLimiter("auth", config =>
    {
        config.PermitLimit = 10;
        config.Window = TimeSpan.FromMinutes(15);
        config.QueueProcessingOrder = QueueProcessingOrder.OldestFirst;
        config.QueueLimit = 0;
    });
});

app.UseRateLimiter();  // without the middleware, RequireRateLimiting has no effect

app.MapPost("/api/v1/auth/login", LoginHandler)
   .RequireRateLimiting("auth");
```

---

## 6. SENSITIVE DATA IN RESPONSES (CWE-213, CWE-359)

- **NEVER** return fields the client does not need — apply response filtering per role.
- **NEVER** return passwords, hashed passwords, internal IDs, or secret keys in API responses.
- **NEVER** return PII (email, phone, address) unless explicitly required by the use case.
- **ALWAYS** use dedicated response DTOs/serializers — never return raw ORM model objects.
- **NEVER** include sensitive data in redirect URLs or query parameters — CWE-598.

```python
# ✅ DO — FastAPI: response model excludes sensitive fields
from pydantic import BaseModel

class UserResponse(BaseModel):
    id: UUID
    username: str
    created_at: datetime
    # password_hash, email, internal_flags — excluded

@app.get("/users/{user_id}", response_model=UserResponse)
async def get_user(user_id: UUID):
    return await get_user_by_id(user_id)

# ❌ DON'T — returns raw ORM object including password_hash
@app.get("/users/{user_id}")
async def get_user(user_id: UUID):
    return await get_user_by_id(user_id)  # exposes all fields
```

```javascript
// ✅ DO — explicit field selection in response (Node.js)
app.get("/api/v1/users/:id", authMiddleware, async (req, res) => {
  const user = await User.findById(req.params.id)
    .select("id username createdAt -_id");  // explicit fields only
  res.json(user);
});

// ❌ DON'T
app.get("/api/v1/users/:id", authMiddleware, async (req, res) => {
  res.json(await User.findById(req.params.id));  // returns passwordHash, tokens, etc.
});
```

---

## 7. HTTP SECURITY HEADERS

- **ALWAYS** set security headers on all API responses.
- **NEVER** expose the server technology stack via `Server` or `X-Powered-By` headers.
- Use a security header middleware — do not set headers manually per route.

| Header | Required Value |
| --- | --- |
| `Content-Security-Policy` | Strict policy — no `unsafe-inline`, no `unsafe-eval` |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains; preload` |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Referrer-Policy` | `no-referrer` or `strict-origin-when-cross-origin` |
| `Permissions-Policy` | Restrict unused browser features |
| `Cache-Control` | `no-store` for sensitive endpoints |
| `Server` | Remove or set to a non-descriptive value |
| `X-Powered-By` | Remove entirely |

```javascript
// ✅ DO — Express: Helmet for security headers
import helmet from "helmet";

app.use(helmet({
  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      objectSrc: ["'none'"],
      upgradeInsecureRequests: [],
    },
  },
  referrerPolicy: { policy: "no-referrer" },
}));
app.disable("x-powered-by");
```

```csharp
// ✅ DO — ASP.NET Core: security headers middleware
// Removing "Server" in middleware has no effect — Kestrel adds it later. Disable it at the source:
builder.WebHost.ConfigureKestrel(options => options.AddServerHeader = false);

app.Use(async (context, next) =>
{
    context.Response.Headers.Append("X-Content-Type-Options", "nosniff");
    context.Response.Headers.Append("X-Frame-Options", "DENY");
    context.Response.Headers.Append("Referrer-Policy", "no-referrer");
    context.Response.Headers.Append(
        "Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
    await next();
});
```

---

## 8. CORS — CROSS-ORIGIN RESOURCE SHARING

- **NEVER** use wildcard `*` for `Access-Control-Allow-Origin` on authenticated APIs.
- **ALWAYS** maintain an explicit allowlist of permitted origins.
- **NEVER** reflect the `Origin` header back without validation.
- **NEVER** allow `Access-Control-Allow-Credentials: true` with a wildcard origin.
- Restrict allowed methods and headers to only what is required.

```javascript
// ✅ DO — Express: strict CORS allowlist
import cors from "cors";

const ALLOWED_ORIGINS = [
  "https://app.example.com",
  "https://admin.example.com",
];

app.use(cors({
  origin: (origin, callback) => {
    if (!origin || ALLOWED_ORIGINS.includes(origin)) {
      callback(null, true);
    } else {
      callback(new Error("CORS policy violation"));
    }
  },
  credentials: true,
  methods: ["GET", "POST", "PUT", "DELETE"],
  allowedHeaders: ["Content-Type", "Authorization"],
}));

// ❌ DON'T
app.use(cors({ origin: "*", credentials: true }));  // wildcard + credentials = invalid + insecure
```

---

## 9. GRAPHQL SECURITY

- **NEVER** expose the GraphQL schema introspection endpoint in production — and open it only for the
  exact development value. Apollo Server opens introspection and returns stack traces by default; only
  `NODE_ENV=production` turns both off, a missing or misspelled value does not (`security.md` Section 3.4).
- Closing introspection only hides the schema. Validation errors still reveal field names
  ("Did you mean …?"), so return generic messages and rely on authorization, not on secrecy.
- **NEVER** expose internal resolver errors to the client.
- **ALWAYS** apply authentication and authorization at the resolver level — not just at the gateway.
- **ALWAYS** limit every operation in all four ways. Each limit alone leaves an attack open:

| Limit | Stops |
| --- | --- |
| Length of the query text, in tokens | Very long documents that keep the parser busy |
| Number of fields, **including aliases** and expanded fragments | One field requested hundreds of times under different names; fragments that multiply each other (1,150 characters caused 524,287 resolver calls, tested) |
| Cost: nesting times page size, calculated with the variables of the request | Lists inside lists, `first: 1000000` |
| Maximum page size, enforced in the resolver | Expensive fields the cost estimate gets wrong |

- **ALWAYS** count login, password reset and one-time code attempts in the resolver, per account — not per
  HTTP request (CWE-307). Aliases put many attempts into one request, which a request-based rate limit
  (Section 5) counts once. For the same reason, charge other operations by their calculated cost, against
  a budget per client.
- **ALWAYS** test the limits with attack queries: many aliases, nested lists, fragments, a huge page size
  passed as a variable. A limit that does not count one of them fails silently — some cost packages treat
  repeated fields as one and let 300 aliased list queries pass a limit of 1000 (tested).
- If only your own clients use the API, accept nothing but operations registered at build time (*trusted
  documents*, *persisted operations*). **Automatic** persisted queries are a cache, not an allowlist: the
  server stores and runs every query it receives.
- **ALWAYS** validate and sanitize all GraphQL input arguments.

```javascript
// ✅ DO — Apollo Server: closed by default; limits on length, number of fields and cost
import { ApolloServer } from "@apollo/server";
import { GraphQLError, getNullableType, isListType } from "graphql";
import { getComplexity } from "graphql-query-complexity";

const MAX_COST = 1000;

const costLimit = {
  async requestDidStart() {
    return {
      // Runs before the first resolver and knows the variables — a static validation rule does not
      async didResolveOperation({ request, document, schema }) {
        const costOf = ({ type, field, args, childComplexity }) => {
          const own = type === schema.getMutationType() ? 200 : 1;  // at most five mutations per request
          const fallback = isListType(getNullableType(field.type)) ? 100 : 1;  // list without a page size
          // "first" is the paging argument of this schema. A negative value must not lower the total.
          return own + Math.max(args.first ?? fallback, 1) * childComplexity;
        };
        const cost = getComplexity({
          schema,
          query: document,
          variables: request.variables,
          operationName: request.operationName,
          estimators: [costOf],
        });
        if (cost > MAX_COST) throw new GraphQLError("Query too complex.");
      },
    };
  },
};

const server = new ApolloServer({
  schema,
  introspection: process.env.NODE_ENV === "development",  // missing or misspelled: closed
  includeStacktraceInErrorResponses: false,
  // Needs graphql 16.15 / 17.1 or newer. Older versions ignore this name silently: use maxTokens there
  parseOptions: { maxLexicalTokens: 1000 },
  maxRecursiveSelections: 200,  // fields, including aliases and expanded fragments; off by default
  plugins: [costLimit],
  formatError: (formattedError, error) => {
    console.error(error);
    return { message: "The request could not be processed." };  // also hides "Did you mean …?"
  },
});

// ❌ DON'T
const server = new ApolloServer({
  schema,
  introspection: process.env.NODE_ENV !== "production",   // open when the variable is missing
  validationRules: [depthLimit(5)],                       // depth only: 300 aliased logins in one request
});
```

Take the numbers from your largest real operation, not from this example.

---

## 10. gRPC SECURITY

- **ALWAYS** enforce mutual TLS (mTLS) for service-to-service gRPC communication.
- **ALWAYS** authenticate callers using interceptors — never skip auth in internal services.
- **NEVER** expose gRPC services directly to the public internet without a gateway.
- **ALWAYS** validate all protobuf message fields server-side.
- **ALWAYS** set deadlines on all gRPC calls to prevent resource exhaustion.

```python
# ✅ DO — gRPC server with TLS and auth interceptor (Python)
import grpc
from grpc import ssl_server_credentials

def auth_interceptor(continuation, handler_call_details):
    metadata = dict(handler_call_details.invocation_metadata)
    token = metadata.get("authorization", "").removeprefix("Bearer ")
    if not verify_token(token):
        context.abort(grpc.StatusCode.UNAUTHENTICATED, "Invalid token")
    return continuation(handler_call_details)

server = grpc.server(
    futures.ThreadPoolExecutor(max_workers=10),
    interceptors=[auth_interceptor],
)
server.add_secure_port(
    "[::]:50051",
    ssl_server_credentials([(private_key, certificate_chain)])
)

# ❌ DON'T
server = grpc.server(futures.ThreadPoolExecutor(max_workers=10))
server.add_insecure_port("[::]:50051")  # no TLS, no auth
```

---

## 11. API VERSIONING & DEPRECATION

- **ALWAYS** version APIs from the first release — `/api/v1/`.
- **NEVER** make breaking changes to an existing API version.
- **ALWAYS** publish a deprecation notice with a defined sunset date before removing a version.
- **ALWAYS** return a `Deprecation` and `Sunset` header on deprecated endpoints.
- Maintain at least one previous major version during the transition period.

```javascript
// ✅ DO — deprecation headers on sunset endpoints
app.use("/api/v1/legacy-endpoint", (req, res, next) => {
  res.set("Deprecation", "true");
  res.set("Sunset", "Sat, 31 Dec 2025 23:59:59 GMT");
  res.set("Link", '<https://api.example.com/api/v2/new-endpoint>; rel="successor-version"');
  next();
});
```

---

## 12. ERROR HANDLING (CWE-209)

- **NEVER** return stack traces, internal error messages, or database errors to the client.
- **ALWAYS** log the error internally and return a generic message externally — log type, status and
  correlation ID; log exception text only where it cannot contain secrets or personal data
  (`logging-security.md` Section 3.1).
- **NEVER** pass on the error codes of the database or the network stack. `23505` (unique violation) tells a
  stranger that an e-mail address is registered, `ECONNREFUSED` that a service behind the API is down.
- **ALWAYS** use consistent error response shapes across the entire API.
- **ALWAYS** use appropriate HTTP status codes — never return `200 OK` for errors.

```javascript
// ✅ DO — consistent error shape, no internal details (Node.js)
app.use((err, req, res, next) => {
  console.error(err);  // internal log only
  res.status(err.status ?? 500).json({
    error: {
      code: (err.expose && err.code) || "INTERNAL_ERROR",  // only codes the API defined itself
      message: err.expose ? err.message : "An internal error occurred.",
    },
  });
});

// ❌ DON'T
app.use((err, req, res, next) => {
  res.status(500).json({ error: err.message, stack: err.stack });  // leaks internals
});
```

### 12.1 Consuming APIs — check the status before the body (CWE-754)

An expired token, a missing permission or a rate limit often comes back as `401`, `403` or `429`
with an empty or unexpected body. Code that only parses the body reads that as "no data" — a sync
silently stops, a monitoring check stays green, a log reader reports "nothing new".

- **ALWAYS** check the HTTP status of every response before using its body — `fetch` does not throw
  on `4xx`/`5xx`.
- **NEVER** treat an error response as an empty result: fail with an error that names the status,
  and log status and endpoint — not the token or the response body.
- **ALWAYS** handle an expired session explicitly: refresh the token once and retry, or fail —
  never keep running on an empty result.

```javascript
// ✅ DO — an error status fails loudly (Node.js 18+, browsers)
async function fetchEntries(url, token) {
  const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
  if (!res.ok) {
    throw new Error(`GET ${new URL(url).pathname} failed: HTTP ${res.status}`);
  }
  return res.json();
}

// ❌ DON'T — an expired token (401, empty body) looks like "no new entries"
async function fetchEntriesUnchecked(url, token) {
  const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
  const text = await res.text();
  return text ? JSON.parse(text) : [];
}
```

---

## 13. AI-ASSISTED CODE — API SPECIFIC

- AI frequently omits authorization checks — **always** verify every endpoint has auth + ownership checks.
- AI may suggest `cors({ origin: "*" })` — **always** replace with an explicit allowlist.
- AI may omit rate limiting — **always** add rate limiting to auth and sensitive endpoints.
- AI may return raw ORM objects — **always** use response DTOs to filter sensitive fields.
- AI may enable GraphQL introspection unconditionally or for "everything but production" — **always** open
  it only for the exact development value.
- AI may suggest insecure gRPC without TLS — **always** enforce mTLS for service-to-service.
- AI may suggest sequential integer IDs for resources — **always** use UUIDs for sensitive resources.
- AI often writes webhook handlers that parse the payload and act on it without checking the signature —
  **always** add the verification and a test with a forged request.
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 14. ABSOLUTE DON'TS — API SECURITY

| ❌ Never Use | Reason |
| --- | --- |
| Unauthenticated access to non-public endpoints | Missing authentication (CWE-306) |
| Missing ownership checks on resource access | BOLA / IDOR (CWE-862) |
| No input validation on API inputs | Injection, logic bypass (CWE-20) |
| No rate limiting on auth/sensitive endpoints | Brute force, DoS (CWE-770) |
| Client IP from `X-Forwarded-For` without a trusted-proxy setting | Rate limits, bans and allowlists bypassed (CWE-348) |
| Raw ORM objects in API responses | Sensitive field exposure (CWE-213) |
| Stack traces or DB errors in responses | Information disclosure (CWE-209) |
| Using a response body without checking the status | Expired credentials silently read as "no data" (CWE-754) |
| `Access-Control-Allow-Origin: *` with credentials | CORS misconfiguration |
| GraphQL introspection enabled in production, or when `NODE_ENV` is missing | Schema enumeration |
| No limits on length, number of fields and cost in GraphQL | DoS via nested queries, brute force via aliases (CWE-770, CWE-307) |
| Insecure gRPC without mTLS | Man-in-the-middle, unauthenticated access |
| Sensitive data in URLs or query parameters | Logged credential exposure (CWE-598) |
| Missing `Strict-Transport-Security` header | Downgrade attacks |
| `X-Powered-By` / `Server` headers exposed | Technology fingerprinting |
| Breaking changes in existing API versions | Client breakage, forced insecure fallback |
| Sequential integer IDs for sensitive resources | IDOR enumeration (CWE-862) |
| Webhook payload used before the signature is verified | Forged events and sender identities (CWE-345) |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25*
