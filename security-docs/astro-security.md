# Astro Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when Astro code is in scope.
> Global security rules always apply — see `security.md`.
> Configuration, CSP, middleware and Zod examples tested with Astro 7.4.7 (static output; examples that
> need an adapter were checked against the config schema only). Last reviewed: 2026-11-28
> (Semgrep call in Section 12: 2026-12-25)

---

## 1. GENERAL RULES

- **ALWAYS** use Astro **5.15.8+** — earlier versions contain patched XSS and source-code-exposure CVEs.
- **ALWAYS** keep Astro and all integrations up to date — run `npm audit` and `npx astro check` in CI/CD.
- **ALWAYS** use **SSR mode** (`output: 'server'`) for any route that handles authentication, sessions, or sensitive data.
- **NEVER** expose secrets to the client — only variables prefixed with `PUBLIC_` may be used in client-side code.
- **ALWAYS** validate and sanitize all user input server-side — never trust client-supplied data.
- **ALWAYS** type `Astro.locals` — define the `App.Locals` interface in `env.d.ts`.
- Run **`npm audit`** and **Semgrep** in CI/CD — fail on High/Critical findings.
- **NEVER** disable TypeScript strict mode — use `strict: true` in `tsconfig.json`.

```typescript
// ✅ DO — astro.config.mjs: SSR mode + CSRF + trusted hosts
import { defineConfig } from 'astro/config';
import node from '@astrojs/node';   // output: 'server' needs an adapter — the build fails without one

export default defineConfig({
  output: 'server',
  adapter: node({ mode: 'standalone' }),
  security: {
    checkOrigin: true,          // built-in CSRF origin check (default: true)
    allowedDomains: [           // trusted host allowlist (prevents host-header injection)
      // objects, not URL strings — a string fails config validation ("Expected type object")
      { hostname: 'myapp.example.com', protocol: 'https' },
    ],
  },
});

// ❌ DON'T — static output for authenticated routes
export default defineConfig({
  output: 'static',   // no server-side auth possible
});
```

```typescript
// ✅ DO — env.d.ts: type Astro.locals
/// <reference types="astro/client" />

declare namespace App {
  interface Locals {
    user: {
      id:    string;
      role:  'admin' | 'editor' | 'viewer';
      email: string;
    } | null;
    sessionId: string | null;
  }
}
```

---

## 2. ENVIRONMENT VARIABLES & SECRETS (CWE-312 / CWE-200)

- **NEVER** prefix secrets with `PUBLIC_` — they are inlined into client bundles at build time.
- **NEVER** use `import.meta.env` for runtime secrets in production — use `process.env` so container orchestration can inject them securely.
- **NEVER** commit `.env` files containing secrets to VCS — use `.env.example` with placeholder values.
- Use the `astro:env` module (Astro 5+) for type-safe, schema-validated environment variables.
- **NEVER** log environment variables — not even in development.
- Store production secrets in a secrets manager (Vault, AWS Secrets Manager, Azure Key Vault) — not in `.env` files.

```typescript
// ✅ DO — astro:env schema (Astro 5+) for type-safe secrets
// astro.config.mjs
import { defineConfig, envField } from 'astro/config';

export default defineConfig({
  env: {
    schema: {
      DATABASE_URL:  envField.string({ context: 'server', access: 'secret' }),
      API_SECRET:    envField.string({ context: 'server', access: 'secret' }),
      PUBLIC_SITE_URL: envField.string({ context: 'client', access: 'public' }),
    },
  },
});

// ✅ DO — use in server-side code only
import { DATABASE_URL, API_SECRET } from 'astro:env/server';

// ✅ DO — use in client-side code only (non-secret)
import { PUBLIC_SITE_URL } from 'astro:env/client';

// ❌ DON'T — expose secrets to client
const PUBLIC_API_SECRET = import.meta.env.PUBLIC_API_SECRET;  // visible in browser bundle

// ❌ DON'T — use import.meta.env for runtime secrets in production
const dbUrl = import.meta.env.DATABASE_URL;   // inlined at build time, not injectable
```

```bash
# ✅ DO — .env.example (committed to VCS)
DATABASE_URL=postgres://user:password@host:5432/dbname
API_SECRET=your-secret-here
PUBLIC_SITE_URL=https://myapp.example.com

# ❌ DON'T — .env with real secrets committed to VCS
DATABASE_URL=postgres://admin:S3cr3tP@ss@prod-db:5432/app
```

---

## 3. XSS — OUTPUT ESCAPING & set:html (CWE-79)

- Astro **auto-escapes** all template expressions `{variable}` — **never** bypass this.
- **NEVER** use `set:html` with user-supplied content — it disables escaping entirely.
- If `set:html` is required for trusted CMS content, sanitize with **`isomorphic-dompurify`** server-side first.
- **NEVER** use `innerHTML` in client-side scripts with user-supplied data.
- **NEVER** use `define:vars` to pass unsanitized user input to inline scripts.
- Be aware of **CVE-2024-47885** (ViewTransitions DOM clobbering) and **CVE-2025-64764** (server islands XSS) — update to Astro 5.15.8+.

```astro
---
// ✅ DO — auto-escaped template expression (safe by default)
const userName = Astro.locals.user?.email ?? '';
const cmsContent = await fetchCmsHtml();   // trusted CMS content

// ✅ DO — sanitize before set:html
import DOMPurify from 'isomorphic-dompurify';
const safeHtml = DOMPurify.sanitize(cmsContent, {
  ALLOWED_TAGS:  ['p', 'b', 'i', 'em', 'strong', 'a', 'ul', 'ol', 'li', 'br'],
  ALLOWED_ATTR:  ['href', 'title'],
  ALLOW_DATA_ATTR: false,
});
---

<!-- ✅ DO — auto-escaped (safe) -->
<p>Welcome, {userName}</p>

<!-- ✅ DO — sanitized CMS content -->
<div set:html={safeHtml} />

<!-- ❌ DON'T — raw user input in set:html -->
<div set:html={Astro.url.searchParams.get('bio')} />

<!-- ❌ DON'T — unsanitized CMS content -->
<div set:html={cmsContent} />
```

```astro
---
// ✅ DO — define:vars with safe, non-user-controlled values only
const config = {
  theme:   'dark',
  version: '1.0.0',
  // ❌ NEVER include user input here
};
---

<!-- ✅ DO — define:vars with server-controlled values -->
<script define:vars={{ config }}>
  console.log(config.theme);
</script>

<!-- ❌ DON'T — user input via define:vars (XSS via inline script) -->
<script define:vars={{ userBio: Astro.url.searchParams.get('bio') }}>
  document.getElementById('bio').textContent = userBio;
</script>
```

---

## 4. CONTENT SECURITY POLICY — CSP (CWE-79 / CWE-693)

- **ALWAYS** set a strict CSP — use Astro's native CSP API (`security.csp`, stable in Astro 7) or middleware.
- **NEVER** use `unsafe-inline` or `unsafe-eval` in CSP — use **nonces** or **hashes** instead.
- Use **nonces** for SSR (per-request random value) — use **hashes** for static output.
- Set CSP via middleware only for routes rendered **on demand** — see "Static output" below.
- Include `frame-ancestors 'none'` to prevent clickjacking.

**Static output (`output: 'static'` or prerendered routes).** Middleware runs once at build time, not
per request. Headers it sets are discarded, and a nonce it generates is written into the HTML — the
same value for every visitor, which defeats the nonce. For static sites:

- **ALWAYS** use `security.csp`: Astro hashes the scripts and styles it **processes** and writes the
  policy as a `<meta http-equiv="content-security-policy">` tag.
- **NEVER** rely on it for `is:inline` code: `is:inline` scripts and styles — and every `<script>` with
  an attribute such as `type="text/javascript"`, which makes it `is:inline` implicitly — get **no hash**
  and are blocked (tested). Remove the attribute so Astro processes the script, or add its hash via
  `scriptDirective.hashes`. JSON-LD (`type="application/ld+json"`) is data and needs no hash.
- **ALWAYS** check the built HTML: Astro can place the `<meta>` tag after inline scripts in `<head>`,
  and a `<meta>` CSP applies only to markup after it — such scripts run unchecked.
- **ALWAYS** send `frame-ancestors`, `X-Frame-Options`, HSTS and the other headers from the web server
  or CDN — a `<meta>` CSP cannot carry `frame-ancestors` (`html-security.md` Section 14).
- **ALWAYS** verify the headers on the **live** site (`curl -sI https://…`) — server or proxy
  configuration can silently drop them.
- **NEVER** use `style="…"` attributes on such pages — they are not hashed and are blocked.

```javascript
// ✅ DO — astro.config.mjs: hash-based CSP for static output
import { defineConfig } from 'astro/config';

export default defineConfig({
  security: {
    csp: {
      directives: [
        "default-src 'self'",
        "img-src 'self' data:",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
      ],
      // script-src / style-src are rejected here — use scriptDirective / styleDirective
      // external script origins, if any: scriptDirective: { resources: ["'self'", 'https://widget.example.com'] }
    },
  },
});
```

```typescript
// ✅ DO — CSP via middleware (src/middleware.ts)
import { defineMiddleware } from 'astro:middleware';
import { randomBytes } from 'node:crypto';

export const onRequest = defineMiddleware(async (context, next) => {
  const nonce = randomBytes(16).toString('base64');

  // Make nonce available to components
  context.locals.cspNonce = nonce;

  const response = await next();

  // ✅ DO — strict CSP with nonce
  response.headers.set(
    'Content-Security-Policy',
    [
      `default-src 'self'`,
      `script-src 'self' 'nonce-${nonce}'`,
      `style-src 'self' 'nonce-${nonce}'`,
      `img-src 'self' data: https://cdn.example.com`,
      `font-src 'self'`,
      `connect-src 'self'`,
      `object-src 'none'`,
      `base-uri 'self'`,
      `form-action 'self'`,
      `frame-ancestors 'none'`,
      `upgrade-insecure-requests`,
    ].join('; ')
  );

  // ✅ DO — additional security headers
  response.headers.set('X-Content-Type-Options',    'nosniff');
  response.headers.set('X-Frame-Options',           'DENY');
  response.headers.set('Referrer-Policy',           'strict-origin-when-cross-origin');
  response.headers.set('Permissions-Policy',        'geolocation=(), microphone=(), camera=()');
  response.headers.set(
    'Strict-Transport-Security',
    'max-age=31536000; includeSubDomains; preload'
  );

  return response;
});

// ❌ DON'T — no CSP or permissive CSP
response.headers.set('Content-Security-Policy', "default-src *; script-src 'unsafe-inline' 'unsafe-eval'");
```

```astro
---
// ✅ DO — use nonce in components
const nonce = Astro.locals.cspNonce;
---

<!-- ✅ DO — nonce on inline scripts (on-demand routes only; any attribute besides src makes
     the script is:inline, so Astro does not bundle it and keeps the nonce) -->
<script nonce={nonce}>
  console.log('trusted inline script');
</script>

<!-- Note: a plain <script> is processed by Astro and emitted as a module script. With a nonce
     policy from middleware it carries no nonce and is blocked; with security.csp Astro hashes it. -->
<script>
  console.log('bundled by Astro');
</script>
```

---

## 5. AUTHENTICATION & SESSION MANAGEMENT (CWE-384 / CWE-613 / CWE-287)

- **ALWAYS** implement authentication in **middleware** — protect routes before they render.
- **ALWAYS** store session tokens in **`HttpOnly; Secure; SameSite=Strict`** cookies — never in `localStorage`.
- **ALWAYS** validate the session server-side on every request — never trust client-side state alone.
- **ALWAYS** regenerate the session token after login — prevents session fixation.
- **ALWAYS** destroy the session completely on logout — delete server-side session data and clear the cookie.
- **NEVER** store sensitive user data in `Astro.locals` beyond the request lifetime.
- Set a session timeout — invalidate idle sessions server-side.
- Use a proven auth library (Lucia, Auth.js / next-auth for Astro) — never roll your own crypto.

```typescript
// ✅ DO — authentication middleware (src/middleware.ts)
import { defineMiddleware } from 'astro:middleware';
import { validateSession }  from './lib/session';

const PUBLIC_ROUTES = new Set(['/', '/login', '/register', '/api/auth/login']);

export const onRequest = defineMiddleware(async (context, next) => {
  const { pathname } = context.url;

  // Skip auth check for public routes
  if (PUBLIC_ROUTES.has(pathname)) {
    return next();
  }

  const sessionToken = context.cookies.get('session_token')?.value;

  if (!sessionToken) {
    return context.redirect('/login', 302);
  }

  // ✅ DO — validate session server-side
  const session = await validateSession(sessionToken);

  if (!session || session.expiresAt < new Date()) {
    // ✅ DO — clear invalid cookie
    context.cookies.delete('session_token', { path: '/' });
    return context.redirect('/login', 302);
  }

  // ✅ DO — populate typed Astro.locals
  context.locals.user      = session.user;
  context.locals.sessionId = session.id;

  return next();
});
```

```typescript
// ✅ DO — secure cookie on login (src/pages/api/auth/login.ts)
import type { APIRoute } from 'astro';
import { createSession }  from '../../../lib/session';
import { verifyCredentials } from '../../../lib/auth';

export const POST: APIRoute = async ({ request, cookies, redirect }) => {
  const data = await request.formData();
  const email    = data.get('email')?.toString()    ?? '';
  const password = data.get('password')?.toString() ?? '';

  const user = await verifyCredentials(email, password);

  if (!user) {
    return new Response(JSON.stringify({ error: 'Invalid credentials' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  // ✅ DO — create server-side session, return only a token
  const session = await createSession(user.id);

  // ✅ DO — HttpOnly + Secure + SameSite=Strict cookie
  cookies.set('session_token', session.token, {
    httpOnly: true,
    secure:   true,
    sameSite: 'strict',
    path:     '/',
    maxAge:   60 * 60 * 8,   // 8 hours
  });

  return redirect('/dashboard', 302);
};

// ❌ DON'T — store session in localStorage (XSS-accessible)
// localStorage.setItem('token', jwt);

// ❌ DON'T — non-HttpOnly cookie
cookies.set('session_token', token, { httpOnly: false });

// ❌ DON'T — no SameSite (CSRF risk)
cookies.set('session_token', token, { httpOnly: true, secure: true });
```

---

## 6. API ROUTES & SERVER ACTIONS — INPUT VALIDATION (CWE-20 / CWE-89)

- **ALWAYS** validate all API route inputs with **Zod** — never trust request data.
- **ALWAYS** define Zod schemas for Astro Actions — use `defineAction` with `input` schema.
- **ALWAYS** check authorization in every API route — verify `Astro.locals.user` and role.
- **NEVER** return raw database errors or stack traces in API responses.
- **NEVER** allow unauthenticated access to state-changing endpoints.
- Return `405 Method Not Allowed` for unsupported HTTP methods explicitly.

```typescript
// ✅ DO — API route with Zod validation and auth check
// src/pages/api/users/[id].ts
import type { APIRoute } from 'astro';
import { z }             from 'zod';

const UpdateUserSchema = z.object({
  email: z.email().max(255),
  role:  z.enum(['editor', 'viewer']),   // admin cannot be set via API
});

export const PUT: APIRoute = async ({ params, request, locals }) => {
  // ✅ DO — authentication check
  if (!locals.user) {
    return new Response(JSON.stringify({ error: 'Unauthorized' }), { status: 401 });
  }

  // ✅ DO — authorization check
  if (locals.user.role !== 'admin') {
    return new Response(JSON.stringify({ error: 'Forbidden' }), { status: 403 });
  }

  // ✅ DO — validate and parse path parameter
  const targetId = z.uuid().safeParse(params.id);
  if (!targetId.success) {
    return new Response(JSON.stringify({ error: 'Invalid user ID' }), { status: 400 });
  }

  // ✅ DO — validate request body
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return new Response(JSON.stringify({ error: 'Invalid JSON' }), { status: 400 });
  }

  const parsed = UpdateUserSchema.safeParse(body);
  if (!parsed.success) {
    return new Response(
      JSON.stringify({ error: 'Validation failed', details: z.treeifyError(parsed.error) }),
      { status: 422 }
    );
  }

  // ✅ DO — use validated data only
  const { email, role } = parsed.data;

  // ... update user in database using prepared statements

  return new Response(JSON.stringify({ success: true }), { status: 200 });
};

// ✅ DO — reject unsupported methods
export const GET: APIRoute = () =>
  new Response(null, { status: 405, headers: { Allow: 'PUT' } });

// ❌ DON'T — no auth check
export const PUT: APIRoute = async ({ request }) => {
  const body = await request.json();
  // directly use body without validation or auth
};
```

```typescript
// ✅ DO — Astro Action with Zod schema (src/actions/index.ts)
import { defineAction, ActionError } from 'astro:actions';
import { z }                         from 'astro/zod';   // 'astro:schema' is deprecated, removed in Astro 8

export const server = {
  createPost: defineAction({
    accept: 'form',
    input: z.object({
      title:   z.string().min(1).max(200).trim(),
      content: z.string().min(1).max(10000).trim(),
      tags:    z.array(z.string().max(50)).max(10).default([]),
    }),
    handler: async (input, context) => {
      // ✅ DO — auth check inside action handler
      if (!context.locals.user) {
        throw new ActionError({ code: 'UNAUTHORIZED' });
      }

      // input is fully validated by Zod at this point
      const { title, content, tags } = input;

      // ... persist to database
      return { success: true };
    },
  }),
};

// ❌ DON'T — action without input validation
export const server = {
  createPost: defineAction({
    handler: async (input) => {
      // raw, unvalidated input used directly
      await db.insert('posts', input);
    },
  }),
};
```

---

## 7. CSRF PROTECTION (CWE-352)

- **ALWAYS** enable `security.checkOrigin: true` in `astro.config.mjs` (Astro 5+ default).
- **ALWAYS** use `SameSite=Strict` on session cookies.
- For Astro Actions, CSRF protection is built-in via the `Origin` header check.
- For custom API routes, validate the `Origin` or `Referer` header against the expected host.
- **NEVER** accept state-changing requests via `GET`.

```typescript
// ✅ DO — astro.config.mjs: CSRF origin check enabled
import { defineConfig } from 'astro/config';

export default defineConfig({
  output: 'server',
  security: {
    checkOrigin: true,   // rejects cross-origin POST/PUT/DELETE/PATCH (Astro 5+)
  },
});

// ✅ DO — additional manual CSRF check in custom API routes
import type { APIRoute } from 'astro';

export const POST: APIRoute = async ({ request, url }) => {
  const origin = request.headers.get('origin');
  const expectedOrigin = url.origin;   // e.g. https://myapp.example.com

  if (!origin || origin !== expectedOrigin) {
    return new Response(JSON.stringify({ error: 'CSRF check failed' }), { status: 403 });
  }

  // proceed with request handling
};

// ❌ DON'T — state-changing GET endpoint
export const GET: APIRoute = async ({ url }) => {
  const userId = url.searchParams.get('delete');
  await db.deleteUser(userId);   // CSRF-able via <img src="...">
};
```

---

## 8. CORS (CWE-942)

- **NEVER** set `Access-Control-Allow-Origin: *` on endpoints that use cookie-based authentication.
- **ALWAYS** use an explicit allowlist of trusted origins for CORS.
- **NEVER** reflect the `Origin` header back without validation.
- Only allow the HTTP methods and headers your API actually uses.

```typescript
// ✅ DO — strict CORS in API route middleware
import { defineMiddleware } from 'astro:middleware';

const ALLOWED_ORIGINS = new Set([
  'https://myapp.example.com',
  'https://admin.example.com',
]);

export const onRequest = defineMiddleware(async (context, next) => {
  const origin = context.request.headers.get('origin') ?? '';

  const response = await next();

  if (context.url.pathname.startsWith('/api/')) {
    if (ALLOWED_ORIGINS.has(origin)) {
      // ✅ DO — allowlisted origin only
      response.headers.set('Access-Control-Allow-Origin',      origin);
      response.headers.set('Access-Control-Allow-Methods',     'GET, POST, PUT, DELETE');
      response.headers.set('Access-Control-Allow-Headers',     'Content-Type, Authorization');
      response.headers.set('Access-Control-Allow-Credentials', 'true');
      response.headers.set('Vary', 'Origin');
    }
    // If origin not in allowlist: no CORS headers → browser blocks the request
  }

  return response;
});

// ❌ DON'T — wildcard CORS with credentials
response.headers.set('Access-Control-Allow-Origin',      '*');
response.headers.set('Access-Control-Allow-Credentials', 'true');   // invalid combination, but still dangerous

// ❌ DON'T — reflect origin without validation
const origin = request.headers.get('origin');
response.headers.set('Access-Control-Allow-Origin', origin);   // open CORS
```

---

## 9. CLIENT ISLANDS & HYDRATION SECURITY (CWE-79 / CWE-116)

- **NEVER** pass unsanitized user data as props to client islands.
- **NEVER** use `client:only` for components that handle sensitive data — prefer SSR.
- Sanitize any HTML rendered inside island components with **DOMPurify**.
- Be aware of **CVE-2025-64764** — server islands XSS — update to Astro 5.15.8+.
- Be aware of **CVE-2024-47885** — ViewTransitions DOM clobbering — update to Astro 5.15.8+.
- **NEVER** use `dangerouslySetInnerHTML` (React) or equivalent in islands with user content.

```astro
---
// ✅ DO — pass only safe, server-controlled props to islands
import CommentList from '../components/CommentList.tsx';

// Sanitize on the server before passing to island
import DOMPurify from 'isomorphic-dompurify';

const rawComments = await fetchComments();
const safeComments = rawComments.map(c => ({
  id:      c.id,
  author:  c.author,   // plain text — escaped by island component
  content: DOMPurify.sanitize(c.content, {
    ALLOWED_TAGS:  ['b', 'i', 'em', 'strong'],
    ALLOWED_ATTR:  [],
  }),
}));
---

<!-- ✅ DO — hydrated island with sanitized props -->
<CommentList client:visible comments={safeComments} />

<!-- ❌ DON'T — raw user input as island prop -->
<CommentList
  client:load
  comments={rawComments}
  userBio={Astro.url.searchParams.get('bio')}
/>
```

```tsx
// ✅ DO — React island: render text content safely
interface Comment { id: string; author: string; content: string; }

export default function CommentList({ comments }: { comments: Comment[] }) {
  return (
    <ul>
      {comments.map(c => (
        <li key={c.id}>
          {/* ✅ DO — textContent (auto-escaped by React) */}
          <strong>{c.author}</strong>
          {/* ✅ DO — pre-sanitized HTML via dangerouslySetInnerHTML */}
          <p dangerouslySetInnerHTML={{ __html: c.content }} />
        </li>
      ))}
    </ul>
  );
}

// ❌ DON'T — unsanitized dangerouslySetInnerHTML
<p dangerouslySetInnerHTML={{ __html: rawUserInput }} />
```

---

## 10. PATH TRAVERSAL & STATIC ASSET SECURITY (CWE-22)

- **NEVER** use user input to construct file paths for `fs` operations in API routes.
- **ALWAYS** validate and canonicalize paths — verify they stay within the intended base directory.
- **NEVER** serve files from outside the `public/` directory via API routes without access control.
- **NEVER** expose `.env`, config files, or source maps in production.
- Disable source maps in production builds — see CVE-2024-56159 (source code exposure via sourcemaps).

```typescript
// ✅ DO — safe file serving in API route
import type { APIRoute } from 'astro';
import { resolve, join }  from 'node:path';
import { createReadStream, existsSync } from 'node:fs';

const UPLOADS_DIR = resolve('/var/app/uploads');

export const GET: APIRoute = async ({ url, locals }) => {
  if (!locals.user) {
    return new Response(null, { status: 401 });
  }

  const filename  = url.searchParams.get('file') ?? '';
  const safeName  = filename.replace(/[^a-zA-Z0-9._-]/g, '');   // strip traversal chars
  const filePath  = resolve(join(UPLOADS_DIR, safeName));

  // ✅ DO — ensure resolved path is within allowed directory
  if (!filePath.startsWith(UPLOADS_DIR + '/')) {
    return new Response(null, { status: 403 });
  }

  if (!existsSync(filePath)) {
    return new Response(null, { status: 404 });
  }

  return new Response(createReadStream(filePath) as unknown as ReadableStream, {
    headers: { 'Content-Type': 'application/octet-stream' },
  });
};

// ❌ DON'T — user input in file path
const file = url.searchParams.get('file');
const content = readFileSync(`/var/app/uploads/${file}`);   // ../../etc/passwd
```

```javascript
// ✅ DO — astro.config.mjs: disable sourcemaps in production
export default defineConfig({
  vite: {
    build: {
      sourcemap: false,   // prevents CVE-2024-56159 source code exposure
    },
  },
});
```

---

## 11. RATE LIMITING & ABUSE PREVENTION (CWE-307 / CWE-770)

- **ALWAYS** rate-limit authentication endpoints — login, register, password reset.
- **ALWAYS** rate-limit all public API routes — prevent scraping and DoS.
- Implement rate limiting in middleware — apply before route handlers execute.
- Use a distributed store (Redis) for rate limiting in multi-instance deployments.
- Return `429 Too Many Requests` with a `Retry-After` header.

```typescript
// ✅ DO — rate limiting middleware (src/middleware.ts)
import { defineMiddleware } from 'astro:middleware';

// In-memory store (use Redis for production multi-instance deployments)
const rateLimitStore = new Map<string, { count: number; resetAt: number }>();

const RATE_LIMITS: Record<string, { max: number; windowMs: number }> = {
  '/api/auth/login':    { max: 5,   windowMs: 15 * 60 * 1000 },   // 5 per 15 min
  '/api/auth/register': { max: 3,   windowMs: 60 * 60 * 1000 },   // 3 per hour
  '/api/':              { max: 100, windowMs:       60 * 1000 },   // 100 per min
};

function getRateLimit(pathname: string) {
  for (const [prefix, limit] of Object.entries(RATE_LIMITS)) {
    if (pathname.startsWith(prefix)) return limit;
  }
  return null;
}

export const onRequest = defineMiddleware(async (context, next) => {
  const { pathname } = context.url;
  const limit = getRateLimit(pathname);

  // clientAddress throws on prerendered routes (PrerenderClientAddressNotAvailable) — it never
  // returns undefined, so a `?? 'unknown'` fallback does not help
  if (limit && !context.isPrerendered) {
    // Use IP + path as key. Behind a proxy, check how your adapter determines clientAddress —
    // never use X-Forwarded-For without a trusted-proxy setting (api-security.md Section 5)
    const ip  = context.clientAddress;
    const key = `${ip}:${pathname}`;
    const now = Date.now();

    const record = rateLimitStore.get(key);

    if (!record || record.resetAt < now) {
      rateLimitStore.set(key, { count: 1, resetAt: now + limit.windowMs });
    } else if (record.count >= limit.max) {
      const retryAfter = Math.ceil((record.resetAt - now) / 1000);
      return new Response(JSON.stringify({ error: 'Too many requests' }), {
        status: 429,
        headers: {
          'Content-Type': 'application/json',
          'Retry-After':  String(retryAfter),
        },
      });
    } else {
      record.count++;
    }
  }

  return next();
});
```

---

## 12. DEPENDENCY MANAGEMENT (CWE-1395)

- **ALWAYS** run `npm audit` in CI/CD — fail on High/Critical vulnerabilities.
- **ALWAYS** commit `package-lock.json` to VCS — ensures reproducible builds.
- **ALWAYS** run `npx astro check` in CI/CD — catches type errors and misconfigurations.
- Keep Astro and all integrations updated — subscribe to the [Astro security advisories](https://github.com/withastro/astro/security/advisories).
- Use **Semgrep** with JavaScript/TypeScript security rulesets in CI/CD.
- **NEVER** install unvetted community integrations without a security review.

```bash
# ✅ DO — CI/CD security checks
npm audit --audit-level=high
npx astro check
# Semgrep: install via pipx, Homebrew or container — not npx. Without --error, findings exit with 0
semgrep scan --error --config=p/typescript --config=p/security-audit src/

# ✅ DO — keep Astro updated (check release notes for CVEs)
npm update astro

# ✅ DO — check for known CVEs before upgrading
# CVE-2025-64764 — server islands XSS → fixed in 5.15.8
# CVE-2025-64745 — dev server XSS     → fixed in 5.15.6
# CVE-2024-47885 — client router DOM clobbering → fixed in 4.16.1
# CVE-2024-56159 — sourcemap exposure  → fixed in 5.0.8 / 4.16.18
```

---

## 13. AI-ASSISTED CODE — ASTRO SPECIFIC

- AI may suggest `set:html={userInput}` — **always** sanitize with `isomorphic-dompurify` first.
- AI may suggest `PUBLIC_` prefix for secrets — **never** prefix secrets with `PUBLIC_`.
- AI may omit auth checks in API routes — **always** verify `Astro.locals.user` and role.
- AI may suggest `output: 'static'` for authenticated apps — **always** use `output: 'server'`.
- AI may omit `security.checkOrigin: true` — **always** enable it.
- AI may suggest `Access-Control-Allow-Origin: *` — **always** use an explicit origin allowlist.
- AI may omit Zod validation in API routes and Actions — **always** validate with Zod.
- AI may suggest storing tokens in `localStorage` — **always** use `HttpOnly` cookies.
- AI may omit CSP headers — **always** set a strict CSP in middleware.
- AI may suggest `sourcemap: true` in production — **always** set `sourcemap: false`.
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 14. ABSOLUTE DON'TS — ASTRO

| ❌ Never Do | Reason |
| --- | --- |
| `set:html={userInput}` without DOMPurify | XSS (CWE-79) |
| `PUBLIC_` prefix on secrets | Secret exposure in client bundle (CWE-312) |
| `import.meta.env` for runtime secrets in production | Inlined at build time, not injectable (CWE-312) |
| `output: 'static'` for authenticated routes | No server-side auth possible |
| `security.checkOrigin: false` | CSRF (CWE-352) |
| `Access-Control-Allow-Origin: *` with credentials | Open CORS (CWE-942) |
| No Zod validation in API routes / Actions | Unvalidated input (CWE-20) |
| Session token in `localStorage` | XSS-accessible (CWE-922) |
| Cookie without `HttpOnly; Secure; SameSite=Strict` | Session hijacking (CWE-614) |
| No auth check in API routes | Broken access control (CWE-862) |
| No CSP header | XSS amplification (CWE-693) |
| `unsafe-inline` / `unsafe-eval` in CSP | CSP bypass (CWE-693) |
| `sourcemap: true` in production | Source code exposure (CVE-2024-56159) |
| Astro < 5.15.8 in production | Multiple XSS CVEs (CVE-2025-64764, CVE-2024-47885) |
| User input in `define:vars` | XSS via inline script (CWE-79) |
| Unsanitized props to client islands | XSS in hydrated component (CWE-79) |
| User input in `fs` path operations | Path traversal (CWE-22) |
| No rate limiting on auth endpoints | Brute force (CWE-307) |
| `npm audit` not in CI/CD | Known vulnerable dependencies (CWE-1395) |
| Reflecting `Origin` header without validation | Open CORS (CWE-942) |
| State-changing `GET` endpoints | CSRF via `<img>` / `<a>` (CWE-352) |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25*
