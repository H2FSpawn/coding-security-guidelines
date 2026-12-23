# HTML-Specific Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when HTML, Razor, Jinja2, or Thymeleaf templates are in scope.
> Global security rules always apply — see `security.md`. Last reviewed: 2026-11-28

---

## 1. GENERAL RULES

- **ALWAYS** treat every value rendered into HTML as untrusted unless explicitly proven otherwise.
- **ALWAYS** rely on framework-native auto-escaping — never disable it.
- **NEVER** construct HTML by concatenating strings with user-controlled data.
- **ALWAYS** validate and sanitize input **server-side** — client-side validation is UX only, not a security control.
- Use **HTTPS everywhere** — never serve sensitive pages over HTTP.
- Validate HTML output with automated scanners (**OWASP ZAP**, **Nikto**) in CI/CD.

---

## 2. XSS PREVENTION — DOM-BASED (CWE-79)

- **NEVER** assign user-controlled data to `innerHTML`, `outerHTML`, `insertAdjacentHTML`, or `document.write()`.
- **ALWAYS** use `textContent` or `innerText` to insert plain text into the DOM.
- **NEVER** use `eval()`, `new Function()`, or `setTimeout(string)` with dynamic data.
- Use **`DOMPurify`** to sanitize any HTML that must be rendered as markup.
- Enable **Trusted Types** (via CSP) to enforce safe DOM manipulation at the browser level.

```html
<!-- ✅ DO — safe plain text insertion -->
<script>
  const el = document.getElementById("output");
  el.textContent = userInput; // never parsed as HTML
</script>

<!-- ✅ DO — sanitized HTML with DOMPurify (module script: `import` fails in a classic <script>) -->
<script type="module">
  import DOMPurify from "/vendor/purify.es.mjs"; // self-hosted, pinned version (or via your bundler)
  const target = document.getElementById("output");
  target.innerHTML = DOMPurify.sanitize(userInput);
</script>

<!-- ❌ DON'T -->
<script>
  document.getElementById("output").innerHTML = userInput;
  document.write(userInput);
  eval(userInput);
  setTimeout(userInput, 0);
</script>
```

---

## 3. XSS PREVENTION — TEMPLATE OUTPUT

- **ALWAYS** use the framework's default auto-escaped output syntax:

| Framework | Safe (auto-escaped) | Unsafe — NEVER use with user data |
| --- | --- | --- |
| Razor (.NET) | `@value` | `@Html.Raw(value)` |
| Jinja2 (Python) | `{{ value }}` | `{{ value\|safe }}` / `Markup(value)` |
| Django | `{{ value }}` | `{{ value\|safe }}` / `mark_safe()` |
| Thymeleaf (Java) | `th:text="${value}"` | `th:utext="${value}"` |
| Go `html/template` | `{{ .Value }}` | `template.HTML(value)` |
| EJS (Node.js) | `<%= value %>` | `<%- value %>` |
| Handlebars (Node.js) | `{{value}}` | `{{{value}}}` / `new SafeString(value)` |
| Twig (PHP) | `{{ value }}` | `{{ value\|raw }}` |
| Blade (Laravel / PHP) | `{{ $value }}` | `{!! $value !!}` |
| React / JSX | `{value}` | `dangerouslySetInnerHTML` |
| Astro | `{value}` | `set:html={value}` |

- **NEVER** use the "raw / unsafe" output variant with any data originating from user input, databases, external APIs, or environment variables.

---

## 4. CONTENT SECURITY POLICY (CSP)

- **ALWAYS** set a strict CSP header — never omit it in production.
- **NEVER** use `'unsafe-inline'` for `script-src` — use **nonces** or **hashes** instead.
- **NEVER** use `'unsafe-eval'` — refactor code that requires `eval()`.
- **NEVER** use `*` as a wildcard source for `script-src` or `default-src`.
- Use `report-uri` / `report-to` to collect CSP violations in production.
- Enable **Trusted Types** via CSP to block dangerous DOM sinks.

```html
<!-- ✅ DO — strict CSP via HTTP header (preferred) -->
<!--
Content-Security-Policy:
  default-src 'self';
  script-src 'self' 'nonce-{RANDOM_NONCE}';
  style-src 'self' 'nonce-{RANDOM_NONCE}';
  img-src 'self' data:;
  font-src 'self';
  connect-src 'self' https://api.example.com;
  frame-ancestors 'none';
  object-src 'none';
  base-uri 'self';
  form-action 'self';
  require-trusted-types-for 'script';
  report-uri /csp-report;
-->

<!-- ✅ DO — nonce on inline script (generated server-side, unique per request) -->
<script nonce="rAnd0mN0nce123">
  // inline script allowed by nonce
</script>

<!-- ❌ DON'T -->
<meta http-equiv="Content-Security-Policy" content="script-src *;">
<script>/* inline script without nonce */</script>
```

---

## 5. CLICKJACKING PREVENTION (CWE-1021)

- **ALWAYS** use CSP `frame-ancestors` to control who may embed your page in an iframe.
- Set `X-Frame-Options` as a fallback for older browsers.
- **NEVER** allow your application to be framed by untrusted origins.
- **NEVER** rely on JavaScript frame-busting alone — it can be bypassed.

```html
<!-- ✅ DO — HTTP headers (set server-side) -->
<!--
Content-Security-Policy: frame-ancestors 'none';
X-Frame-Options: DENY
-->

<!-- ✅ DO — allow only same origin to embed -->
<!--
Content-Security-Policy: frame-ancestors 'self';
X-Frame-Options: SAMEORIGIN
-->

<!-- ❌ DON'T — JavaScript frame-busting only -->
<script>
  if (window !== window.top) { window.top.location = window.location; }
</script>
```

---

## 6. IFRAME SANDBOX

- **ALWAYS** apply the `sandbox` attribute to `<iframe>` elements embedding third-party content.
- Grant only the minimum permissions required — start with a bare `sandbox` and add allowances explicitly.
- **NEVER** use `allow-same-origin` together with `allow-scripts` — this nullifies the sandbox.

```html
<!-- ✅ DO — minimal sandbox -->
<iframe src="https://external.example.com" sandbox></iframe>

<!-- ✅ DO — sandbox with explicit allowances -->
<iframe
  src="https://external.example.com/widget"
  sandbox="allow-scripts allow-forms"
  loading="lazy"
  referrerpolicy="no-referrer">
</iframe>

<!-- ❌ DON'T — nullifies sandbox security -->
<iframe src="..." sandbox="allow-same-origin allow-scripts"></iframe>

<!-- ❌ DON'T — no sandbox at all -->
<iframe src="https://external.example.com"></iframe>
```

---

## 7. FORM SECURITY & CSRF

- **ALWAYS** include an anti-CSRF token in every state-changing form (POST, PUT, DELETE).
- **ALWAYS** set `method="POST"` for state-changing forms — never `GET`.
- **NEVER** put sensitive data (tokens, passwords, IDs) in query strings or hidden fields without server-side validation.
- Set `autocomplete="off"` on sensitive fields (passwords, card numbers) where appropriate.
- Use `novalidate` only when implementing custom server-side validation — never to skip validation entirely.

```html
<!-- ✅ DO — CSRF token in form -->
<form method="POST" action="/transfer">
  <input type="hidden" name="_csrf" value="{{ csrf_token }}">
  <input type="number" name="amount" min="1" max="10000" required>
  <button type="submit">Transfer</button>
</form>

<!-- ✅ DO — sensitive field -->
<input
  type="password"
  name="password"
  autocomplete="current-password"
  required>

<!-- ❌ DON'T — state-changing action via GET -->
<a href="/delete?id=42">Delete</a>
<form method="GET" action="/update">...</form>

<!-- ❌ DON'T — no CSRF token -->
<form method="POST" action="/transfer">
  <input type="number" name="amount">
  <button type="submit">Transfer</button>
</form>
```

---

## 8. INPUT VALIDATION (CLIENT-SIDE)

- **ALWAYS** use HTML5 native validation attributes as a first UX layer — never as the sole security control.
- **ALWAYS** re-validate all input server-side — client-side validation can be bypassed trivially.
- Use `pattern`, `min`, `max`, `maxlength`, `type`, and `required` to constrain inputs.
- **NEVER** rely on `type="hidden"` fields for security decisions — they are fully user-controllable.

```html
<!-- ✅ DO — constrained input with native validation -->
<input
  type="email"
  name="email"
  maxlength="254"
  required
  autocomplete="email">

<input
  type="text"
  name="username"
  pattern="[a-zA-Z0-9_]{3,30}"
  maxlength="30"
  required>

<input
  type="number"
  name="quantity"
  min="1"
  max="100"
  required>

<!-- ❌ DON'T — no constraints, no server-side validation -->
<input type="text" name="username">
```

---

## 9. OPEN REDIRECT PREVENTION (CWE-601)

- **NEVER** use user-supplied values directly as redirect targets.
- **ALWAYS** validate redirect URLs against a server-side allowlist of trusted destinations.
- Use relative URLs for internal redirects — never absolute URLs from user input.
- **NEVER** expose redirect targets in query parameters without validation.

```html
<!-- ❌ DON'T — open redirect via query parameter -->
<a href="/redirect?url={{ user_supplied_url }}">Continue</a>

<!-- ✅ DO — relative redirect only -->
<a href="/dashboard">Continue</a>

<!-- ✅ DO — server validates target before rendering -->
<!-- Only render the link if the target is in the server-side allowlist -->
```

---

## 10. SUBRESOURCE INTEGRITY (SRI)

- **ALWAYS** use SRI `integrity` attributes when loading scripts or stylesheets from external CDNs.
- **ALWAYS** set `crossorigin="anonymous"` alongside `integrity`.
- **NEVER** load external scripts without SRI in production.
- Prefer **self-hosting** critical dependencies over CDN loading where feasible.
- Regenerate SRI hashes whenever a dependency version is updated.

```html
<!-- ✅ DO — SRI for external script -->
<script
  src="https://cdn.example.com/lib/v1.2.3/lib.min.js"
  integrity="sha384-<hash of this exact file, generated at build time>"
  crossorigin="anonymous">
</script>

<!-- ✅ DO — SRI for external stylesheet -->
<link
  rel="stylesheet"
  href="https://cdn.example.com/css/v2.0.0/styles.min.css"
  integrity="sha384-abc123..."
  crossorigin="anonymous">

<!-- ❌ DON'T — no integrity check -->
<script src="https://cdn.example.com/lib/latest/lib.min.js"></script>
```

---

## 11. SECURE HTTP HEADERS

- **ALWAYS** set all of the following HTTP headers on every HTML response:

```http
Content-Security-Policy: [strict policy — see Section 4]
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Permissions-Policy: geolocation=(), microphone=(), camera=()
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
```

- **NEVER** set `X-Powered-By` or `Server` headers that reveal technology stack details.
- **NEVER** use `X-XSS-Protection` — it is deprecated and can introduce vulnerabilities in older browsers.
- **ALWAYS** add `includeSubDomains` and `preload` to HSTS only when **every** subdomain is served over
  HTTPS for good — a preload entry is hard to reverse.

### 11.1 Headers behind a CDN or reverse proxy

Learned on a static site behind a CDN: the headers in the web server configuration never reached
visitors, the CDN injected scripts of its own, and the HTML was cached by browsers for lack of a
`Cache-Control` header.

- **ALWAYS** verify the headers on the **live** site, not only in the server configuration — a
  missing server module or the proxy can drop them silently. `<IfModule>` guards hide the failure.

  ```bash
  curl -sI https://www.example.com/ | grep -iE 'content-security|x-frame|referrer|permissions|strict-transport'
  ```

- **ALWAYS** set the headers at the CDN (e.g., a response-header rule) when the origin cannot be
  relied on. Use a **response** header rule — a request header rule only changes what the origin
  receives.
- **ALWAYS** scope CDN header rules to the hostnames that need them. A zone-wide
  `frame-ancestors 'none'` / `X-Frame-Options: DENY` also hits subdomains whose pages are meant to be
  embedded (booking or payment widgets) and breaks them.
- **ALWAYS** check which scripts the CDN injects into HTML — analytics beacons, bot detection,
  e-mail obfuscation, performance scripts. Each one must be allowed by the CSP or switched off, and
  it must match the privacy notice: an injected analytics beacon contradicts "no analytics"
  (`privacy-gdpr.md` Section 3). Scripts generated per request cannot be hashed — a strict CSP
  blocks them.
- **ALWAYS** test changes to the live site with a cache-busting query string or a fresh profile —
  without `Cache-Control`, browsers cache HTML heuristically and a test can run against the old page.
  Some CDNs do not allow `Cache-Control` in header rules; set it at the origin or through the CDN's
  cache settings.

---

## 12. COOKIE SECURITY

- **ALWAYS** set `HttpOnly`, `Secure`, and `SameSite` on all authentication and session cookies.
- **NEVER** store authentication tokens, session IDs, or sensitive data in `localStorage` or `sessionStorage` — they are accessible to JavaScript and vulnerable to XSS.
- Use `SameSite=Strict` for session cookies — `Lax` only if cross-site navigation requires it.

```html
<!-- ✅ DO — secure cookie (set server-side) -->
<!--
Set-Cookie: __Host-session=abc123;
  HttpOnly;
  Secure;
  SameSite=Strict;
  Path=/;
  Max-Age=3600
-->

<!-- ❌ DON'T — storing tokens in localStorage -->
<script>
  localStorage.setItem("authToken", token); // accessible to XSS
</script>
```

---

## 13. CORS (CROSS-ORIGIN RESOURCE SHARING)

- **NEVER** set `Access-Control-Allow-Origin: *` for endpoints that handle authenticated data or cookies.
- **ALWAYS** maintain a strict server-side allowlist of trusted origins.
- **NEVER** reflect the `Origin` request header directly into `Access-Control-Allow-Origin` without validation.
- **NEVER** combine `Access-Control-Allow-Credentials: true` with `Access-Control-Allow-Origin: *`.
- CORS is a **browser enforcement mechanism** — it is not a substitute for server-side authorization.

```html
<!-- ✅ DO — restrictive CORS (set server-side) -->
<!--
Access-Control-Allow-Origin: https://app.example.com
Access-Control-Allow-Methods: GET, POST
Access-Control-Allow-Headers: Content-Type, Authorization
Access-Control-Allow-Credentials: true
-->

<!-- ❌ DON'T — reflect whatever Origin the request sends, with credentials:
     every website can then read authenticated responses -->
<!--
Access-Control-Allow-Origin: <value of the request's Origin header>
Access-Control-Allow-Credentials: true
-->
<!-- ("*" together with credentials is rejected by browsers — reflecting the Origin is the real risk) -->
```

---

## 14. META TAG SECURITY

- **NEVER** use `<meta http-equiv="refresh">` with user-controlled URLs — open redirect risk.
- **ALWAYS** set `<meta charset="UTF-8">` as the very first element inside `<head>` to prevent charset-sniffing attacks.
- **NEVER** use `<meta http-equiv="Content-Security-Policy">` as the sole CSP mechanism — HTTP headers are mandatory for full protection (meta tags cannot protect HTTP response headers or pre-load resources).

```html
<!-- ✅ DO — charset first in <head> -->
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Example App</title>
</head>

<!-- ❌ DON'T — meta refresh with dynamic URL -->
<meta http-equiv="refresh" content="0; url={{ user_supplied_url }}">

<!-- ❌ DON'T — rely on a meta-tag CSP alone -->
<meta http-equiv="Content-Security-Policy" content="default-src 'self'">
<!-- A meta CSP cannot set frame-ancestors, sandbox or reporting — send the policy as an HTTP header -->
```

---

## 15. AI-ASSISTED CODE — HTML SPECIFIC

- AI frequently suggests `innerHTML = userInput` — **always** replace with `textContent` or `DOMPurify.sanitize()`.
- AI may suggest `document.write()` — **always** replace with safe DOM APIs.
- AI may omit CSRF tokens in forms — **always** add them.
- AI may suggest `sandbox="allow-same-origin allow-scripts"` — **always** remove `allow-same-origin` when `allow-scripts` is present.
- AI may suggest loading CDN scripts without SRI — **always** add `integrity` and `crossorigin` attributes.
- AI may suggest `Access-Control-Allow-Origin: *` — **always** replace with a specific origin allowlist.
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 16. ABSOLUTE DON'TS — HTML

| ❌ Never Use | Reason |
| --- | --- |
| `innerHTML` / `outerHTML` with user data | DOM-based XSS (CWE-79) |
| `document.write()` with dynamic data | DOM-based XSS (CWE-79) |
| `eval()` / `setTimeout(string)` | Code Injection (CWE-95) |
| `@Html.Raw()` / `\|safe` / `th:utext` with user data | Template XSS (CWE-79) |
| CSP with `'unsafe-inline'` or `'unsafe-eval'` | Weakens XSS protection |
| CSP `script-src *` wildcard | Allows any script source |
| `<iframe>` without `sandbox` for third-party content | Privilege escalation |
| `sandbox="allow-same-origin allow-scripts"` | Nullifies iframe sandbox |
| Forms without CSRF token | CSRF (CWE-352) |
| State-changing actions via GET | CSRF / data exposure |
| External scripts without SRI `integrity` | Supply chain attack |
| `Access-Control-Allow-Origin: *` with credentials | CORS misconfiguration |
| Reflecting `Origin` header without allowlist validation | CORS misconfiguration |
| `localStorage` / `sessionStorage` for auth tokens | XSS token theft |
| `<meta http-equiv="refresh">` with dynamic URLs | Open Redirect (CWE-601) |
| Missing `charset` declaration | Charset-sniffing XSS |
| `X-XSS-Protection` header | Deprecated, introduces risk |
| Missing `X-Content-Type-Options: nosniff` | MIME-sniffing attacks |
| User-supplied redirect targets without allowlist | Open Redirect (CWE-601) |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25*
