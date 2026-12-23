# .NET / C# Specific Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when .NET or C# code is in scope.
> Global security rules always apply — see `security.md`.
> Last reviewed: 2026-12-23 (Section 1 only)

---

## 1. GENERAL RULES

- **ALWAYS** target the latest supported .NET LTS version — never use end-of-life runtimes.
- **ALWAYS** enable nullable reference types (`<Nullable>enable</Nullable>`) to reduce null-related bugs.
- **ALWAYS** enable warnings as errors in CI (`<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`).
- **NEVER** suppress security-relevant compiler warnings (e.g., CA2100, CA3001–CA3147).
- **NEVER** build a regular expression from user-controlled text — escape it with `Regex.Escape()`. For
  patterns that run on external input, set a match timeout (the default is infinite) or use
  `RegexOptions.NonBacktracking` (.NET 7+, linear time) to prevent ReDoS (CWE-1333). Neither is a
  security boundary for patterns supplied by users: never accept those.
- Use **Roslyn Analyzers** and **`Microsoft.CodeAnalysis.NetAnalyzers`** in every project.
- Run **`dotnet publish`** with `--configuration Release` — never ship Debug builds to production.

```xml
<!-- ✅ DO — in .csproj -->
<PropertyGroup>
  <Nullable>enable</Nullable>
  <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
  <AnalysisMode>All</AnalysisMode>
</PropertyGroup>
```

---

## 2. SECRETS & CREDENTIALS

- **NEVER** hardcode connection strings, API keys, passwords, or certificates in source code or `appsettings.json`.
- **NEVER** commit secrets to source control — add `appsettings.*.json` and `.env` files to `.gitignore`.
- Use **Azure Key Vault** for production secrets.
- Use **`dotnet user-secrets`** for local development only.
- Use **Managed Identities** to authenticate to Azure services — no credentials in code.
- Rotate secrets and keys regularly.

```csharp
// ✅ DO — retrieve from environment / Key Vault
var apiKey = Environment.GetEnvironmentVariable("MY_API_KEY")
             ?? throw new InvalidOperationException("API key not configured.");

// ✅ DO — Azure Key Vault in Program.cs
builder.Configuration.AddAzureKeyVault(
    new Uri(builder.Configuration["KeyVaultUri"]!),
    new DefaultAzureCredential());  // production: prefer a specific credential, e.g. ManagedIdentityCredential

// ❌ DON'T
var connectionString = "Server=prod-db;Password=SuperSecret123;";
```

---

## 3. SQL INJECTION (CWE-89)

- **NEVER** build SQL queries by concatenating user input into strings.
- **ALWAYS** use parameterized queries or an ORM (Entity Framework Core).
- When raw SQL is required, use **`FromSqlRaw`** with parameters — never string interpolation.
- Apply the **principle of least privilege** to database accounts — read-only where possible.
- **NEVER** use `sp_executesql` or dynamic SQL with unvalidated input inside stored procedures.

```csharp
// ✅ DO — Entity Framework Core (safe by default)
var user = await context.Users
    .Where(u => u.Email == email)
    .FirstOrDefaultAsync();

// ✅ DO — raw SQL with parameters (EF Core 7+: interpolated values become DbParameters)
var users = await context.Users
    .FromSql($"SELECT * FROM Users WHERE Email = {email}")
    .ToListAsync();

// ✅ DO — ADO.NET parameterized query (Microsoft.Data.SqlClient; System.Data.SqlClient is deprecated)
using var cmd = new SqlCommand("SELECT * FROM Users WHERE Email = @email", connection);
cmd.Parameters.Add("@email", SqlDbType.NVarChar, 256).Value = email;  // explicit type instead of AddWithValue

// ❌ DON'T
var query = $"SELECT * FROM Users WHERE Email = '{email}'";
```

---

## 4. XSS PREVENTION (CWE-79)

- **ALWAYS** use Razor's automatic HTML encoding — `@variable` is safe by default.
- **NEVER** use `@Html.Raw()` with user-controlled data.
- Set a strict **Content Security Policy (CSP)** header.
- Use **`HtmlEncoder.Default.Encode()`** when encoding manually outside Razor.
- Validate and sanitize any rich-text / HTML input with a server-side library (e.g., **`HtmlSanitizer`**).

```csharp
// ✅ DO — Razor auto-encodes
// Razor view (.cshtml): <p>@Model.UserInput</p> is HTML-encoded automatically

// ✅ DO — manual encoding
var safe = HtmlEncoder.Default.Encode(userInput);

// ✅ DO — CSP Header in Program.cs
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers.Append("Content-Security-Policy",
        "default-src 'self'; script-src 'self'; object-src 'none';");
    await next();
});

// ❌ DON'T
@Html.Raw(Model.UserInput)
```

---

## 5. CSRF PREVENTION (CWE-352)

- **ALWAYS** use ASP.NET Core's built-in antiforgery protection for all state-changing requests.
- Apply **`[ValidateAntiForgeryToken]`** to all POST, PUT, PATCH, DELETE actions.
- Use **`AutoValidateAntiforgeryTokenAttribute`** globally to protect all unsafe HTTP methods by default.
- Configure cookies with `SameSite=Strict` or `SameSite=Lax`.
- **NEVER** disable antiforgery validation for convenience.

```csharp
// ✅ DO — global antiforgery in Program.cs
builder.Services.AddControllersWithViews(options =>
{
    options.Filters.Add(new AutoValidateAntiforgeryTokenAttribute());
});

// ✅ DO — per action
[HttpPost]
[ValidateAntiForgeryToken]
public IActionResult Submit(MyModel model) { /* … */ }

// ✅ DO — SameSite cookie
builder.Services.ConfigureApplicationCookie(options =>
{
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.HttpOnly = true;
});
```

---

## 6. INSECURE DESERIALIZATION (CWE-502)

- **NEVER** use `BinaryFormatter` — it cannot be made secure; obsolete since .NET 5 and removed (always throws) since .NET 9.
- **NEVER** deserialize untrusted data with `XmlSerializer`, `DataContractSerializer`, or `JavaScriptSerializer` without strict type control.
- **ALWAYS** use **`System.Text.Json`** as the default serializer.
- If using **`Newtonsoft.Json`**, set `TypeNameHandling = TypeNameHandling.None` explicitly.
- Validate deserialized objects against expected schemas after parsing.

```csharp
// ✅ DO — System.Text.Json (safe by default)
var obj = JsonSerializer.Deserialize<MyDto>(jsonString);

// ✅ DO — Newtonsoft.Json safe configuration
var settings = new JsonSerializerSettings
{
    TypeNameHandling = TypeNameHandling.None
};
var obj = JsonConvert.DeserializeObject<MyDto>(jsonString, settings);

// ❌ DON'T
var formatter = new BinaryFormatter();
var obj = formatter.Deserialize(stream);

// ❌ DON'T
var settings = new JsonSerializerSettings
{
    TypeNameHandling = TypeNameHandling.All // Remote Code Execution risk
};
```

---

## 7. XML EXTERNAL ENTITY (XXE) (CWE-611)

- **ALWAYS** disable DTD processing and external entity resolution in XML parsers.
- Use `XmlReader` with safe `XmlReaderSettings` as the default XML parsing approach.
- Set `XmlResolver = null` on `XmlDocument` instances.
- Prefer **JSON** over XML for data exchange where possible.

```csharp
// ✅ DO — safe XmlReader settings
var settings = new XmlReaderSettings
{
    DtdProcessing = DtdProcessing.Prohibit,
    XmlResolver = null
};
using var reader = XmlReader.Create(inputStream, settings);

// ✅ DO — safe XmlDocument
var doc = new XmlDocument { XmlResolver = null };
doc.Load(inputStream);

// ❌ DON'T
var doc = new XmlDocument();
doc.Load(userSuppliedXml); // external entities enabled by default in older .NET
```

---

## 8. PATH TRAVERSAL (CWE-22)

- **NEVER** use user input directly to construct file paths.
- **ALWAYS** canonicalize paths with `Path.GetFullPath()` and verify they start within the allowed base directory.
- Use `Path.GetFileName()` to strip directory components from user-supplied file names.
- Maintain an allowlist of permitted file extensions.
- **NEVER** expose raw file system paths in error messages or API responses.

```csharp
// ✅ DO
var basePath = Path.GetFullPath("/var/app/uploads") + Path.DirectorySeparatorChar;  // "uploads2" must not match
var userFile = Path.GetFileName(userInput); // strips ../
var fullPath = Path.GetFullPath(Path.Combine(basePath, userFile));

var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
if (!fullPath.StartsWith(basePath, comparison))
    throw new UnauthorizedAccessException("Invalid file path.");

// ❌ DON'T
var path = Path.Combine("/var/app/uploads", userInput); // traversal possible
File.ReadAllText(path);
```

---

## 9. AUTHENTICATION & AUTHORIZATION

- **ALWAYS** use **ASP.NET Core Identity** or a proven identity provider (Azure AD / Entra ID).
- **NEVER** implement custom password hashing — use `IPasswordHasher<T>` (PBKDF2 by default).
- **ALWAYS** enforce HTTPS for all authentication endpoints.
- Apply **`[Authorize]`** by default — explicitly opt out with `[AllowAnonymous]` only where required.
- Use **Role-Based Access Control (RBAC)** or **Policy-Based Authorization** — never rely on client-side checks.
- Implement **MFA** for privileged accounts.
- Set short session / token lifetimes and implement token revocation.

```csharp
// ✅ DO — global authorization policy
builder.Services.AddAuthorizationBuilder()
    .SetFallbackPolicy(new AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser()
        .Build());

// ✅ DO — policy-based authorization
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("AdminOnly", policy =>
        policy.RequireRole("Admin"));
});

[Authorize(Policy = "AdminOnly")]
public IActionResult AdminPanel() { /* … */ }

// ❌ DON'T
// Relying on hidden UI elements or client-side role checks for access control
```

---

## 10. CRYPTOGRAPHY

- **NEVER** use broken algorithms: MD5, SHA-1, DES, 3DES, RC4, ECB mode.
- **ALWAYS** use: AES-256-GCM, RSA-3072+ (BSI: ≥ 3000 bit), ECDSA P-256+, SHA-256+ — full list and
  post-quantum guidance: `cryptography-security.md`.
- Use the **ASP.NET Core Data Protection API** for protecting application data (cookies, tokens).
- **NEVER** implement custom cryptographic algorithms.
- **NEVER** hardcode encryption keys — manage them via Azure Key Vault.
- Use **`RandomNumberGenerator`** (not `Random`) for all security-sensitive random values.

```csharp
// ✅ DO — cryptographically secure random
var token = new byte[32];
RandomNumberGenerator.Fill(token);
var tokenString = Convert.ToBase64String(token);

// ✅ DO — Data Protection API
var protector = _dataProtectionProvider.CreateProtector("MyApp.Purpose");
var protectedData = protector.Protect(sensitiveValue);

// ❌ DON'T
var rng = new Random();
var token = rng.Next().ToString(); // NOT cryptographically secure

using var md5 = MD5.Create(); // broken algorithm
```

---

## 11. ERROR HANDLING & LOGGING

- **NEVER** expose stack traces, internal paths, connection strings, or exception details to the client.
- Use **`app.UseExceptionHandler()`** in production — **never** `app.UseDeveloperExceptionPage()`.
- **NEVER** log passwords, tokens, PII, or secrets.
- Use structured logging with **Serilog** or **Microsoft.Extensions.Logging**.
- Log all security-relevant events: authentication failures, authorization denials, unexpected input.

```csharp
// ✅ DO — production error handling
if (app.Environment.IsProduction())
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();
}

// ✅ DO — structured logging (no secrets)
_logger.LogWarning("Login failed for user {UserId} from IP {IpAddress}", userId, ipAddress);

// ❌ DON'T
app.UseDeveloperExceptionPage(); // in production
_logger.LogError("Error: {Exception}", ex.ToString()); // may expose internals
_logger.LogInformation("Password used: {Password}", password);
```

---

## 12. DEPENDENCIES & SUPPLY CHAIN (IEC 62443 / CRA)

- **ALWAYS** pin NuGet package versions explicitly in `.csproj` — avoid floating versions (`*`).
- Run **`dotnet list package --vulnerable`** in every CI/CD pipeline — fail on High/Critical CVEs.
- Enable **Dependabot** or **Renovate** for automated security updates.
- Maintain an **SBOM** for all NuGet dependencies.
- **NEVER** use packages that are unmaintained, deprecated, or have known unpatched CVEs.
- **NEVER** import AI-suggested NuGet packages without verifying them on nuget.org — existence alone proves nothing (slopsquatting; checklist in `ai-agent-security.md` Section 7).

```xml
<!-- ✅ DO — exact version pinning in .csproj -->
<PackageReference Include="Microsoft.AspNetCore.Authentication.JwtBearer" Version="10.0.14" />
<PackageReference Include="Serilog.AspNetCore" Version="10.0.0" />
```

```bash
# ✅ DO — in CI
dotnet restore
dotnet list package --vulnerable --include-transitive
```

---

## 13. NETWORK & HTTP SECURITY (ASP.NET Core)

- **ALWAYS** enforce HTTPS with `app.UseHttpsRedirection()` and `app.UseHsts()`.
- Set secure HTTP headers: `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`.
- Use **`NWebsec`** or **`helmet`-equivalent middleware** for comprehensive header management.
- Implement **rate limiting** with ASP.NET Core's built-in `RateLimiter` middleware (.NET 7+).
- **NEVER** expose internal ports, admin endpoints, or Swagger UI in production without authentication.

```csharp
// ✅ DO — HTTPS + HSTS
app.UseHttpsRedirection();
app.UseHsts();

// ✅ DO — rate limiting (.NET 7+)
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;  // default is 503
    options.AddFixedWindowLimiter("default", opt =>
    {
        opt.PermitLimit = 100;
        opt.Window = TimeSpan.FromMinutes(1);
    });
});
app.UseRateLimiter();
app.MapControllers().RequireRateLimiting("default");  // a named policy only applies where it is required

// ✅ DO — secure headers
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers.Append("X-Content-Type-Options", "nosniff");
    ctx.Response.Headers.Append("X-Frame-Options", "DENY");
    ctx.Response.Headers.Append("Referrer-Policy", "no-referrer");
    await next();
});
```

---

## 14. AI-ASSISTED CODE — .NET / C# SPECIFIC

- AI frequently suggests `BinaryFormatter` — **always** replace with `System.Text.Json`.
- AI may suggest string-concatenated SQL queries — **always** replace with parameterized queries or EF Core.
- AI may suggest `@Html.Raw()` — **always** replace with `@variable` or `HtmlEncoder`.
- AI may suggest `TypeNameHandling.All` in Newtonsoft.Json — **always** set to `TypeNameHandling.None`.
- AI may suggest `MD5` or `SHA1` for security purposes — **always** use SHA-256 or stronger.
- **Always** verify AI-suggested NuGet packages on nuget.org — existence alone proves nothing (slopsquatting; checklist in `ai-agent-security.md` Section 7).
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 15. ABSOLUTE DON'TS — C# / .NET

| ❌ Never Use                                           | Reason                                   |
| ------------------------------------------------------ | ---------------------------------------- |
| `BinaryFormatter`                                      | Insecure deserialization — RCE (CWE-502) |
| String-concatenated SQL queries                        | SQL Injection (CWE-89)                   |
| `@Html.Raw()` with user data                           | XSS (CWE-79)                             |
| `TypeNameHandling.All` in Newtonsoft.Json              | Remote Code Execution                    |
| `XmlDocument` without `XmlResolver = null`             | XXE (CWE-611)                            |
| `DtdProcessing.Parse`                                  | XXE (CWE-611)                            |
| MD5 / SHA-1 / DES / RC4 for security                   | Broken cryptography                      |
| `new Random()` for security tokens                     | Not cryptographically secure             |
| Hardcoded secrets in source code or `appsettings.json` | Credential exposure                      |
| `app.UseDeveloperExceptionPage()` in production        | Information disclosure (CWE-209)         |
| Path construction from raw user input                  | Path traversal (CWE-22)                  |
| Floating NuGet versions (`*`) in production            | Supply chain risk                        |
| Unverified AI-suggested NuGet packages                 | Slopsquatting / typosquatting            |
| Custom password hashing implementations                | Weak credential storage                  |
| Disabling antiforgery validation                       | CSRF (CWE-352)                           |

---

_Maintained by: H2FSpawn
_Compliance: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25_
