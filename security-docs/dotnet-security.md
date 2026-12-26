# .NET / C# Specific Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when .NET or C# code is in scope — web applications, desktop
> applications (WPF, WinForms) and command-line tools alike.
> Global security rules always apply — see `security.md`.
> Last reviewed: 2026-12-23 (Section 1); 2026-12-24 (Sections 13 to 16); 2026-12-25 (Section 11; Section 12,
> tested with SDK 10.0.404 for `net8.0` and `net10.0`). The examples in Sections 13.1
> and 14 were tested with the .NET 11 runtime (target `net10.0`) on macOS, including the attack cases;
> of the revocation check, only the rejecting cases. The Windows-only parts (DPAPI, user settings, DLL
> search path, manifest) were compiled for `net10.0-windows` with the analyzers enabled and checked
> against the Microsoft documentation only — not run on Windows.

---

## 1. GENERAL RULES

- **ALWAYS** target the latest supported .NET LTS version — never use end-of-life runtimes.
- **ALWAYS** publish self-contained applications again for every .NET security update: they carry their own
  copy of the runtime, and an update of the installed runtime does not reach them (tested) —
  `dependency-security.md` Section 5.2.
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
- **NEVER** implement custom password hashing — use `IPasswordHasher<T>` (PBKDF2 by default). Raise
  `PasswordHasherOptions.IterationCount` from the default 100 000 to at least 220 000 (OWASP, HMAC-SHA512).
- ASP.NET Core Identity answers faster when an account does not exist, has no password or is locked, because it
  then computes no hash. **ALWAYS** close this gap as shown in `auth-security.md` Section 7.1.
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
- Use **`app.UseExceptionHandler()`** everywhere except in Development — **never**
  `app.UseDeveloperExceptionPage()`.
- **ALWAYS** test for Development, not for Production: with `IsProduction()`, an environment named `Staging`
  or a typo runs without the error page and without HSTS (tested). ASP.NET Core treats a missing name as
  Production.
- **NEVER** log passwords, tokens, PII, or secrets.
- Use structured logging with **Serilog** or **Microsoft.Extensions.Logging**.
- Log all security-relevant events: authentication failures, authorization denials, unexpected input.

```csharp
// ✅ DO — error page and HSTS in every environment except Development
if (!app.Environment.IsDevelopment())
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
- **ALWAYS** let the restore fail on High/Critical CVEs: NuGet audits packages during `dotnet restore`, but
  only warns by default. `dotnet list package --vulnerable` lists findings and exits with 0 (tested with
  SDK 10.0.404) — it does not stop a pipeline.
- Turn the warnings for missing audit data (`NU1900`, `NU1905`) into errors as well — otherwise the restore
  passes unchecked when the vulnerability data cannot be loaded (tested).
- **ALWAYS** set an audit source when a private feed is the only package source. A feed without vulnerability
  data is not reported: a vulnerable package passes without a warning (tested).
- Enable **Dependabot** or **Renovate** for automated security updates.
- Maintain an **SBOM** for all NuGet dependencies.
- **NEVER** use packages that are unmaintained, deprecated, or have known unpatched CVEs.
- **NEVER** import AI-suggested NuGet packages without verifying them on nuget.org — existence alone proves nothing (slopsquatting; checklist in `ai-agent-security.md` Section 7).

```xml
<!-- ✅ DO — exact version pinning in .csproj -->
<PackageReference Include="Microsoft.AspNetCore.Authentication.JwtBearer" Version="10.0.14" />
<PackageReference Include="Serilog.AspNetCore" Version="10.0.0" />
```

```xml
<!-- ✅ DO — Directory.Build.props: high and critical advisories stop the restore -->
<Project>
  <PropertyGroup>
    <NuGetAuditMode>all</NuGetAuditMode>  <!-- transitive packages too; default only from net10.0 on -->
    <!-- NU1903 high · NU1904 critical · NU1900/NU1905 no audit data: fail closed -->
    <WarningsAsErrors>$(WarningsAsErrors);NU1900;NU1903;NU1904;NU1905</WarningsAsErrors>
  </PropertyGroup>
</Project>
```

```xml
<!-- ✅ DO — nuget.config: packages only from the private feed, vulnerability data from nuget.org -->
<configuration>
  <packageSources>
    <clear />
    <add key="internal" value="https://nuget.mycompany.example/v3/index.json" />
  </packageSources>
  <auditSources>
    <clear />
    <add key="nuget.org" value="https://data.nuget.org/v3/index.json" />
  </auditSources>
</configuration>
```

```bash
# ✅ DO — in CI: fails with exit code 1 on a high or critical advisory
dotnet restore

# ❌ DON'T — as the only check: reports findings, but exits with 0
dotnet list package --vulnerable --include-transitive
```

---

## 13. NETWORK & HTTP SECURITY

The rules before Section 13.1 apply to ASP.NET Core applications; Section 13.1 applies to every
application that sends HTTP requests.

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

### 13.1 Outgoing HTTP requests (HttpClient)

- **ALWAYS** reuse one `HttpClient` (or use `IHttpClientFactory`) with `SocketsHttpHandler.PooledConnectionLifetime`
  set — a new client per request can exhaust the available sockets, a static client without a lifetime
  never sees DNS changes. Set timeouts (`HttpClient.Timeout`, `ConnectTimeout`).
- **NEVER** send requests to URLs taken from input, configuration or documents without an allowlist of
  scheme and host (SSRF, CWE-918). Desktop tools are affected too: a project file or document can point
  the tool at internal services or at a cloud metadata endpoint (`169.254.169.254`).
- A host-name allowlist alone is not enough — the name can resolve to an internal address (DNS
  rebinding). **ALWAYS** check the address that is actually connected, in
  `SocketsHttpHandler.ConnectCallback` (.NET 5+), and block loopback, private, link-local and
  unique-local ranges.
- **ALWAYS** set `AllowAutoRedirect = false` or validate every redirect target — the allowlist only
  checked the first URL. (.NET Core and later never follow a redirect from HTTPS to HTTP.)
- **NEVER** disable certificate validation — no `ServerCertificateCustomValidationCallback` that returns
  `true`, no `HttpClientHandler.DangerousAcceptAnyServerCertificateValidator` (CWE-295). For a service
  with an internal CA, trust exactly that CA: `X509ChainPolicy` with `TrustMode = CustomRootTrust` and
  `CustomTrustStore`, set on the handler through `SslOptions.CertificateChainPolicy` (.NET 7+).
- Give an internal CA a revocation service its clients can reach (an OCSP responder or a CRL): with the
  default online revocation check, certificates of a CA without one are rejected (tested). The check is
  done by the certificate engine of the operating system, so test it on every client platform with a
  revoked test certificate (macOS, for example, does not query responders on loopback addresses, so a
  local test responder does not work there). Use `X509RevocationMode.NoCheck` only for a CA that cannot
  publish revocation information, and keep its certificates short-lived.

```csharp
// ✅ DO — connect only to allowed addresses, no redirects, DNS changes picked up
private static readonly IPNetwork[] BlockedNetworks =   // System.Net.IPNetwork, .NET 8+
[
    IPNetwork.Parse("0.0.0.0/8"), IPNetwork.Parse("10.0.0.0/8"), IPNetwork.Parse("100.64.0.0/10"),
    IPNetwork.Parse("127.0.0.0/8"), IPNetwork.Parse("169.254.0.0/16"), IPNetwork.Parse("172.16.0.0/12"),
    IPNetwork.Parse("192.168.0.0/16"), IPNetwork.Parse("224.0.0.0/3"),
    IPNetwork.Parse("::/127"), IPNetwork.Parse("fc00::/7"), IPNetwork.Parse("fe80::/10"), IPNetwork.Parse("ff00::/8"),
];

private static bool IsAllowedAddress(IPAddress address)
{
    if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
    return !BlockedNetworks.Any(network => network.Contains(address));
}

private static readonly HttpClient Client = new(new SocketsHttpHandler
{
    AllowAutoRedirect = false,                          // a redirect would bypass the URL allowlist
    PooledConnectionLifetime = TimeSpan.FromMinutes(5), // a long-lived client still picks up DNS changes
    ConnectTimeout = TimeSpan.FromSeconds(10),
    ConnectCallback = async (context, cancellationToken) =>
    {
        // check the address that is actually connected, not only the host name
        IPAddress[] addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, cancellationToken);
        IPAddress target = addresses.FirstOrDefault(IsAllowedAddress)
            ?? throw new HttpRequestException("Target address is not allowed.");
        var socket = new Socket(target.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(new IPEndPoint(target, context.DnsEndPoint.Port), cancellationToken);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    },
})
{ Timeout = TimeSpan.FromSeconds(30) };
// In addition, check scheme and host of every URL against an allowlist before sending.

// ✅ DO — service with an internal CA: trust exactly that CA (.NET 7+)
var handler = new SocketsHttpHandler();
handler.SslOptions.CertificateChainPolicy = new X509ChainPolicy
{
    TrustMode = X509ChainTrustMode.CustomRootTrust,
    CustomTrustStore = { internalCaCertificate },   // shipped with the configuration, not downloaded
};

// ❌ DON'T — accepts every certificate, including an attacker's
var insecure = new HttpClientHandler { ServerCertificateCustomValidationCallback = (_, _, _, _) => true };
```

---

## 14. DESKTOP APPLICATIONS & COMMAND-LINE TOOLS

Desktop applications (WPF, WinForms and cross-platform UI frameworks) and command-line tools run with
the rights of the user who starts them, on machines you do not control. Their attack surface is what
they process (files, arguments, URLs), the processes they start, the libraries they load, where they
keep secrets and settings, and how they update.

### 14.1 Starting processes (CWE-78, CWE-88, CWE-427)

- **ALWAYS** pass arguments through `ProcessStartInfo.ArgumentList`, one entry per argument.
  **NEVER** build the `Arguments` string from input: a space adds arguments, and a quote ends the
  quoting — `a" --delete-all "b` inside `$"--input \"{inputFile}\""` reaches the child as three arguments,
  one of them `--delete-all` (tested).
- **ALWAYS** start executables by full path. For a bare file name, .NET searches the application
  directory and then the **current directory** before `PATH` — on Windows (the `CreateProcess` search
  order) and on Linux and macOS alike (tested on macOS). A file with the same name in a download or
  project folder runs instead of the real tool.
- **ALWAYS** set `UseShellExecute = false` explicitly. It is the default on .NET Core and later, but on
  .NET Framework the default is `true`: the shell then opens files by their type association.
- **NEVER** start `cmd.exe /c`, `powershell -Command` or `.bat`/`.cmd` files with arguments from input —
  the interpreter parses the command line again, and `ArgumentList` quoting does not protect against
  that. Call the program directly, or pass data through a file or standard input.
- **ALWAYS** set `WorkingDirectory`, remove secrets the child does not need from its environment, and
  wait with a timeout; kill the process tree when it expires.

```csharp
// ✅ DO — absolute path, one entry per argument, no shell, no inherited secret, bounded runtime
public static async Task<string> ConvertAsync(string toolPath, string inputFile, string outputDirectory)
{
    if (!Path.IsPathFullyQualified(toolPath) || !File.Exists(toolPath))
        throw new InvalidOperationException("The converter must be configured with an absolute path.");

    var psi = new ProcessStartInfo(toolPath)
    {
        UseShellExecute = false,
        WorkingDirectory = outputDirectory,
        RedirectStandardOutput = true,
    };
    psi.ArgumentList.Add("--input");
    psi.ArgumentList.Add(inputFile);        // spaces and quotes stay inside this one argument
    psi.Environment.Remove("API_TOKEN");    // the child does not need it

    using Process process = Process.Start(psi)!;
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
    try
    {
        Task<string> output = process.StandardOutput.ReadToEndAsync(timeout.Token);
        await process.WaitForExitAsync(timeout.Token);
        return await output;
    }
    catch (OperationCanceledException)
    {
        process.Kill(entireProcessTree: true);  // leave no hanging child behind
        throw;
    }
}

// ❌ DON'T — input becomes extra arguments; a bare name runs whatever "converter" is found first
Process.Start("converter", $"--input \"{inputFile}\"");
```

### 14.2 Secrets and settings on the user's machine (CWE-312, CWE-276)

- **NEVER** store passwords, tokens or keys in plain text — not in `appsettings.json`, not in the
  registry, not in `Properties.Settings`: WinForms and WPF user settings are written unencrypted as XML
  to `user.config` in the user profile.
- **ALWAYS** use the protection of the operating system for secrets a tool has to keep: on Windows DPAPI
  with `DataProtectionScope.CurrentUser` (package `System.Security.Cryptography.ProtectedData`) or the
  Credential Manager, on macOS the Keychain, on Linux the Secret Service. Applications that already use
  ASP.NET Core Data Protection can protect its keys with `ProtectKeysWithDpapi()`.
- Know what DPAPI protects against: other users of the machine and copies of the file without the
  user's logon credentials. It does **not** protect against code running as the same user — that code
  can call `Unprotect` as well. **NEVER** use `DataProtectionScope.LocalMachine` for user secrets: every
  process on the computer can decrypt them.
- **ALWAYS** keep settings and data in the user profile (`Environment.SpecialFolder.LocalApplicationData`
  or `ApplicationData`), never next to the executable — a correctly installed program directory is not
  writable for normal users, and where it is, every user can change everyone's settings.
- On Linux and macOS, **ALWAYS** create files that contain secrets owner-only
  (`FileStreamOptions.UnixCreateMode`, .NET 7+). Without it the mode follows the umask, usually `0644` —
  readable by every local user (tested). The property is not supported on Windows; guard it with
  `OperatingSystem.IsWindows()`.

```csharp
// ✅ DO — Windows: per-user location, encrypted with DPAPI for the current user
private static readonly string TokenFile = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ExampleTool", "token.bin");

public static void SaveToken(string token)
{
    byte[] encrypted = ProtectedData.Protect(Encoding.UTF8.GetBytes(token), null, DataProtectionScope.CurrentUser);
    Directory.CreateDirectory(Path.GetDirectoryName(TokenFile)!);
    File.WriteAllBytes(TokenFile, encrypted);
}

// ✅ DO — Linux / macOS: the file is owner-only from the moment it is created
var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
if (!OperatingSystem.IsWindows())
    options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
using var stream = new FileStream(path, options);

// ❌ DON'T — plain text in the user settings file
Properties.Settings.Default.ApiToken = token;
Properties.Settings.Default.Save();
```

### 14.3 Native libraries and the installation directory (CWE-427, CWE-276)

- **ALWAYS** set the DLL search path for P/Invoke explicitly:
  `[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]` for system libraries,
  `DllImportSearchPath.SafeDirectories` (application directory, System32, directories added with
  `AddDllDirectory`) when the application ships its own native libraries — together with an
  installation directory normal users cannot write. Without the attribute, the standard Windows search
  order applies, which includes the current directory and `PATH` (DLL planting).
- **NEVER** use the values analyzer CA5393 reports as unsafe: `AssemblyDirectory`,
  `ApplicationDirectory`, `UseDllDirectoryForDependencies`, `LegacyBehavior`. CA5392 reports P/Invokes
  without the attribute. Both rules are off by default: enable them with
  `<AnalysisMode>All</AnalysisMode>` (Section 1) or per rule in `.editorconfig` (tested: CA5392 without
  the attribute, CA5393 for `AssemblyDirectory`, no finding for `System32` and `SafeDirectories`).
- **ALWAYS** install into a directory normal users cannot write (`%ProgramFiles%` for per-machine
  installations). A program that runs elevated or is started by other users must never be loaded from
  a user-writable directory — whoever can write there replaces its files or plants DLLs next to it.
- **NEVER** let an installer or updater run elevated from a user-writable folder (Downloads,
  `%TEMP%`): Windows loads DLLs from the program's own folder first, so a DLL dropped there runs with
  administrator rights, and the file itself can be swapped between the check and the start. Verify and
  start it from a folder only administrators can write, or ship an MSI or MSIX package.

### 14.4 Updates and code signing (CWE-494, CWE-1328)

- **ALWAYS** sign your executables, libraries and installers — Authenticode with a timestamp on
  Windows, code signing and notarization on macOS — with the signing key in an HSM or a signing
  service, not on a build machine (`security.md` Section 3.5, `os-image-security.md` Section 3).
- An update channel is a code channel. **ALWAYS** verify an update before installing it against a key
  built into the application, independent of TLS — TLS protects the download, not the content
  (`os-image-security.md` Section 6). A checksum from the same server proves nothing once the server
  is compromised.
- **ALWAYS** sign a manifest that contains the version and the hash of the package, and reject versions
  that are not newer than the installed one — otherwise an attacker replays an old, vulnerable release
  with a valid signature.
- Prefer the update mechanism of the platform (MSIX, the system package manager) to a self-written
  updater. If you run your own update service for several products, channels or keys, build on an
  implementation of The Update Framework (TUF) instead of designing the protocol yourself — it also
  covers withheld updates and key rotation.

```csharp
// ✅ DO — verify a signed update manifest against the key built into the application, reject downgrades
public static bool IsValidUpdate(byte[] manifest, byte[] signature, byte[] package, Version installed)
{
    using var key = ECDsa.Create();
    key.ImportSubjectPublicKeyInfo(UpdateSigningKey, out _);           // P-256 public key, shipped with the app
    // signature as r||s (IEEE P1363); DER signatures, e.g. from OpenSSL: add DSASignatureFormat.Rfc3279DerSequence
    if (!key.VerifyData(manifest, signature, HashAlgorithmName.SHA256)) return false;

    UpdateManifest? info = JsonSerializer.Deserialize<UpdateManifest>(manifest);
    if (info is null || !Version.TryParse(info.Version, out Version? offered) || offered <= installed)
        return false;                                                   // no downgrade, no replay
    return SHA256.HashData(package).AsSpan().SequenceEqual(Convert.FromHexString(info.Sha256));
}

public record UpdateManifest(string Version, string Sha256);
```

### 14.5 Privileges (IEC 62443 FR2)

- **ALWAYS** run with the rights of the user (`asInvoker`). The C# compiler embeds a manifest with
  `asInvoker` by default; if you add your own `app.manifest`, keep that level.
  **NEVER** request `requireAdministrator` for the whole application.
- **ALWAYS** move the few operations that need administrator rights into a small, separate helper that
  is started elevated only for that operation.
- **ALWAYS** treat everything the elevated helper receives — arguments, files, pipe messages — as
  untrusted input from the unprivileged side. Accept only operations from an allowlist; never accept a
  path to execute or a command line.

```xml
<!-- ✅ DO — app.manifest: run with the rights of the user -->
<requestedExecutionLevel level="asInvoker" uiAccess="false" />

<!-- ❌ DON'T — the whole application runs as administrator -->
<requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
```

---

## 15. AI-ASSISTED CODE — .NET / C# SPECIFIC

- AI frequently suggests `BinaryFormatter` — **always** replace with `System.Text.Json`.
- AI may suggest string-concatenated SQL queries — **always** replace with parameterized queries or EF Core.
- AI may suggest `@Html.Raw()` — **always** replace with `@variable` or `HtmlEncoder`.
- AI may suggest `TypeNameHandling.All` in Newtonsoft.Json — **always** set to `TypeNameHandling.None`.
- AI may suggest `MD5` or `SHA1` for security purposes — **always** use SHA-256 or stronger.
- **Always** verify AI-suggested NuGet packages on nuget.org — existence alone proves nothing (slopsquatting; checklist in `ai-agent-security.md` Section 7).
- AI may build a regular expression from user input or match external input without a timeout —
  **always** escape the input and set a timeout or `RegexOptions.NonBacktracking` (Section 1).
- AI often builds `ProcessStartInfo.Arguments` with string interpolation and starts tools by bare name
  — **always** use `ArgumentList` and an absolute path (Section 14.1).
- AI often stores tokens in `Properties.Settings` or `appsettings.json` "for convenience" — **always**
  use DPAPI or the secret store of the operating system (Section 14.2).
- AI suggests `ServerCertificateCustomValidationCallback = (_, _, _, _) => true` to "fix" certificate
  errors with internal services — **always** trust the internal CA with `CustomRootTrust` instead
  (Section 13.1).
- AI may add `requireAdministrator` to the manifest when an operation fails with "access denied" —
  **always** find out which operation needs the rights and move only that into an elevated helper
  (Section 14.5).
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 16. ABSOLUTE DON'TS — C# / .NET

| ❌ Never Use                                              | Reason                                                   |
| --------------------------------------------------------- | -------------------------------------------------------- |
| `BinaryFormatter`                                         | Insecure deserialization — RCE (CWE-502)                 |
| String-concatenated SQL queries                           | SQL Injection (CWE-89)                                   |
| `@Html.Raw()` with user data                              | XSS (CWE-79)                                             |
| `TypeNameHandling.All` in Newtonsoft.Json                 | Remote Code Execution                                    |
| `XmlDocument` without `XmlResolver = null`                | XXE (CWE-611)                                            |
| `DtdProcessing.Parse`                                     | XXE (CWE-611)                                            |
| MD5 / SHA-1 / DES / RC4 for security                      | Broken cryptography                                      |
| `new Random()` for security tokens                        | Not cryptographically secure                             |
| Hardcoded secrets in source code or `appsettings.json`    | Credential exposure                                      |
| `app.UseDeveloperExceptionPage()` in production           | Information disclosure (CWE-209)                         |
| Path construction from raw user input                     | Path traversal (CWE-22)                                  |
| Floating NuGet versions (`*`) in production               | Supply chain risk                                        |
| Unverified AI-suggested NuGet packages                    | Slopsquatting / typosquatting                            |
| Custom password hashing implementations                   | Weak credential storage                                  |
| Disabling antiforgery validation                          | CSRF (CWE-352)                                           |
| `ProcessStartInfo.Arguments` built from input             | Argument injection (CWE-88)                              |
| Starting tools by bare file name                          | Runs a planted file from the current directory (CWE-427) |
| `cmd.exe /c` or `.bat` files with arguments from input    | Command injection (CWE-78)                               |
| Secrets in `Properties.Settings` (`user.config`)          | Plain text in the user profile (CWE-312)                 |
| `DataProtectionScope.LocalMachine` for user secrets       | Every process on the machine can decrypt them            |
| P/Invoke without `DefaultDllImportSearchPaths`            | DLL planting (CWE-427)                                   |
| Certificate validation callback that returns `true`       | Man-in-the-middle (CWE-295)                              |
| HTTP requests to URLs from input without an address check | SSRF (CWE-918)                                           |
| Updates without a signature check against a built-in key  | Malicious updates (CWE-494)                              |
| `requireAdministrator` for the whole application          | Every flaw runs with administrator rights                |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25*
