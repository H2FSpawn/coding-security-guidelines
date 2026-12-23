# PowerShell-Specific Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · CWE · OWASP

---

> This file is loaded by `security.md` when PowerShell code is in scope.
> Global security rules always apply — see `security.md`.
> Last reviewed: 2026-12-23 (Sections 1 and 4 only)

---

## 1. EXECUTION & ENVIRONMENT

- **NEVER** use `Invoke-Expression (iex)` with dynamic or user-supplied input — CWE-78 (OS Command Injection).
- **NEVER** use aliases in scripts (e.g., `ls`, `cat`, `%`, `?`) — use full cmdlet names exclusively.
- Set `Set-StrictMode -Version Latest` at the top of every script.
- Set `$ErrorActionPreference = 'Stop'` at the top of every script. It does **not** stop on a failing
  native command (`git`, `netsh`, `icacls`): set `$PSNativeCommandUseErrorActionPreference = $true`
  (PowerShell 7.4+), and in Windows PowerShell 5.1 check `$LASTEXITCODE` after every native command.
- **NEVER** detect success of a native command by matching its output text — the text is localized
  and changes between versions. Use the exit code or structured output.
- **NEVER** assign to automatic variables (`$Error`, `$Input`, `$Matches`, `$_`) — PSScriptAnalyzer reports
  it as `PSAvoidAssignmentToAutomaticVariable`.
- **NEVER** use `-ExecutionPolicy Bypass` in production scripts.
- **NEVER** use `Invoke-Expression`, `[ScriptBlock]::Create()`, or `Invoke-Command` with dynamic strings.

```powershell
# ✅ DO
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true   # PowerShell 7.4+: non-zero exit code throws

# ❌ DON'T
iex $userInput
Invoke-Expression $dynamicString
$error = & netsh advfirewall show allprofiles 2>&1         # overwrites the automatic $Error
if ($output -match 'completed successfully') { }           # English only — fails silently elsewhere
```

---

## 2. SECRETS & CREDENTIALS

- **NEVER** hardcode passwords, tokens, API keys, or certificates in any script.
- Use `Microsoft.PowerShell.SecretManagement` + `SecretStore` or **Azure Key Vault** exclusively.
- **NEVER** use `ConvertTo-SecureString` with `-AsPlainText -Force` on hardcoded strings.
- **NEVER** pass credentials via command-line arguments (visible in process lists).
- Use `[PSCredential]` objects for credential handling.

```powershell
# ✅ DO — retrieve from a registered vault (returns a SecureString by default)
$secret = Get-Secret -Name 'MyApiKey' -Vault 'AzureKeyVault'

# ❌ DON'T — hardcoded
$password = "P@ssw0rd123"
$secureString = ConvertTo-SecureString "P@ssw0rd123" -AsPlainText -Force
```

---

## 3. INPUT VALIDATION

- Validate **all** external input against an explicit allowlist before use.
- Use `[ValidateSet]`, `[ValidatePattern]`, `[ValidateRange]` parameter attributes.
- **NEVER** pass unvalidated input to `Start-Process`, `Invoke-Expression`, or any system call.
- Reject unexpected input explicitly — do not silently ignore.

```powershell
# ✅ DO
param(
    [Parameter(Mandatory)]
    [ValidateSet('Start', 'Stop', 'Restart')]
    [string]$Action,

    [Parameter(Mandatory)]
    [ValidatePattern('^[a-zA-Z0-9_-]{1,64}$')]
    [string]$ServiceName
)

# ❌ DON'T
param([string]$Action, [string]$ServiceName)
Start-Process $ServiceName $Action
```

---

## 4. ERROR HANDLING & LOGGING

- Use `try / catch / finally` for all operations that can fail.
- **NEVER** expose internal error details, stack traces, or system paths to end users.
- Log all security-relevant events (auth failures, access denials, unexpected input).
- **NEVER** log passwords, tokens, or PII.
- Use `Write-Error`, `Write-Warning`, `Write-Verbose` appropriately — not `Write-Host` for structured output.

```powershell
# ✅ DO
try {
    $result = Invoke-RestMethod -Uri $uri -Headers $headers
}
catch {
    # Log type and HTTP status only: the message of a web request error contains the URL,
    # which may carry tokens or API keys (logging-security.md Section 3.1).
    $status = $_.Exception.Response.StatusCode
    Write-Warning "Request failed: $($_.Exception.GetType().Name) status=$status"
    Write-Error 'Operation failed. Check logs for details.'
    throw
}
finally {
    # cleanup
}

# ❌ DON'T
try { Invoke-RestMethod -Uri $uri }
catch { Write-Host $_.Exception.ToString() }  # exposes internals and URLs
```

A check whose data collection fails must say so — skipping it silently makes the report look better
than the system is (`system-hardening-security.md` Section 5).

```powershell
# ✅ DO — every check ends as Pass, Fail or NotEvaluated, never silently skipped
function Test-Setting {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][scriptblock]$Collect,
        [Parameter(Mandatory)][scriptblock]$Evaluate
    )
    try {
        $global:LASTEXITCODE = 0   # a value left by an earlier native command must not count
        $data = & $Collect
        if ($LASTEXITCODE -ne 0) { throw "collector exited with $LASTEXITCODE" }
        if ($null -eq $data) { throw 'collector returned no data' }
    }
    catch {
        return [pscustomobject]@{ Check = $Name; Result = 'NotEvaluated'; Reason = $_.Exception.Message }
    }
    $result = if (& $Evaluate $data) { 'Pass' } else { 'Fail' }
    [pscustomobject]@{ Check = $Name; Result = $result; Reason = '' }
}

Test-Setting -Name 'Firewall enabled for all profiles' `
    -Collect { Get-NetFirewallProfile | Select-Object -ExpandProperty Enabled } `
    -Evaluate { param($enabled) @($enabled | Where-Object { "$_" -ne 'True' }).Count -eq 0 }  # NotConfigured counts as off

# ❌ DON'T — a failed collection drops the check from the report
$profiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue
if ($profiles) { foreach ($p in $profiles) { if (-not $p.Enabled) { $alerts.Add("$($p.Name) disabled") } } }
```

---

## 5. NETWORK & REMOTE CALLS

- **NEVER** disable SSL/TLS certificate validation (`-SkipCertificateCheck`, `[System.Net.ServicePointManager]::ServerCertificateValidationCallback`).
- Use **TLS 1.2 or higher** exclusively — and never pin TLS 1.2 alone, which disables TLS 1.3.
- PowerShell 7 uses `HttpClient`: `[Net.ServicePointManager]` settings have **no effect** on
  `Invoke-RestMethod` / `Invoke-WebRequest` there — use `-SslProtocol`.
- Use `Invoke-RestMethod` or `Invoke-WebRequest` — never raw `System.Net.WebClient` with disabled validation.
- Allowlist all permitted endpoints — reject unexpected URLs.

```powershell
# ✅ DO — PowerShell 7+: allow TLS 1.2 and 1.3 per request
Invoke-RestMethod -Uri $uri -SslProtocol Tls12, Tls13

# ✅ DO — Windows PowerShell 5.1 (.NET Framework 4.8): add TLS 1.2/1.3, keep OS defaults otherwise
[Net.ServicePointManager]::SecurityProtocol =
    [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

# ❌ DON'T
[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
Invoke-WebRequest -Uri $url -SkipCertificateCheck
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12   # pins 1.2, disables 1.3
```

---

## 6. FILE SYSTEM & PATH HANDLING

- **NEVER** use unvalidated user input in file paths — path traversal risk (CWE-22).
- Normalize the path and check that it lies **inside** the base directory — compare against the base
  **with a trailing separator** (otherwise `C:\Root\Data2` passes a check for `C:\Root\Data`) and
  case-insensitively on Windows. Symbolic links inside the base are not resolved by `GetFullPath`.
- **NEVER** write sensitive data to temp files without encryption and cleanup.
- Set restrictive ACLs on files containing sensitive data.

```powershell
# ✅ DO
$basePath = [System.IO.Path]::GetFullPath('C:\Root\Data') + [System.IO.Path]::DirectorySeparatorChar
$fullPath = [System.IO.Path]::GetFullPath((Join-Path -Path $basePath -ChildPath $userInput))
if (-not $fullPath.StartsWith($basePath, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'Path traversal attempt detected.'
}

# ❌ DON'T
Get-Content "C:\data\$userInput"
```

---

## 7. CODE SIGNING & INTEGRITY (IEC 62443)

- All production PowerShell scripts **must** be signed with a trusted code-signing certificate.
- Set execution policy to `AllSigned` or `RemoteSigned` in production environments — but treat it as a
  safety net, **not a security boundary** (any user can bypass it). Enforce with application control
  (e.g., App Control for Business / WDAC, AppLocker) where scripts must be trusted.
- Verify script integrity before execution in automated pipelines.
- **NEVER** bypass signing requirements with `-ExecutionPolicy Bypass` in production.

```powershell
# ✅ DO — sign script
Set-AuthenticodeSignature -FilePath .\MyScript.ps1 -Certificate $cert

# ✅ DO — enforce in environment
Set-ExecutionPolicy AllSigned -Scope LocalMachine
```

---

## 8. LEAST PRIVILEGE (IEC 62443 FR2)

- Scripts must run under a **dedicated service account** with minimum required permissions.
- **NEVER** run scripts as `SYSTEM` or domain admin unless strictly required and documented.
- Use **Just Enough Administration (JEA)** for remote management tasks.
- Scope all API tokens and credentials to minimum required access.

---

## 9. MODULES & DEPENDENCIES

- Only install modules from **approved, verified sources** (PowerShell Gallery or an internal feed) and
  check the publisher and, on Windows, the Authenticode signature (`Get-AuthenticodeSignature` —
  not available on macOS/Linux; there rely on the pinned version from a verified publisher).
- Pin module versions exactly: `RequiredVersion` — `ModuleVersion` is only a **minimum** version.
- Install pinned versions explicitly, e.g. `Install-PSResource -Name Az.KeyVault -Version '<exact>'`.
- Maintain an **SBOM** entry for every imported module.
- **NEVER** import AI-suggested modules without verifying they exist and are legitimate — existence alone proves nothing (slopsquatting; checklist in `ai-agent-security.md` Section 7).
- Check for known CVEs before adding any new module.

```powershell
# ✅ DO
#Requires -Modules @{ ModuleName = 'Az.KeyVault'; RequiredVersion = '4.9.0' }   # exact version

# ❌ DON'T
Import-Module SomeUnverifiedModule
#Requires -Modules @{ ModuleName = 'Az.KeyVault'; ModuleVersion = '4.9.0' }    # minimum only — any newer version loads
```

---

## 10. STATIC ANALYSIS

- Run **PSScriptAnalyzer** on every script before commit.
- All PSScriptAnalyzer warnings must be resolved or explicitly documented with justification.
- Integrate PSScriptAnalyzer into the CI/CD pipeline (fail build on errors).

```powershell
# ✅ DO — run before commit
Invoke-ScriptAnalyzer -Path .\MyScript.ps1 -Severity Error, Warning
```

---

## 11. AI-ASSISTED CODE — POWERSHELL SPECIFIC

- **NEVER** use AI-suggested aliases — always expand to full cmdlet names.
- Verify publisher, source repository and release history of every AI-suggested module before importing — existence alone proves nothing (slopsquatting; checklist in `ai-agent-security.md` Section 7).
- AI may suggest `Invoke-Expression` — **always** replace with a safe alternative.
- AI may suggest `-SkipCertificateCheck` — **always** remove.
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 12. ABSOLUTE DON'TS — POWERSHELL

| ❌ Never Use                                         | Reason                            |
| ---------------------------------------------------- | --------------------------------- |
| `Invoke-Expression` / `iex` with dynamic input       | OS Command Injection (CWE-78)     |
| Aliases in scripts (`ls`, `cat`, `%`, `?`)           | Readability & maintainability     |
| `-ExecutionPolicy Bypass` in production              | Bypasses security controls        |
| `-SkipCertificateCheck`                              | MitM attack risk                  |
| Hardcoded credentials                                | Credential exposure               |
| `ConvertTo-SecureString` on hardcoded strings        | Credential exposure               |
| `Write-Host` for structured output                   | Not pipeline-safe                 |
| Unvalidated input in file paths                      | Path traversal (CWE-22)           |
| Running as SYSTEM/domain admin without justification | Violates least privilege          |
| Unverified AI-suggested modules                      | Slopsquatting / supply chain risk |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · CWE · OWASP*
