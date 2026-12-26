# Logging, Monitoring & Audit Trail Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when logging, monitoring, alerting,
> audit trails, or observability code is in scope.
> Global security rules always apply — see `security.md`.
> Applies to all languages, all environments, and all supported platforms
> (AWS, Azure, GCP, on-premise, Kubernetes). Last reviewed: 2026-12-21 (Section 7.1: 2026-12-23;
> Section 5: 2026-12-25)

---

## 1. GENERAL RULES

- **NEVER** log sensitive data: passwords, tokens, API keys, PII, payment data, or session IDs — CWE-532.
- **ALWAYS** log security-relevant events: authentication, authorization failures, privilege changes, and data access.
- **NEVER** allow log injection — sanitize all user-supplied data before including it in log entries — CWE-117.
- **ALWAYS** ship logs to a centralized, tamper-evident log management system.
- **NEVER** store logs only on the application host — they must survive instance termination.
- **ALWAYS** enforce log retention policies aligned with compliance requirements.
- **ALWAYS** protect log integrity — logs must be append-only and protected from modification.
- **NEVER** expose raw logs or log management interfaces to the public internet.
- **ALWAYS** set up alerting on critical security events — logging without alerting is insufficient.

---

## 2. WHAT TO LOG — SECURITY EVENTS

Every security-relevant event must produce a structured log entry containing:

- **When** — ISO 8601 timestamp with timezone (UTC preferred)
- **Who** — user ID, service account, or IP address (never username/password)
- **What** — action performed and resource affected
- **Where** — service name, host, environment
- **Outcome** — success or failure
- **Correlation ID** — request/trace ID for cross-service tracing

| Event Category | Must Log |
| --- | --- |
| Authentication | Login success, login failure, logout, MFA success/failure |
| Authorization | Access denied, privilege escalation attempt |
| Account Management | Password change, MFA enrollment/removal, account lock/unlock, role change |
| Session Management | Session created, session expired, session invalidated |
| Data Access | Access to sensitive data, bulk data export, PII access |
| Input Validation | Repeated validation failures (potential attack pattern) |
| System Events | Service start/stop, config change, dependency failure |
| Admin Operations | User creation/deletion, permission changes, secret rotation |
| Security Controls | WAF block, rate limit triggered, IP block |
| Errors | Unhandled exceptions (without sensitive data), security control failures |

```python
# ✅ DO — structured security event logging (Python + structlog)
import structlog
from datetime import UTC, datetime

logger = structlog.get_logger()

def log_auth_event(
    event: str,
    user_id: str,
    ip_address: str,
    success: bool,
    correlation_id: str,
    reason: str = None,
):
    logger.info(
        event,
        timestamp=datetime.now(UTC).isoformat(),
        user_id=user_id,
        ip_address=ip_address,
        success=success,
        reason=reason,
        correlation_id=correlation_id,
        service="auth-service",
        environment="production",
    )

# Usage
log_auth_event(
    event="auth.login.failure",
    user_id="usr_abc123",
    ip_address=request.client.host,
    success=False,
    correlation_id=request.state.correlation_id,
    reason="invalid_credentials",
)

# ❌ DON'T — logging sensitive data
logger.info(f"Login failed for user {email} with password {password}")
logger.info(f"Token: {jwt_token}")
logger.info(f"User data: {user.__dict__}")  # may contain PII or hashed passwords
```

```javascript
// ✅ DO — structured security event logging (Node.js + Pino)
import pino from "pino";

const logger = pino({
  level: "info",
  timestamp: pino.stdTimeFunctions.isoTime,
  redact: {
    paths: ["password", "token", "authorization", "cookie", "secret"],
    censor: "[REDACTED]",
  },
});

function logSecurityEvent({ event, userId, ipAddress, success, correlationId, reason = null }) {
  logger.info({
    event,
    userId,
    ipAddress,
    success,
    correlationId,
    reason,
    service: "api-gateway",
    environment: process.env.NODE_ENV,
  });
}

logSecurityEvent({
  event: "auth.login.success",
  userId: "usr_abc123",
  ipAddress: req.ip,
  success: true,
  correlationId: req.headers["x-correlation-id"],
});

// ❌ DON'T
console.log(`Login: ${req.body.email} / ${req.body.password}`);  // logs credentials
logger.info({ user: req.user, token: req.headers.authorization });  // logs token
```

```csharp
// ✅ DO — structured security event logging (C# + Serilog)
using Serilog;

Log.Logger = new LoggerConfiguration()
    .MinimumLevel.Information()
    .Destructure.ByTransforming<User>(u => new { u.Id, u.Role })  // exclude sensitive fields
    .WriteTo.Console(new JsonFormatter())
    .WriteTo.Seq("https://seq.internal.example.com")
    .CreateLogger();

Log.Information(
    "Security event: {Event} | UserId: {UserId} | IP: {IpAddress} | Success: {Success} | CorrelationId: {CorrelationId}",
    "auth.login.failure",
    userId,
    ipAddress,
    false,
    correlationId
);

// ❌ DON'T
_logger.LogInformation($"User {email} logged in with password {password}");
_logger.LogDebug("JWT: {Token}", jwtToken);
```

---

## 3. WHAT NEVER TO LOG (CWE-532)

- **NEVER** log any of the following — even partially or masked:

| Data Type | Examples |
| --- | --- |
| Passwords | Login passwords, API passwords, service account passwords |
| Tokens & Keys | JWT tokens, API keys, OAuth tokens, refresh tokens, session IDs |
| Payment Data | Card numbers (PAN), CVV, expiry dates, bank account numbers |
| PII (depending on jurisdiction) | Full name + address + DOB combined, national ID numbers, passport numbers |
| Health Data | Medical records, diagnoses, prescriptions |
| Cryptographic Material | Private keys, symmetric keys, key material |
| Secret Values | Environment variable values containing secrets |
| Full Request Bodies | May contain passwords, tokens, or PII |
| Full HTTP Headers | `Authorization`, `Cookie`, `Set-Cookie` headers |

```python
# ✅ DO — redact sensitive fields before logging (Python)
SENSITIVE_FIELDS = {"password", "token", "api_key", "secret", "authorization", "cookie"}

def sanitize_for_logging(data: dict) -> dict:
    return {
        k: "[REDACTED]" if k.lower() in SENSITIVE_FIELDS else v
        for k, v in data.items()
    }

request_log = sanitize_for_logging(request.headers)
logger.info("Incoming request", headers=request_log)

# ❌ DON'T
logger.info("Request headers", headers=dict(request.headers))  # logs Authorization, Cookie
logger.debug("Request body", body=await request.json())        # may log passwords
```

```javascript
// ✅ DO — Pino redact plugin: automatic field redaction
const logger = pino({
  redact: {
    paths: [
      "password",
      "token",
      "refreshToken",
      "authorization",
      "cookie",
      "*.password",
      "*.token",
      "req.headers.authorization",
      "req.headers.cookie",
    ],
    censor: "[REDACTED]",
  },
});

// ❌ DON'T
app.use((req, res, next) => {
  console.log(JSON.stringify(req.body));     // logs passwords from login requests
  console.log(JSON.stringify(req.headers));  // logs Authorization and Cookie headers
  next();
});
```

### 3.1 Exception messages and tracebacks

Exception text is data you did not write. HTTP clients put the full request URL into their error
messages (e.g., httpx: `Client error '401 Unauthorized' for url 'https://…/<API-KEY>'`), database
drivers include connection strings or row values, validation libraries echo the rejected input.
A logged traceback carries all of it into the log pipeline.

- **NEVER** log the message or traceback of an exception that may contain a URL, connection string,
  credential or input value — log the exception **type** and a status code instead.
- **ALWAYS** treat URLs with an API key in the path or query as secrets; prefer providers that
  accept the key in a header, and keep the URL out of logs either way.
- **ALWAYS** configure validation libraries not to echo input in errors where secrets are validated
  (see `python-security.md` Section 2).
- **ALWAYS** add a test that triggers the failure path and asserts that neither the secret nor a
  traceback reaches the log (see `security.md` Section 3.9).

```python
# ✅ DO — httpx: log the status and error type, never the exception text
async def fetch(client: httpx.AsyncClient, payload: dict) -> dict | None:
    try:
        response = await client.post(PROVIDER_URL, json=payload)  # URL contains the API key
        response.raise_for_status()
        return response.json()
    except httpx.HTTPStatusError as exc:
        logger.error("provider.request_failed", status_code=exc.response.status_code)
    except (httpx.RequestError, ValueError) as exc:  # ValueError: invalid JSON
        logger.error("provider.request_failed", error_type=type(exc).__name__)
    return None

# ❌ DON'T — the rendered traceback contains the URL and therefore the API key
async def fetch(client: httpx.AsyncClient, payload: dict) -> dict | None:
    try:
        response = await client.post(PROVIDER_URL, json=payload)
        response.raise_for_status()
        return response.json()
    except Exception:
        logger.exception("provider.request_failed")
        return None
```

- Exception objects can leak without being logged. In Python, `urllib.error.HTTPError` is also the
  open response; if it is not closed, the interpreter reports it at clean-up as a `ResourceWarning`
  that includes its repr — and with it the reason text, which a server or proxy may fill with the
  request URL. **ALWAYS** close the error object in the `except` block, keep only status code and
  exception type, and raise your own exception `from None`. Run the failure-path test with warnings
  enabled (`warnings.simplefilter("always")`, then `gc.collect()`) and assert that the key appears in
  no log line and no warning.

```python
# ✅ DO — urllib: close the error (it is also the response), keep only the status code
def fetch(url: str) -> bytes:
    """url contains the API key — it must not reach logs, warnings or the raised exception."""
    try:
        with urllib.request.urlopen(url, timeout=10) as response:
            return response.read()
    except urllib.error.HTTPError as exc:
        exc.close()  # unclosed, it is reported as ResourceWarning together with its repr
        error = FetchError("http_error", exc.code)
    raise error from None
```

- Some services fall back to a generated password or token when their secret file is missing and
  write it to their own log in plain text. Before forwarding a service log to a central system or
  archive, **ALWAYS** check the service's log messages (documentation or source) for lines that can
  contain secrets and drop them at the source; forward only the lines you need (allowlist filter),
  not the whole file.

---

## 4. LOG INJECTION PREVENTION (CWE-117)

- **NEVER** concatenate raw user input directly into log messages.
- **ALWAYS** use structured logging with parameterized fields — never string interpolation with user data.
- **ALWAYS** strip or encode newline characters (`\n`, `\r`) from user-supplied data before logging.
- **NEVER** log user-supplied data in formats that allow log forging (e.g., injecting fake log entries).

```python
# ✅ DO — structured logging with parameterized fields (Python)
# User input is passed as a structured field — not interpolated into the message
logger.warning(
    "auth.login.failure",
    username=sanitize_log_field(user_input),  # sanitized
    ip_address=ip_address,
)

def sanitize_log_field(value: str) -> str:
    # Remove newlines to prevent log injection
    return value.replace("\n", "").replace("\r", "").replace("\t", "")[:256]

# ❌ DON'T — direct interpolation of user input
username = request.form.get("username")
logger.warning(f"Login failed for user: {username}")
# Attacker input: "admin\nINFO auth.login.success user_id=admin success=true"
# Result: forged log entry injected
```

```javascript
// ✅ DO — structured fields, no string interpolation (Node.js)
const username = sanitizeLogField(req.body.username);

logger.warn({
  event: "auth.login.failure",
  username,  // structured field — not interpolated
  ip: req.ip,
});

function sanitizeLogField(value) {
  if (typeof value !== "string") return "[invalid]";
  return value.replace(/[\n\r\t]/g, "").slice(0, 256);
}

// ❌ DON'T
logger.warn(`Login failed for: ${req.body.username}`);  // log injection risk
```

---

## 5. CENTRALIZED LOG MANAGEMENT

- **ALWAYS** ship logs to a centralized SIEM or log management platform in real time.
- **NEVER** store security-relevant logs only on the local filesystem.
- **ALWAYS** use a dedicated log shipping agent — do not rely on application-level log forwarding alone.
- **ALWAYS** encrypt logs in transit (TLS) and at rest. Make the log shipper check the certificate **and** the
  host name of its target. Fluent Bit checks only the certificate by default: with `tls.verify` alone, it sent
  logs to a server whose certificate belonged to another name (tested with 5.2.1).
- **ALWAYS** keep the log shipper up to date. It runs on every node, reads every log and processes data from
  outside: CVE-2024-4323 and CVE-2026-61674 are critical vulnerabilities in Fluent Bit.
- **ALWAYS** enforce log integrity — use append-only storage or cryptographic chaining.
- **NEVER** grant application services write access to delete or modify existing log entries.

| Platform | Recommended Stack |
| --- | --- |
| AWS | CloudWatch Logs + CloudTrail + OpenSearch / Splunk |
| Azure | Azure Monitor + Log Analytics + Microsoft Sentinel |
| GCP | Cloud Logging + Chronicle / Splunk |
| On-Premise | ELK Stack (Elasticsearch, Logstash, Kibana) + Filebeat |
| Multi-Cloud | Datadog, Splunk, Grafana Loki + Promtail |
| Kubernetes | Fluent Bit + Loki / Elasticsearch |

```yaml
# ✅ DO — Kubernetes: Fluent Bit DaemonSet for centralized log shipping
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: fluent-bit
  namespace: logging
spec:
  selector:
    matchLabels:
      app: fluent-bit
  template:
    metadata:
      labels:
        app: fluent-bit
    spec:
      serviceAccountName: fluent-bit
      containers:
        - name: fluent-bit
          image: fluent/fluent-bit:5.2.1
          args: ["-c", "/fluent-bit/etc/fluent-bit.yaml"]   # the image starts with fluent-bit.conf
          volumeMounts:
            - name: varlog
              mountPath: /var/log
              readOnly: true
            - name: config
              mountPath: /fluent-bit/etc/
      volumes:
        - name: varlog
          hostPath:
            path: /var/log
        - name: config
          configMap:
            name: fluent-bit-config
```

```yaml
# ✅ DO — fluent-bit.yaml: ship to Loki over TLS, check the certificate and the host name
# (the older format, fluent-bit.conf, is deprecated from the end of 2026)
pipeline:
  outputs:
    - name: loki
      match: '*'
      host: loki.internal.example.com
      port: 3100
      tls: on
      tls.verify: on
      tls.verify_hostname: on   # default: off
      labels: job=fluentbit, env=production
```

---

## 6. LOG RETENTION POLICY

- **ALWAYS** define and enforce log retention periods aligned with regulatory requirements.
- **NEVER** delete security audit logs before the minimum retention period has elapsed.
- **ALWAYS** archive security audit logs to cold storage after the hot retention period — do not
  delete them before their **maximum** period has elapsed either.
- **ALWAYS** enforce immutability on archived logs — use S3 Object Lock, Azure Immutable Blob Storage, or equivalent.
- **ALWAYS** define a maximum retention for **every copy** of log data, not only the search index:
  raw archive files kept by the collector, secondary syslog receivers and exported copies. Logs with
  personal data (client addresses, user names, device identifiers) need an end date even in cold
  storage (GDPR Art. 5(1)(e)). Remove log destinations that only duplicate another one — every extra
  copy is another retention to enforce.
- **ALWAYS** enforce the retention period inside the search or SIEM index itself with an automatic
  lifecycle policy (e.g., OpenSearch ISM, Elasticsearch ILM: delete after N days) from the first day
  of operation — a documented period without a deletion job is not enforced.
- Time-based indices without a lifecycle policy grow until the cluster runs out of memory: logins,
  dashboards and alerting then fail together. **ALWAYS** monitor shard count and heap or disk usage,
  and size new indices (shards per index) for the expected daily volume.

| Log Type | Minimum Retention | Recommended Retention |
| --- | --- | --- |
| Authentication & Authorization | 1 year | 2 years |
| Admin & Privilege Operations | 2 years | 3 years |
| Data Access (PII / sensitive) | 2 years | 3 years |
| Security Incidents | 3 years | 5 years |
| Application Errors | 90 days | 1 year |
| Infrastructure / System Logs | 90 days | 1 year |
| Network Flow Logs | 90 days | 1 year |

```hcl
# ✅ DO — Terraform: S3 log bucket with Object Lock (immutable retention)
resource "aws_s3_bucket" "audit_logs" {
  bucket              = "mycompany-audit-logs-production"
  object_lock_enabled = true   # must be set when the bucket is created
}

resource "aws_s3_bucket_object_lock_configuration" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id

  rule {
    default_retention {
      mode = "COMPLIANCE"  # COMPLIANCE — cannot be overridden even by root
      years = 3
    }
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = var.kms_key_arn
    }
  }
}

resource "aws_s3_bucket_public_access_block" "audit_logs" {
  bucket                  = aws_s3_bucket.audit_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
```

---

## 7. ALERTING & MONITORING

- **ALWAYS** configure real-time alerts on critical security events — logging without alerting is insufficient.
- **NEVER** rely solely on manual log review — automate detection of anomalous patterns.
- **ALWAYS** define alert severity levels and escalation paths.
- **ALWAYS** test alerts regularly — a silent alert is the same as no alert.
- **ALWAYS** integrate alerts with an on-call system (PagerDuty, OpsGenie, VictorOps).
- **ALWAYS** test every alerting channel **end to end** on a schedule: a test alert must reach the
  recipient, not just leave the sender. A channel that fails silently looks exactly like "everything
  is fine" — for example a local mail relay that cannot deliver.
- **ALWAYS** alert on **missing success** (no successful backup, no heartbeat within the expected
  interval), not only on reported failures.
- **ALWAYS** keep success notifications out of the failure channel — check the product's default
  routing, which may send everything — so that real alerts are not lost in the noise.

| Security Event | Alert Severity | Response SLA |
| --- | --- | --- |
| Multiple failed logins (brute force) | HIGH | 15 minutes |
| Successful login from new country/IP | MEDIUM | 1 hour |
| Privilege escalation | CRITICAL | 5 minutes |
| Admin account login outside business hours | HIGH | 15 minutes |
| Secret or credential accessed | HIGH | 15 minutes |
| WAF rule triggered repeatedly | MEDIUM | 1 hour |
| Rate limit exceeded on auth endpoint | MEDIUM | 1 hour |
| Certificate expiry < 14 days | HIGH | 4 hours |
| Unhandled exception spike | MEDIUM | 1 hour |
| Log pipeline failure | CRITICAL | 5 minutes |

```yaml
# ✅ DO — Prometheus alerting rules for security events
groups:
  - name: security-alerts
    rules:
      - alert: BruteForceDetected
        expr: |
          sum(rate(auth_login_failure_total[5m])) by (ip_address) > 10
        for: 2m
        labels:
          severity: high
          team: security
        annotations:
          summary: "Brute force attack detected from {{$labels.ip_address }}"
          description: "More than 10 failed login attempts per minute from a single IP."
          runbook: "https://wiki.internal/runbooks/brute-force"

      - alert: PrivilegeEscalationAttempt
        expr: |
          increase(authz_privilege_escalation_attempt_total[5m]) > 0
        for: 0m
        labels:
          severity: critical
          team: security
        annotations:
          summary: "Privilege escalation attempt detected"
          runbook: "https://wiki.internal/runbooks/privilege-escalation"

      - alert: LogPipelineFailure
        expr: |
          fluent_bit_output_errors_total > 0
        for: 5m
        labels:
          severity: critical
          team: platform
        annotations:
          summary: "Log shipping pipeline failure — audit trail at risk"
```

### 7.1 Testing detection rules

A detection rule written from documentation or a guessed log format may never fire — and nothing
reports that.

- Before a rule goes live, **ALWAYS** test it with the SIEM's own test tool against **real** log lines
  taken from the archive (not lines written from memory), plus at least one negative sample that must
  not match.
- **ALWAYS** test every condition in both directions, not only the rule as a whole: a negation or
  exclusion written in a syntax the engine does not support is often accepted without an error and
  then never matches.
- **ALWAYS** check in the tool's verbose output that your rule is the one that matches: a more generic
  built-in rule may match first, and a field condition may refer to a field the decoder never sets. In
  engines that stop at the first matching child rule, place your specific alert rules before your own
  counting or catch-all rules under the same parent.
- For correlation rules (e.g., brute force by source address), **ALWAYS** check that the fields they
  correlate on are actually extracted.
- **ALWAYS** review periodically which custom rules have produced no hit for weeks: a rule that never
  fires is either unnecessary or broken. Failures that only reach a low-level catch-all rule (e.g., a
  backup job failing daily) stay unnoticed.

---

## 8. AUDIT TRAIL INTEGRITY

- **ALWAYS** treat audit logs as a security control — protect them with the same rigor as production data.
- **NEVER** allow application services to delete or modify audit log entries.
- **ALWAYS** use append-only log streams — write once, read many.
- **ALWAYS** implement log integrity verification — use cryptographic hashing or chaining where supported.
- **ALWAYS** separate audit log storage from application log storage.
- **ALWAYS** restrict audit log access to authorized security and compliance personnel only.

```python
# ✅ DO — append-only audit log writer (Python)
import json
from datetime import UTC, datetime
from pathlib import Path

class AuditLogger:
    def __init__(self, log_path: str):
        self._path = Path(log_path)

    def log(self, event: dict) -> None:
        entry = {
            **event,
            "timestamp": datetime.now(UTC).isoformat(),
        }
        # Append-only — 'a' mode never truncates
        with open(self._path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
            f.flush()

audit = AuditLogger("/var/log/audit/security.jsonl")
audit.log({
    "event": "admin.user.deleted",
    "actor_id": current_user.id,
    "target_user_id": str(user_id),
    "ip_address": request.client.host,
    "correlation_id": request.state.correlation_id,
})

# ❌ DON'T — writable log that can be truncated or overwritten
with open("audit.log", "w") as f:  # 'w' mode truncates — destroys audit trail
    f.write(json.dumps(entry))
```

### 8.1 When audit storage is full or not writable

- **ALWAYS** define what the system does when audit storage runs low, is full or cannot be written:
  stop (integrity first) or keep running and rely on forwarding (availability first). Document the
  choice and the reason — on systems that control physical processes, halting can be the larger risk.
- **ALWAYS** forward audit events to a central system, so a local storage failure does not lose them.
- **ALWAYS** alert at a low-water mark, before the storage is full, and again when writing fails.
- **NEVER** drop audit events silently. Application code that writes its own audit trail treats a
  failed write as an error: refuse the security-relevant action, or queue the event and alert.
- **ALWAYS** test the failure path: fill or remount read-only the audit volume on a test system and
  check that the documented behaviour and the alert occur.
- **ALWAYS** check the daemon's log after changing an audit configuration. auditd skips an invalid
  line, logs the error and starts anyway with the default for that setting — the service manager
  reports success. A trailing comment, or `email` without a working `sendmail`, is such an error.

```ini
# ✅ DO — auditd.conf, integrity first: warn early, stop before events are lost (auditd.conf(5))
# Comments must be on their own line: a trailing comment invalidates the line.
# email instead of syslog only where a working sendmail exists — otherwise the line is rejected.
space_left = 25%
space_left_action = syslog
# single: single-user mode, no further unaudited activity
admin_space_left = 10%
admin_space_left_action = single
disk_full_action = halt
disk_error_action = halt
# keep_logs: never overwrite old logs; archive them centrally
max_log_file_action = keep_logs
```

```ini
# ❌ DON'T — failures go unnoticed and events are lost
disk_full_action = ignore
disk_error_action = ignore
# rotate with a small num_logs: the oldest events are overwritten
max_log_file_action = rotate
```

Availability first: `rotate` (oldest local events are lost) or `suspend` (auditd stays alive but stops
writing to disk) — only together with central forwarding and an alert on the condition.

---

## 9. AI-ASSISTED CODE — LOGGING SPECIFIC

- AI frequently uses `console.log(req.body)` or `print(request.data)` for debugging — **always** remove before committing and **never** log request bodies containing credentials.
- AI may suggest logging full exception objects — **always** sanitize exceptions before logging to avoid leaking stack traces with sensitive data to external systems.
- AI may suggest string interpolation with user input in log messages — **always** use structured parameterized logging.
- AI may omit log redaction for sensitive fields — **always** configure redaction for `password`, `token`, `authorization`, `cookie`, and `secret` fields.
- AI may suggest local file logging only — **always** ship to a centralized log management system.
- AI may omit security event logging entirely — **always** add explicit log entries for auth, authz, and admin events.
- AI may suggest `console.log` in production Node.js — **always** use a structured logger (Pino, Winston) with log levels.
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 10. ABSOLUTE DON'TS — LOGGING & MONITORING

| ❌ Never Do | Reason |
| --- | --- |
| Log passwords, tokens, API keys, or session IDs | Credential exposure in log storage (CWE-532) |
| Log full request bodies without sanitization | PII and credential leakage |
| Log full HTTP headers without redaction | `Authorization` and `Cookie` header exposure |
| Interpolate user input directly into log messages | Log injection / log forging (CWE-117) |
| Store logs only on the local application host | Logs lost on instance termination |
| Allow application services to delete log entries | Audit trail tampering |
| Expose log management interfaces to the internet | Unauthorized access to sensitive audit data |
| Log without structured format (plain text only) | Unqueryable, unparseable in SIEM |
| Alert on nothing — logging without alerting | Security events go undetected |
| Delete audit logs before retention period | Compliance violation — evidence destruction |
| Grant write-delete access to log storage | Enables log tampering and evidence destruction |
| Log PII without legal basis or data minimization | GDPR / privacy regulation violation |
| Use `DEBUG` log level in production | Verbose output — high risk of sensitive data exposure |
| Ignore log pipeline failures | Silent loss of audit trail |
| Log without correlation IDs | Impossible to trace cross-service security events |
| Log exception text or tracebacks of HTTP / DB clients | URLs, connection strings and API keys leak into logs (CWE-532) |
| Retention without an automatic deletion job, or only for the main index | Personal data kept indefinitely; index growth breaks alerting |
| Detection rules never tested against real log lines | Rules that never fire — attacks go unnoticed |
| Alert channels never tested end to end | Silent failure looks like "all clear" |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25*
