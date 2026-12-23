# SQL & Database Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when database or SQL code is in scope.
> Global security rules always apply — see `security.md`.
> Applies to all languages, all ORMs, and all supported databases
> (PostgreSQL, MySQL, MSSQL, SQLite).

---

## 1. GENERAL RULES

- **NEVER** build SQL queries by concatenating or formatting user input into strings — CWE-89 (SQL Injection).
- **ALWAYS** use parameterized queries or prepared statements for every query, in every language.
- **ALWAYS** use an ORM's built-in query builder instead of raw SQL wherever possible.
- **NEVER** use raw SQL escape functions as a substitute for parameterization.
- **NEVER** grant the application database user more privileges than it requires — CWE-250, CWE-272.
- **NEVER** expose raw database errors to the client — CWE-209 (Error Message Information Disclosure).
- Apply **parameterization at every query**, even when the data originates from your own database (second-order injection).
- Run **automated SQL injection scanning** (e.g., SQLMap, OWASP ZAP) in the CI/CD pipeline.

---

## 2. SQL INJECTION — PARAMETERIZED QUERIES (CWE-89)

- **NEVER** use string concatenation, f-strings, template literals, or `%`-formatting to build SQL.
- **ALWAYS** pass user input as a bound parameter — never as part of the query string.
- This rule applies to **all** query types: `SELECT`, `INSERT`, `UPDATE`, `DELETE`, stored procedure calls.

```python
# ✅ DO — Python (psycopg2 / sqlite3)
cursor.execute("SELECT * FROM users WHERE email = %s", (email,))

# ✅ DO — SQLAlchemy ORM
user = session.query(User).filter(User.email == email).first()

# ✅ DO — SQLAlchemy Core with bound parameters
stmt = select(users).where(users.c.email == bindparam("email"))
conn.execute(stmt, {"email": email})

# ❌ DON'T
cursor.execute(f"SELECT * FROM users WHERE email = '{email}'")
cursor.execute("SELECT * FROM users WHERE email = '" + email + "'")
```

```php
// ✅ DO — PHP (PDO)
$stmt = $pdo->prepare("SELECT * FROM users WHERE email = :email");
$stmt->execute(['email' =>$email]);

// ✅ DO — Laravel Eloquent
$user = User::where('email', $email)->first();

// ✅ DO — Laravel Query Builder
$user = DB::table('users')->where('email', $email)->first();

// ❌ DON'T
$query = "SELECT * FROM users WHERE email = '" . $email . "'";
$result = $pdo->query($query);
```

```csharp
// ✅ DO — Entity Framework (LINQ — parameterized automatically)
var user = context.Users.Where(u => u.Email == email).FirstOrDefault();

// ✅ DO — Entity Framework raw SQL (safe interpolation)
var user = context.Users
    .FromSqlInterpolated($"SELECT * FROM Users WHERE Email = {email}")
    .FirstOrDefault();

// ✅ DO — ADO.NET
var cmd = new SqlCommand("SELECT * FROM Users WHERE Email = @email", conn);
cmd.Parameters.AddWithValue("@email", email);

// ❌ DON'T
var query = "SELECT * FROM Users WHERE Email = '" + email + "'";
context.Users.FromSqlRaw(query).ToList();
```

```javascript
// ✅ DO — Node.js (pg)
const result = await client.query(
  "SELECT * FROM users WHERE email = $1",
  [email]
);

// ✅ DO — Prisma ORM (parameterized automatically)
const user = await prisma.user.findUnique({ where: { email } });

// ✅ DO — Prisma raw SQL (Prisma.sql tagged template only)
const result = await prisma.$queryRaw(
  Prisma.sql`SELECT * FROM users WHERE email = ${email}`
);

// ✅ DO — Drizzle ORM (parameterized automatically)
const user = await db.select().from(users).where(eq(users.email, email));

// ❌ DON'T
client.query(`SELECT * FROM users WHERE email = '${email}'`);
prisma.$queryRawUnsafe(`SELECT * FROM users WHERE email = '${email}'`);
```

---

## 3. DYNAMIC IDENTIFIERS — COLUMN & TABLE NAMES

Column names and table names **cannot** be parameterized. If they must be
dynamic, a strict **allowlist** is mandatory.

- **NEVER** use user input directly as a column name, table name, or `ORDER BY` value.
- **ALWAYS** validate dynamic identifiers against a hardcoded allowlist before use.
- If the value is not in the allowlist, reject the request — do not fall back to a default silently.

```python
# ✅ DO — Python allowlist for dynamic column
ALLOWED_COLUMNS = {"name", "email", "created_at"}
if column not in ALLOWED_COLUMNS:
    raise ValueError("Invalid column name.")
stmt = text(f"SELECT {column} FROM users WHERE id = :id")  # safe only because `column` is allowlisted
conn.execute(stmt, {"id": user_id})

# ❌ DON'T
column = request.args.get("sort")
cursor.execute(f"SELECT * FROM users ORDER BY {column}")
```

```typescript
// ✅ DO — TypeScript allowlist for ORDER BY
const ALLOWED_SORT_COLUMNS = ["name", "email", "created_at"] as const;
type SortColumn = typeof ALLOWED_SORT_COLUMNS[number];

if (!ALLOWED_SORT_COLUMNS.includes(sortColumn as SortColumn)) {
  throw new Error("Invalid sort column.");
}

// ❌ DON'T
const col = req.query.sort;
await client.query(`SELECT * FROM users ORDER BY ${col}`);
```

---

## 4. SECOND-ORDER SQL INJECTION (CWE-89)

Second-order injection occurs when a payload is **stored safely** but later
**retrieved and used unparameterized** in a new query. Data from your own
database is **not** inherently safe.

- **ALWAYS** parameterize queries that use data retrieved from the database.
- **NEVER** assume stored data is clean — treat all variable data as untrusted.
- Pay special attention to: usernames, display names, addresses, and any
  other user-supplied fields used in subsequent queries.

```python
# ✅ DO — data from DB is still parameterized in the next query
row = cursor.fetchone()
username = row["username"]
cursor.execute("SELECT * FROM audit_log WHERE actor = %s", (username,))

# ❌ DON'T — data from DB treated as trusted
row = cursor.fetchone()
username = row["username"]  # could contain SQL payload stored earlier
cursor.execute("SELECT * FROM audit_log WHERE actor = '" + username + "'")
```

```csharp
// ✅ DO — .NET, data from DB re-used safely
var username = existingUser.Username;
var cmd = new SqlCommand(
    "SELECT * FROM AuditLog WHERE Actor = @actor", conn);
cmd.Parameters.AddWithValue("@actor", username);

// ❌ DON'T
var query = "SELECT * FROM AuditLog WHERE Actor = '" + existingUser.Username + "'";
```

---

## 5. STORED PROCEDURES

- Stored procedures are **not** a substitute for parameterization — dynamic
  SQL built inside a procedure with string concatenation is still vulnerable.
- **ALWAYS** use parameterized inputs inside stored procedures.
- **NEVER** use `EXEC()` or `sp_executesql` with concatenated user input inside a procedure.
- **NEVER** use `SELECT *` — always name columns explicitly.
- Stored procedures must be **version-controlled** alongside application code (migration scripts).
- Encrypt stored procedure code that contains sensitive business logic
  (e.g., `WITH ENCRYPTION` in MSSQL).

```sql
-- ✅ DO — parameterized stored procedure (MSSQL)
CREATE PROCEDURE GetUserByEmail
    @Email NVARCHAR(255)
AS
BEGIN
    SELECT Id, Name, Email FROM Users WHERE Email = @Email;
END;

-- ❌ DON'T — dynamic SQL inside a procedure
CREATE PROCEDURE GetUserByEmail
    @Email NVARCHAR(255)
AS
BEGIN
    DECLARE @sql NVARCHAR(500);
    SET @sql = 'SELECT * FROM Users WHERE Email = ''' + @Email + '''';
    EXEC(@sql);  -- SQL Injection inside a stored procedure
END;
```

---

## 6. LEAST PRIVILEGE — DATABASE USERS (CWE-250, CWE-272)

- **NEVER** connect the application to the database with an admin account
  (`sa`, `root`, `db_owner`, `sysadmin`).
- **ALWAYS** create a dedicated database user per application/service with
  only the permissions it requires.
- **NEVER** share database credentials across environments
  (Development / Staging / Production).
- In cloud environments, use **Managed Identities** instead of stored passwords.
- Regularly audit and revoke unused privileges.

| Role | Permitted Privileges |
| --- | --- |
| Read-Only Service | `SELECT` on required tables only |
| Standard App User | `SELECT`, `INSERT`, `UPDATE`, `DELETE` |
| Migration User | `CREATE`, `ALTER`, `DROP` — migrations only, never app runtime |
| DBA / Admin | Manual administration only — never used by the application |

```sql
-- ✅ DO — create a restricted application user (PostgreSQL)
-- Password: set interactively (\password app_user) or provisioned from a secrets manager —
-- never as a literal in versioned SQL.
CREATE USER app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_user;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_user;
-- ALL TABLES covers existing tables only; also grant on tables the migration role creates later:
ALTER DEFAULT PRIVILEGES FOR ROLE migration_user IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_user;
ALTER DEFAULT PRIVILEGES FOR ROLE migration_user IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO app_user;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;

-- ❌ DON'T
-- Connecting the application with the postgres superuser
-- or granting ALL PRIVILEGES ON DATABASE
```

---

## 7. ERROR HANDLING & INFORMATION DISCLOSURE (CWE-209)

- **NEVER** return raw database errors, stack traces, table names, or query
  details to the client.
- **ALWAYS** log the error internally and return a generic message externally — but not the driver
  message: it contains row values (`logging-security.md` Section 3.1). Log type and SQLSTATE.
- Generic error messages prevent **blind SQL injection** by denying the
  attacker observable feedback.
- **NEVER** log passwords, tokens, or PII in error logs.

```python
# ✅ DO — Python (SQLAlchemy): log type and SQLSTATE, never the message
from sqlalchemy.exc import SQLAlchemyError


def load_report(data):
    try:
        return db_query(data), 200
    except SQLAlchemyError as exc:
        # Driver messages contain row values, e.g. "Key (email)=(alice@example.com) already
        # exists" — personal data must not reach the log (logging-security.md 3.1).
        driver_error = getattr(exc, "orig", None)
        logger.error(
            "database.error",
            error_type=type(exc).__name__,
            sqlstate=getattr(driver_error, "sqlstate", None),  # asyncpg / psycopg 3
        )
        return {"error": "An internal error occurred."}, 500

# ❌ DON'T
def load_report(data):
    try:
        return db_query(data), 200
    except Exception as e:
        logger.exception("Database error")  # traceback carries row values into the log
        return {"error": str(e)}, 500  # leaks table names, query structure and values
```

```csharp
// ✅ DO — .NET: log the error number, not the message
try
{
    await command.ExecuteNonQueryAsync();
}
catch (SqlException ex)
{
    // The message contains values, e.g. "The duplicate key value is (alice@example.com)"
    // (logging-security.md Section 3.1). ex.Number identifies the error.
    _logger.LogError("Database error {SqlErrorNumber}", ex.Number);
    return StatusCode(500, "An internal error occurred.");
}

// ❌ DON'T
try
{
    await command.ExecuteNonQueryAsync();
}
catch (SqlException ex)
{
    _logger.LogError(ex, "Database error");  // message and stack carry row values into the log
    return StatusCode(500, ex.Message);      // leaks schema details
}
```

```php
// ✅ DO — PHP: log the SQLSTATE, not the message
try {
    $stmt = $pdo->prepare('INSERT INTO users (email) VALUES (:email)');
    $stmt->execute([':email' => $email]);
} catch (PDOException $e) {
    // The message contains values, e.g. "Duplicate entry 'alice@example.com' for key 'email'"
    // (logging-security.md Section 3.1). getCode() returns the SQLSTATE.
    error_log('database.error sqlstate=' . $e->getCode());
    http_response_code(500);
    echo json_encode(['error' => 'An internal error occurred.']);
}

// ❌ DON'T
try {
    $stmt->execute([':email' => $email]);
} catch (PDOException $e) {
    error_log($e->getMessage());  // personal data in the log
    echo $e->getMessage();        // leaks table names, query structure and values
}
```

---

## 8. BLIND SQL INJECTION PREVENTION (CWE-89)

Blind SQL injection extracts data through **boolean responses** or
**response timing** — not through error messages.

- Parameterized queries prevent blind SQLi at the root — all other measures
  are defense-in-depth.
- **NEVER** rely on WAFs alone as the primary defense.
- Monitor for anomalies: unusual response times, high rates of HTTP 500
  errors, repeated similar requests from a single IP.
- Enforce **consistent response times** for authentication endpoints
  (constant-time comparison) to prevent timing attacks.

```python
# ✅ DO — constant-time comparison for secrets / tokens (Python)
import hmac
is_valid = hmac.compare_digest(expected_token, provided_token)

# ❌ DON'T
if expected_token == provided_token:  # timing side-channel
    ...
```

```javascript
// ✅ DO — constant-time comparison (Node.js)
import { createHash, timingSafeEqual } from "node:crypto";

function safeEqual(expected, provided) {
  // Hash first: timingSafeEqual throws on different lengths, which leaks the length
  // and turns a wrong token into a server error.
  const a = createHash("sha256").update(String(expected)).digest();
  const b = createHash("sha256").update(String(provided)).digest();
  return timingSafeEqual(a, b);
}

const isValid = safeEqual(expectedToken, providedToken);

// ❌ DON'T
if (expectedToken === providedToken) { /* … */ }  // timing side-channel
```

---

## 9. ORM SECURITY RULES

- **ALWAYS** prefer ORM query builders over raw SQL.
- **NEVER** use raw SQL escape methods as a replacement for parameterization.
- **ALWAYS** keep ORM libraries up to date — ORMs have CVEs too.
- **NEVER** pass user input into ORM methods that accept raw SQL fragments
  without explicit parameterization.

| ORM | Safe Raw SQL Method | Unsafe — Never Use |
| --- | --- | --- |
| Prisma | `$queryRaw(Prisma.sql\`...\`)` | `$queryRawUnsafe(string)` |
| Drizzle | `sql\`...\`` with bound params | `sql.identifier()` with user input |
| SQLAlchemy | `text()` with `bindparam()` | `text(f"...{user_input}...")` |
| Entity Framework | `FromSqlInterpolated($"...{param}")` | `FromSqlRaw("..." + input)` |
| Eloquent | `DB::select('...', [$param])` | `DB::statement('...' . $input)` |

---

## 10. CONNECTIONS & ENCRYPTION

- **ALWAYS** enforce TLS/SSL on all database connections — never allow
  unencrypted connections in staging or production.
- **NEVER** store connection strings in source code — use environment
  variables or a secrets manager (see `secrets-security.md`).
- Connection string minimum requirements per database:

```text
# PostgreSQL
sslmode=require  (minimum) | sslmode=verify-full  (production recommended)

# MySQL
REQUIRE SSL  in connection config | --ssl-mode=VERIFY_IDENTITY

# MSSQL
Encrypt=True;TrustServerCertificate=False;

# SQLite
Encryption via SQLCipher for sensitive data at rest
```

---

## 11. BACKUPS & AUDITING

- Backups must be **encrypted** and stored in a separate, secured location.
- Backup restoration must be **tested regularly** — an untested backup is not a backup.
- Enable **audit logging** for:
  - All login attempts (successful and failed)
  - Schema changes (`CREATE`, `ALTER`, `DROP`)
  - Access to sensitive tables (PII, credentials, financial data)
  - Privilege escalation events
- Alert on anomalies: mass `SELECT` queries, off-hours access, unknown IPs,
  sudden spikes in query volume or response time.

---

## 12. MIGRATIONS & SCHEMA MANAGEMENT

- All database migrations must be **version-controlled** alongside application code.
- Migrations run **automatically** in CI/CD — always tested against a staging
  database before production deployment.
- Destructive operations (`DROP TABLE`, `DELETE` without `WHERE`,
  `TRUNCATE`) require **explicit review** by a second team member.
- Migrations must be **idempotent** wherever possible.
- The migration user must be a **separate, restricted account** — never the
  application runtime user.

### 12.1 Data migrations

Migrations that change existing rows (normalizing, merging, backfilling) are irreversible in
practice and run over real personal data.

- **ALWAYS** take a backup before a data migration and rehearse it on a copy of production data.
- **ALWAYS** test against the **same database engine** as production — DDL such as
  `DROP CONSTRAINT IF EXISTS` or partial indexes behaves differently in SQLite.
- **NEVER** import application code (models, services, validators) into a migration — inline the
  logic so the migration still runs after the application has changed.
- **NEVER** log row values, addresses, e-mail addresses or other personal data in a migration —
  log counts only.
- **ALWAYS** abort when normalization would merge rows ambiguously (e.g., two records differing
  only in letter case) instead of picking one silently — dependent records may attach to the wrong row.
- **ALWAYS** leave rows that fail validation unchanged and report their number, rather than
  deleting or "fixing" them by guesswork.
- **ALWAYS** make the new constraint match the new validation (e.g., uniqueness on the normalized value).

---

## 13. AI-ASSISTED CODE — SQL SPECIFIC

- AI frequently suggests string-formatted SQL — **always** replace with
  parameterized queries.
- AI may suggest `SELECT *` — **always** name columns explicitly.
- AI may suggest raw SQL inside stored procedures using `EXEC()` with
  concatenation — **always** replace with `sp_executesql` and parameters.
- AI may suggest disabling SSL on database connections for "simplicity" —
  **never** do this in staging or production.
- AI may suggest overly broad database permissions — **always** apply least privilege.
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 14. ABSOLUTE DON'TS — SQL & DATABASE

| ❌ Never Use | Reason |
| --- | --- |
| String concatenation / f-strings in SQL | SQL Injection (CWE-89) |
| `$queryRawUnsafe()` in Prisma with user input | SQL Injection (CWE-89) |
| `sql.identifier()` / `.as()` in Drizzle with user input | SQL Injection (CWE-89) |
| `FromSqlRaw()` in EF Core with concatenated input | SQL Injection (CWE-89) |
| Dynamic column/table names without allowlist | SQL Injection (CWE-89) |
| Unparameterized queries on data retrieved from DB | Second-Order Injection (CWE-89) |
| `EXEC()` with concatenated input in stored procedures | SQL Injection (CWE-89) |
| `SELECT *` in stored procedures or queries | Unnecessary data exposure |
| Admin/superuser account for app DB connection | Excessive privilege (CWE-250, CWE-272) |
| Shared credentials across environments | Credential exposure |
| Raw DB errors returned to the client | Information Disclosure (CWE-209) |
| Unencrypted database connections | Data exposure in transit |
| Connection strings in source code | Credential exposure |
| `==` comparison for tokens/secrets | Timing side-channel — use constant-time comparison |
| Untested or unencrypted backups | Data loss / exposure risk |
| Outdated ORM libraries with known CVEs | Supply chain / injection risk |
| Data migration that silently merges ambiguous rows | Dependent records attached to the wrong row |
| Personal data in migration logs | GDPR violation (CWE-532) |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25*
