# PHP Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when PHP code is in scope.
> Global security rules always apply — see `security.md`. WordPress core, plugins and themes:
> `wordpress-security.md` as well.
> Last reviewed: 2026-12-26 (PHP versions in Section 1, password hashes in Section 5 and `php.ini` in Section 11 only)

---

## 1. GENERAL RULES

- **ALWAYS** use a PHP version that still receives security fixes — never an end-of-life version.
  php.net lists the end of security support for each supported version
  ([Supported Versions](https://www.php.net/supported-versions.php)); plan the upgrade before that date.
- PHP from a distribution, a third-party repository or a container image has an end date of its own, which can
  be later or earlier than on php.net. **ALWAYS** find out who maintains the copy you run, and until when —
  `dependency-security.md` Section 5.2.
- The distribution maintains PHP itself, not your Composer packages — a fix for one of them may need a newer
  PHP. For PHP 8.1, a widely used framework had no version left without known vulnerabilities, for PHP 8.2
  it had one (tested). **ALWAYS** upgrade PHP when the fix for a package requires it, even if the
  distribution still supports the old version.
- After a change of the PHP version, PHP starts even if an extension no longer fits: only a warning in the
  log. **ALWAYS** let Composer check the extensions at startup — `dependency-security.md` Section 5.3.
- **ALWAYS** validate and sanitize **all** user input — `$_GET`, `$_POST`, `$_COOKIE`, `$_SERVER`, `$_FILES`.
- **NEVER** trust user input — treat every external value as hostile.
- **ALWAYS** escape output context-appropriately — HTML, JS, SQL, shell, URL each require different escaping.
- **ALWAYS** use strict types — declare `strict_types=1` in every file.
- **ALWAYS** use strict comparison (`===` / `!==`) — never loose comparison (`==` / `!=`) for security checks.
- Run **Semgrep**, **PHPStan** (level 9), or **Psalm** in CI/CD — fail on security findings.
- Run **`composer audit`** in CI/CD on every build — fail on High/Critical advisories.
- **NEVER** display errors in production — log them server-side only.

```php
<?php
// ✅ DO — strict types in every file
declare(strict_types=1);

// ✅ DO — strict comparison
if ($role === 'admin') { /* … */ }

// ❌ DON'T — loose comparison (type juggling vulnerability)
if ($role == 0) { /* … */ }   // matches any non-numeric string — auth bypass risk
if ($hash == $input) { /* … */ }   // "magic hash" bypass: "0e..." == "0e..."
```

---

## 2. SQL INJECTION (CWE-89)

- **ALWAYS** use **PDO** or **MySQLi** with **prepared statements** and **bound parameters**.
- **NEVER** concatenate user input into SQL strings.
- **NEVER** use `mysql_*` functions — removed since PHP 7.0.
- Set `PDO::ATTR_EMULATE_PREPARES = false` — use native prepared statements.
- Set `PDO::ATTR_ERRMODE = PDO::ERRMODE_EXCEPTION` — catch errors, never suppress.
- **NEVER** expose raw database error messages to the user.
- Use an ORM (Doctrine, Eloquent) where possible — still validate inputs.

```php
<?php
declare(strict_types=1);

// ✅ DO — PDO with native prepared statements
$pdo = new PDO(
    'mysql:host=localhost;dbname=myapp;charset=utf8mb4', $user,
    $password,
    [
        PDO::ATTR_EMULATE_PREPARES   => false,   // native prepared statements
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]
);
$stmt = $pdo->prepare('SELECT id, email FROM users WHERE email = :email AND active = 1');
$stmt->execute([':email' => $email]);
$user = $stmt->fetch();

// ✅ DO — LIMIT clause with cast (cannot be bound as parameter)
$page  = max(1, (int) $_GET['page']);
$limit = 20;
$offset = ($page - 1) * $limit;
$stmt = $pdo->prepare('SELECT * FROM products LIMIT ' . $limit . ' OFFSET ' . $offset);

// ❌ DON'T — string concatenation with user input
$query = "SELECT * FROM users WHERE email = '" . $_GET['email'] . "'";
$result = mysqli_query($conn, $query);   // SQL injection

// ❌ DON'T — emulated prepares (bypass risk)
$pdo->setAttribute(PDO::ATTR_EMULATE_PREPARES, true);
```

---

## 3. CROSS-SITE SCRIPTING — XSS (CWE-79)

- **ALWAYS** escape output before rendering — never echo raw user input.
- Use `htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')` for HTML context.
- Use `json_encode($value, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT)` for JS context.
- Use `rawurlencode()` for URL parameters.
- **NEVER** use `echo $_GET[...]` or `echo $_POST[...]` directly.
- Use a templating engine with auto-escaping (Twig, Blade) — disable raw output (`{{ }}` vs `{!! !!}`).
- Set a strict **Content-Security-Policy** header — see Section 10.
- **NEVER** use `innerHTML` with PHP-generated content in embedded JS.

```php
<?php
declare(strict_types=1);

// ✅ DO — HTML context escaping
function e(string $value): string {
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

echo '<p>Hello, ' . e($_GET['name']) . '</p>';

// ✅ DO — JS context escaping
$data = ['user' =>$_GET['name'], 'role' => 'viewer'];
echo '<script>const config = ' . json_encode(
    $data,
    JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_THROW_ON_ERROR
) . ';</script>';

// ✅ DO — URL context
echo '<a href="/search?q=' . rawurlencode($_GET['q']) . '">Search</a>';

// ✅ DO — Twig auto-escaping (safe by default)
// {{ user.name }}        → escaped automatically
// {{ user.bio|raw }}     → ❌ only if content is trusted and sanitized

// ❌ DON'T — raw output
echo $_GET['name'];
echo "<p>{$_POST['comment']}</p>";
echo "<script>var name = '{$_GET['name']}';</script>";
```

---

## 4. CROSS-SITE REQUEST FORGERY — CSRF (CWE-352)

- **ALWAYS** generate and validate a **CSRF token** for every state-changing form (POST, PUT, DELETE, PATCH).
- Generate tokens with `random_bytes(32)` — never `rand()` or `mt_rand()`.
- Compare tokens with `hash_equals()` — never `===` alone (timing-safe comparison).
- **NEVER** accept state-changing requests via GET.
- Set `SameSite=Strict` or `SameSite=Lax` on session cookies.
- Invalidate CSRF tokens after use for sensitive operations.

```php
<?php
declare(strict_types=1);

session_start();

// ✅ DO — generate CSRF token
function csrf_token(): string {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

// ✅ DO — validate CSRF token (timing-safe)
function csrf_validate(): void {
    $raw   = $_POST['csrf_token'] ?? '';
    $token = is_string($raw) ? $raw : '';   // csrf_token[]=x would make hash_equals() throw
    if (
        empty($_SESSION['csrf_token']) ||
        !hash_equals($_SESSION['csrf_token'], $token)
    ) {
        http_response_code(403);
        exit('Invalid CSRF token');
    }
    // Rotate token after use
    unset($_SESSION['csrf_token']);
}

// In HTML form:
// <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">

// ❌ DON'T — no CSRF protection on POST
// ❌ DON'T — use == instead of hash_equals (timing attack)
if ($_POST['csrf_token'] == $_SESSION['csrf_token']) { /* … */ }

// ❌ DON'T — weak token generation
$token = md5(rand());
$token = uniqid();
```

---

## 5. PASSWORD HASHING & AUTHENTICATION (CWE-916 / CWE-307)

- **ALWAYS** use `password_hash()` with `PASSWORD_ARGON2ID` (preferred) or `PASSWORD_BCRYPT`.
- **ALWAYS** use `password_verify()` — never compare hashes manually.
- **NEVER** store plaintext passwords, MD5, SHA1, or unsalted hashes.
- **NEVER** implement custom password hashing — use PHP's built-in functions.
- **ALWAYS** pass your options to `password_needs_rehash()` as well. Without them it compares with PHP's
  defaults: a hash with more memory counts as outdated and is replaced with a weaker one (tested).
- **ALWAYS** compute a hash for unknown users, too: a login that skips it answers many times faster and reveals
  which accounts exist (`auth-security.md` Section 7).
- With bcrypt, reject passwords with a NUL byte or more than 72 bytes before looking up the account:
  `password_hash()` throws on a NUL byte while `password_verify()` returns false, and both ignore everything
  after byte 72 (tested with PHP 8.6).
- Regenerate session ID after login with `session_regenerate_id(true)` — prevents session fixation.
- Implement **account lockout** or **rate limiting** after failed login attempts.
- Use `hash_equals()` for all security-sensitive string comparisons.

```php
<?php
declare(strict_types=1);

// ✅ DO — hash with Argon2id; one constant, so that every call uses the same options
const HASH_OPTIONS = [
    'memory_cost' => 65536,   // 64 MiB
    'time_cost'   => 4,
    'threads'     => 1,       // other values work only with libargon2, not with libsodium
];
$hash = password_hash($plainPassword, PASSWORD_ARGON2ID, HASH_OPTIONS);

// ✅ DO — same work if there is no account, or an account without a password
function check_password(?string $storedHash, string $plainPassword): bool
{
    if ($storedHash === null) {
        password_hash($plainPassword, PASSWORD_ARGON2ID, HASH_OPTIONS);
        return false;
    }
    return password_verify($plainPassword, $storedHash);
}

// ✅ DO — verify and rehash if needed
if (check_password($user['password_hash'] ?? null, $plainPassword)) {   // $user is null if not found
    if (password_needs_rehash($user['password_hash'], PASSWORD_ARGON2ID, HASH_OPTIONS)) {
        $newHash = password_hash($plainPassword, PASSWORD_ARGON2ID, HASH_OPTIONS);
        // update hash in database
    }
    // ✅ DO — regenerate session ID on login (session fixation prevention)
    session_regenerate_id(true);
    $_SESSION['user_id'] = $user['id'];
}

// ✅ DO — timing-safe token comparison
if (!hash_equals($expectedToken, $providedToken)) {
    http_response_code(401);
    exit;
}

// ❌ DON'T — weak or plaintext storage
$hash = md5($password);
$hash = sha1($password);
$hash = $password;   // plaintext

// ❌ DON'T — manual hash comparison (timing attack)
if ($hash === hash('sha256', $input)) { /* … */ }

// ❌ DON'T — no session regeneration after login
$_SESSION['user_id'] = $user['id'];   // session fixation risk
```

---

## 6. FILE UPLOADS (CWE-434 / CWE-22)

- **ALWAYS** validate file type using `finfo_file()` (MIME / magic bytes) — never trust `$_FILES['type']`.
- **ALWAYS** validate file extension against an explicit allowlist.
- **ALWAYS** generate a new random filename — never use the original filename.
- **NEVER** store uploaded files inside the web root — store outside and serve via a controller.
- **NEVER** allow uploaded files to be executed (PHP, `.htaccess`, `.phar`).
- Set strict file permissions on the upload directory (`0644` files, `0755` directory, no execute).
- Enforce maximum file size in both `php.ini` and application code.
- Scan uploaded files with an antivirus / malware scanner where possible.

```php
<?php
declare(strict_types=1);

function handleUpload(array $file): string {
    // ✅ DO — allowlist of permitted MIME types and extensions
    $allowedMimes = ['image/jpeg', 'image/png', 'image/webp', 'application/pdf'];
    $allowedExts  = ['jpg', 'jpeg', 'png', 'webp', 'pdf'];

    // ✅ DO — validate via magic bytes (not $_FILES['type'])
    $finfo    = new finfo(FILEINFO_MIME_TYPE);
    $mimeType = $finfo->file($file['tmp_name']);

    if (!in_array($mimeType, $allowedMimes, true)) {
        throw new RuntimeException('Invalid file type');
    }

    // ✅ DO — validate extension
    $ext = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    if (!in_array($ext, $allowedExts, true)) {
        throw new RuntimeException('Invalid file extension');
    }

    // ✅ DO — enforce size limit
    $maxBytes = 5 * 1024 * 1024;   // 5 MB
    if ($file['size'] >$maxBytes) {
        throw new RuntimeException('File too large');
    }

    // ✅ DO — random filename, stored outside web root
    $newFilename = bin2hex(random_bytes(16)) . '.' . $ext;
    $uploadPath  = '/var/app/uploads/' . $newFilename;   // outside web root

    if (!move_uploaded_file($file['tmp_name'], $uploadPath)) {
        throw new RuntimeException('Upload failed');
    }

    chmod($uploadPath, 0644);   // no execute permission

    return $newFilename;
}

// ❌ DON'T — trust browser-supplied MIME type
$mimeType = $_FILES['file']['type'];   // trivially spoofed

// ❌ DON'T — use original filename
$path = '/var/www/html/uploads/' . $_FILES['file']['name'];   // path traversal + web root

// ❌ DON'T — no extension validation (PHP file upload → RCE)
move_uploaded_file($_FILES['file']['tmp_name'], '/uploads/' . $_FILES['file']['name']);
```

---

## 7. PATH TRAVERSAL & FILE INCLUSION (CWE-22 / CWE-98)

- **NEVER** pass user input to `include`, `require`, `include_once`, `require_once`.
- **NEVER** pass user input to `file_get_contents`, `fopen`, `readfile`, `unlink` without validation.
- Use `realpath()` + `basename()` to canonicalize paths — verify the result starts with the allowed base directory.
- Use an explicit **allowlist** for dynamic includes — never a denylist.
- Set `allow_url_include = Off` and `allow_url_fopen = Off` in `php.ini`.

```php
<?php
declare(strict_types=1);

// ✅ DO — allowlist for dynamic page loading
function loadPage(string $page): void {
    $allowed = ['home', 'about', 'contact', 'faq'];
    if (!in_array($page, $allowed, true)) {
        http_response_code(404);
        exit;
    }
    include __DIR__ . '/pages/' . $page . '.php';
}

// ✅ DO — path traversal prevention for file serving
function serveFile(string $filename): void {
    $baseDir  = realpath('/var/app/uploads');
    $filePath = realpath($baseDir . '/' . basename($filename));

    // Ensure resolved path is within the allowed base directory
    if ($filePath === false || !str_starts_with($filePath, $baseDir . DIRECTORY_SEPARATOR)) {
        http_response_code(403);
        exit('Access denied');
    }

    readfile($filePath);
}

// ❌ DON'T — user input in include
$page = $_GET['page'];
include "pages/$page.php";   // path traversal → RFI / LFI

// ❌ DON'T — user input in file operations without validation
$file = $_GET['file'];
echo file_get_contents('/var/app/data/' . $file);   // ../../etc/passwd
```

---

## 8. COMMAND INJECTION (CWE-78)

- **NEVER** pass user input to `exec()`, `shell_exec()`, `system()`, `passthru()`, `popen()`, `proc_open()`.
- **NEVER** use `eval()` on user-supplied data.
- If shell commands are unavoidable, use `escapeshellarg()` on every argument — never `escapeshellcmd()` alone.
- Prefer native PHP functions over shell commands (e.g., `ZipArchive` over `exec('zip ...')`, `glob()` over `exec('ls')`).
- Disable dangerous functions in `php.ini` if not needed: `disable_functions`.

```php
<?php
declare(strict_types=1);

// ✅ DO — native PHP instead of shell command
// List files:
$files = glob('/var/app/data/*.csv');

// Create ZIP:
$zip = new ZipArchive();
$zip->open('/tmp/archive.zip', ZipArchive::CREATE);
$zip->addFile('/var/app/data/report.csv', 'report.csv');
$zip->close();

// ✅ DO — if exec is truly unavoidable, escape every argument
function convertImage(string $inputPath, string $outputPath): void {
    // Validate paths first (see Section 7)
    $cmd = sprintf(
        'convert %s %s',
        escapeshellarg($inputPath),
        escapeshellarg($outputPath)
    );
    exec($cmd, $output, $returnCode);
    if ($returnCode !== 0) {
        throw new RuntimeException('Conversion failed');
    }
}

// ❌ DON'T — user input in shell command
$filename = $_GET['file'];
exec("convert uploads/$filename output.jpg");   // command injection

// ❌ DON'T — eval on user input
eval($_POST['code']);   // RCE

// ❌ DON'T — shell_exec with user input
$result = shell_exec('ping ' . $_GET['host']);   // command injection
```

---

## 9. DESERIALIZATION & XXE (CWE-502 / CWE-611)

- **NEVER** call `unserialize()` on user-supplied data.
- Use **JSON** (`json_decode()`) instead of PHP serialization for data exchange.
- If `unserialize()` is unavoidable, use the `allowed_classes` option to restrict instantiable
  classes — and only allow classes without magic methods (`__wakeup`, `__destruct`, `__toString`).
- **NEVER** pass `LIBXML_NOENT` when parsing XML: despite its name it **enables** entity
  substitution and with it XXE (local file disclosure, SSRF). The same applies to `LIBXML_DTDLOAD`.
- With PHP 8 and libxml ≥ 2.9, external entities are not loaded by default — keep the defaults and
  add `LIBXML_NONET` to block network access. `libxml_disable_entity_loader()` is deprecated since
  PHP 8.0 and not needed.
- Validate and sanitize XML input before parsing.

```php
<?php
declare(strict_types=1);

// ✅ DO — JSON instead of PHP serialization
$data = json_decode($input, true, 512, JSON_THROW_ON_ERROR);

// ✅ DO — if unserialize is unavoidable, restrict classes (no magic methods in the allowlist)
$object = unserialize($serialized, ['allowed_classes' => [MyValueObject::class]]);

// ✅ DO — safe XML parsing (XXE prevention)
function parseXml(string $xmlString): SimpleXMLElement
{
    $previous = libxml_use_internal_errors(true);
    // Defaults do not expand external entities; LIBXML_NONET additionally blocks network access.
    // Never add LIBXML_NOENT or LIBXML_DTDLOAD.
    $xml = simplexml_load_string($xmlString, SimpleXMLElement::class, LIBXML_NONET);
    libxml_clear_errors();
    libxml_use_internal_errors($previous);

    if ($xml === false) {
        throw new RuntimeException('Invalid XML');
    }

    return $xml;
}

// ❌ DON'T — unserialize user input (object injection → RCE)
$object = unserialize($_POST['data']);

// ❌ DON'T — LIBXML_NOENT enables entity substitution → XXE (reads local files)
$xml = simplexml_load_string($_POST['xml'], SimpleXMLElement::class, LIBXML_NOENT);
```

---

## 10. SESSION MANAGEMENT (CWE-384 / CWE-613)

- **ALWAYS** configure session security in `php.ini` or at runtime before `session_start()`.
- Set `session.cookie_httponly = true` — prevents JS access to session cookie.
- Set `session.cookie_secure = true` — HTTPS only.
- Set `session.cookie_samesite = Strict` — CSRF mitigation.
- Set `session.use_strict_mode = true` — reject uninitialized session IDs.
- Set `session.use_only_cookies = true` — no session ID in URL.
- Regenerate session ID on login, privilege escalation, and logout.
- Destroy session completely on logout — `session_destroy()` + unset cookie.
- Set a session timeout — invalidate idle sessions server-side.

```php
<?php
declare(strict_types=1);

// ✅ DO — secure session configuration before session_start()
ini_set('session.cookie_httponly', '1');
ini_set('session.cookie_secure',   '1');
ini_set('session.cookie_samesite', 'Strict');
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies','1');
ini_set('session.gc_maxlifetime',  '1800');   // 30 min idle timeout

session_start();

// ✅ DO — session timeout check
if (isset($_SESSION['last_activity']) &&
    (time() - $_SESSION['last_activity']) > 1800) {
    session_unset();
    session_destroy();
    header('Location: /login');
    exit;
}
$_SESSION['last_activity'] = time();

// ✅ DO — complete logout
function logout(): void {
    session_unset();
    session_destroy();
    // Delete the session cookie
    setcookie(session_name(), '', [
        'expires'  => time() - 3600,
        'path'     => '/',
        'secure'   => true,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    header('Location: /login');
    exit;
}

// ❌ DON'T — session ID in URL
// session.use_only_cookies = 0 → ?PHPSESSID=abc123 in URL

// ❌ DON'T — no session regeneration after login
$_SESSION['user_id'] = $userId;   // session fixation attack possible
```

---

## 11. SECURITY HEADERS & php.ini HARDENING

- Set all security headers on every response — use middleware or a single bootstrap file.
- **NEVER** expose PHP version (`expose_php = Off`).
- **NEVER** display errors in production (`display_errors = Off`, `log_errors = On`).
- **ALWAYS** keep function arguments out of stack traces (`zend.exception_ignore_args = On`). By default PHP
  prints up to 15 characters of every string argument: an exception inside a login function puts the password
  into the page or the log. **ALWAYS** mark parameters that carry secrets with `#[\SensitiveParameter]`
  (PHP 8.2+) as well — it also protects where arguments are switched on, e.g., for error tracking.
- **NEVER** run an official PHP container image without activating a `php.ini`: the images contain only the
  templates `php.ini-development` and `php.ini-production`. Without an active file PHP uses built-in defaults
  that show errors with file paths and function arguments to every visitor and log nothing (CWE-209).
  **ALWAYS** activate `php.ini-production` and add what it leaves open: `expose_php`, `session.cookie_secure`
  and, before PHP 8.6, the other session settings below. Your own file with only the error settings is not
  enough — the arguments then end up in the log.
- **ALWAYS** read settings and secrets from the environment with `getenv()`. Both templates set
  `variables_order = "GPCS"`, so `$_ENV` stays empty, and whether `$_SERVER` contains the variables depends on
  the server. PHP-FPM passes no variable on by default: name each one the application needs in the pool file
  (`env[APP_KEY] = $APP_KEY`). If a library insists on `$_ENV`, set `variables_order = "EGPCS"` in your own ini
  file.
- **ALWAYS** check required settings first in the bootstrap file and stop if one is missing or empty
  (`security.md` Section 3.4). With a fallback such as `$_ENV['APP_KEY'] ?? ''` PHP gives no warning and the
  application carries on with an empty secret (tested with PHP 8.5 and 8.6).
- Disable dangerous functions in `php.ini` if not needed by the application. **ALWAYS** check the value PHP
  really uses (`php-fpm -i`; `php -i` for the command line, which often reads a different `php.ini`): PHP
  does not report a list it read only in part.

```ini
; ✅ DO — php.ini production hardening
expose_php             = Off
display_errors         = Off
display_startup_errors = Off
log_errors             = On
error_log              = /var/log/php/error.log   ; containers: leave unset, errors go to the container log
zend.exception_ignore_args = On

allow_url_fopen        = Off
allow_url_include      = Off

session.cookie_httponly = On
session.cookie_secure   = On
session.cookie_samesite = Strict
session.use_strict_mode = On
session.use_only_cookies = On

; Disable dangerous functions (tailor to your application). Keep the list on one line: PHP has no line
; continuation here and silently ignores the second line, so its functions stay callable.
disable_functions = exec,passthru,shell_exec,system,proc_open,popen,curl_exec,curl_multi_exec,parse_ini_file,show_source

upload_max_filesize = 10M
post_max_size       = 12M
max_execution_time  = 30
memory_limit        = 128M
```

```dockerfile
# ✅ DO — based on an official PHP image: production settings first, then what they leave open
RUN mv "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini"
COPY hardening.ini $PHP_INI_DIR/conf.d/zz-hardening.ini
```

```bash
# ✅ DO — pipeline check: fails if no php.ini is active, errors are shown or arguments appear in traces
docker run --rm "$IMAGE" php -r 'exit(php_ini_loaded_file() && !ini_get("display_errors")
  && ini_get("zend.exception_ignore_args") ? 0 : 1);'
```

```php
<?php
declare(strict_types=1);

// ✅ DO — stop when a required setting is missing or empty
function requiredSetting(string $name): string
{
    $value = getenv($name);
    if ($value === false || $value === '') {
        throw new RuntimeException("Required setting $name is missing or empty.");
    }
    return $value;
}

$appKey = requiredSetting('APP_KEY');

// ❌ DON'T — with both php.ini templates $_ENV is empty: the secret is '' and nobody notices
$appKey = $_ENV['APP_KEY'] ?? '';
```

```php
<?php
declare(strict_types=1);

// ✅ DO — security headers in PHP bootstrap
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: strict-origin-when-cross-origin');
header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'");
header('Strict-Transport-Security: max-age=31536000; includeSubDomains; preload');

// Remove server fingerprinting headers
header_remove('X-Powered-By');
header_remove('Server');   // only PHP-level; disable the web server's header there (e.g. server_tokens off)
```

---

## 12. TYPE JUGGLING & LOOSE COMPARISON (CWE-843)

- **ALWAYS** use `===` and `!==` for security-sensitive comparisons.
- **NEVER** use `==` to compare passwords, tokens, hashes, or role values.
- **ALWAYS** cast and validate input types explicitly before use.
- Be aware of PHP "magic hashes" — strings starting with `0e` compare equal under `==`.
- Use `hash_equals()` for constant-time comparison of secrets.

```php
<?php
declare(strict_types=1);

// ✅ DO — strict comparison
if ($userRole === 'admin') { /* … */ }
if ((int)$_GET['id'] === $expectedId) { /* … */ }

// ✅ DO — explicit type casting and validation
$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
if ($id === false || $id === null) {
    http_response_code(400);
    exit('Invalid ID');
}

// ✅ DO — timing-safe secret comparison
if (!hash_equals($storedToken, $submittedToken)) {
    http_response_code(403);
    exit;
}

// ❌ DON'T — loose comparison on security values
if ($_POST['role'] == 0) { /* … */ }          // matches 'admin' (non-numeric string → 0)
if ($hash == $userInput) { /* … */ }          // "magic hash" bypass
if (strcmp($token, $input) == 0) { /* … */ } // use hash_equals() instead

// ❌ DON'T — type juggling in switch
switch ($_GET['action']) {
    case 0: adminAction(); break;   // matches any non-numeric string
}
```

---

## 13. OPEN REDIRECT (CWE-601)

- **NEVER** redirect to a URL taken directly from user input.
- Use an **allowlist** of permitted redirect destinations.
- For same-origin redirects, use relative paths only.
- Validate redirect URLs against the application's own origin.

```php
<?php
declare(strict_types=1);

// ✅ DO — allowlist-based redirect
function safeRedirect(string $destination): void {
    $allowed = [
        'dashboard' => '/dashboard',
        'profile'   => '/profile',
        'home'      => '/',
    ];

    $url = $allowed[$destination] ?? '/';
    header('Location: ' . $url, true, 302);
    exit;
}

// ✅ DO — same-origin validation for dynamic redirects
function redirectToReturnUrl(string $returnUrl): void {
    // Only same-site paths: one leading "/", not followed by "/" or "\" (browsers treat "/\evil.example"
    // like "//evil.example"), no control characters. parse_url() alone misses these cases.
    if (preg_match('#^/(?![/\\\\])[^\x00-\x1F\x7F]*$#', $returnUrl) !== 1) {
        $returnUrl = '/';
    }
    header('Location: ' . $returnUrl, true, 302);
    exit;
}

// ❌ DON'T — redirect to user-supplied URL
$url = $_GET['redirect'];
header('Location: ' . $url);   // open redirect → phishing

// ❌ DON'T — insufficient validation
if (str_contains($_GET['redirect'], 'example.com')) {
    header('Location: ' . $_GET['redirect']);   // bypass: evil.example?x=example.com
}
```

---

## 14. DEPENDENCY MANAGEMENT (CWE-1395)

- **ALWAYS** run `composer audit` in CI/CD — fail on High/Critical advisories.
- **ALWAYS** commit `composer.lock` to VCS — ensures reproducible builds.
- **NEVER** use `composer update` in production without testing — pin versions in `composer.json`.
- Add `roave/security-advisories` as a dev dependency — blocks known-vulnerable packages at install time.
- Keep dependencies up to date — subscribe to security advisories for used packages.
- Run **Semgrep** or **Psalm** with security rulesets in CI/CD.

```bash
# ✅ DO — audit in CI/CD
composer audit --no-dev

# ✅ DO — block vulnerable packages at install time
composer require --dev roave/security-advisories:dev-latest

# ✅ DO — PHPStan at max level in CI
vendor/bin/phpstan analyse src --level=max

# ✅ DO — Psalm with security analysis
vendor/bin/psalm --taint-analysis

# ✅ DO — Semgrep PHP security rules
semgrep scan --error --config=p/php --config=p/security-audit src/   # without --error, findings exit with 0

# ❌ DON'T — skip composer.lock in VCS
echo "composer.lock" >> .gitignore   # non-reproducible builds, unknown vulnerabilities
```

---

## 15. AI-ASSISTED CODE — PHP SPECIFIC

- AI frequently suggests `echo $_GET[...]` or `echo $_POST[...]` — **always** escape with `htmlspecialchars()`.
- AI may suggest string concatenation in SQL queries — **always** use prepared statements.
- AI may suggest `md5()` or `sha1()` for passwords — **always** use `password_hash()` with Argon2id.
- AI may suggest `unserialize($_POST[...])` — **always** use `json_decode()` instead.
- AI may suggest `include $_GET['page']` — **always** use an allowlist.
- AI may suggest `exec()` or `shell_exec()` with user input — **always** use native PHP functions or `escapeshellarg()`.
- AI may suggest `==` for token/hash comparison — **always** use `hash_equals()`.
- AI may omit CSRF tokens on forms — **always** add CSRF protection.
- AI may suggest `move_uploaded_file()` to the web root — **always** store outside web root.
- AI may omit `declare(strict_types=1)` — **always** add it at the top of every file.
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 16. ABSOLUTE DON'TS — PHP

| ❌ Never Do | Reason |
| --- | --- |
| `echo $_GET[...]` / `echo $_POST[...]` without escaping | XSS (CWE-79) |
| String concatenation in SQL queries | SQL Injection (CWE-89) |
| `md5()` / `sha1()` for passwords | Broken hashing (CWE-916) |
| `unserialize()` on user input | Object injection → RCE (CWE-502) |
| `eval()` on user input | RCE (CWE-94) |
| `exec()` / `shell_exec()` with user input | Command injection (CWE-78) |
| `include` / `require` with user input | RFI / LFI (CWE-98) |
| `==` for security comparisons | Type juggling bypass (CWE-843) |
| Trust `$_FILES['type']` for MIME validation | File upload bypass (CWE-434) |
| Store uploads in web root | Direct execution → RCE |
| Use original upload filename | Path traversal / overwrite (CWE-22) |
| Redirect to user-supplied URL | Open redirect (CWE-601) |
| `display_errors = On` in production | Information disclosure |
| Official PHP image without an active `php.ini` | Paths and function arguments shown to visitors (CWE-209) |
| `$_ENV['APP_KEY'] ?? ''` or another empty fallback for a secret | Carries on without protection (CWE-636) |
| `expose_php = On` | Version fingerprinting |
| `allow_url_include = On` | Remote file inclusion |
| No CSRF token on state-changing forms | CSRF (CWE-352) |
| No session regeneration after login | Session fixation (CWE-384) |
| No `session.cookie_httponly` | Cookie theft via XSS |
| Plaintext or MD5 password storage | Credential exposure |
| `composer audit` not in CI/CD | Known vulnerable dependencies |
| No `declare(strict_types=1)` | Type coercion vulnerabilities |
| XML parsing without XXE protection | XXE (CWE-611) |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25*
