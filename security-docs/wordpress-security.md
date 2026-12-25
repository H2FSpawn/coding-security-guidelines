# WordPress Security Rules

Aligned with: IEC 62443-4-1 · OWASP Top 10 · CWE Top 25 · CRA · GDPR

---

> This file is loaded by `security.md` when a WordPress site is built, configured, operated or taken
> offline — core, plugins, themes, `wp-config.php` and the web server in front of it. Sections 2, 3
> and 8 apply to other content management systems as well.
> Global security rules always apply — see `security.md`. Own PHP code: `php-security.md`; plugins
> and themes as dependencies: `dependency-security.md`; personal data: `privacy-gdpr.md`; the server:
> `system-hardening-security.md`; TLS: `network-security.md` Section 2.
> Last reviewed: 2026-12-24 (PHP versions in Section 2: 2026-12-25) — checked against WordPress 7.2, its source code and the
> developer.wordpress.org documentation. The examples were tested on WordPress 7.2 with PHP 8.6
> (SQLite database), the nginx rules with nginx and PHP-FPM on Ubuntu 26.04, including the attack
> cases.

---

## 1. GENERAL RULES

- **ALWAYS** treat every plugin and theme as code that runs with full access to the site and its
  database — most of the code of a typical site comes from them, and so does most of its attack surface.
- **ALWAYS** serve the whole site over HTTPS, the admin area included (`network-security.md` Section 2).
- **ALWAYS** give every person their own account with the lowest role that fits (Section 5).
- **ALWAYS** know who maintains the site. A site nobody updates is a liability, not an asset
  (Section 8).

---

## 2. UPDATES & OPERATION

- **ALWAYS** keep core, plugins and themes current. Core installs minor (security) releases
  automatically by default — leave that on. Turn on automatic updates for plugins and themes as well,
  or install their security updates on the day they are published.
- **NEVER** set `DISALLOW_FILE_MODS` unless updates come through your own deployment: besides plugin
  and theme installation, it switches off all automatic updates (tested;
  `WP_Automatic_Updater::is_disabled()`).
- **ALWAYS** delete plugins and themes you do not use — deactivating is not enough. Their files stay
  on the server, and a PHP file without an `ABSPATH` check still runs when it is requested directly
  (tested). Keep the active theme, its parent and one current default theme as a fallback.
- **ALWAYS** run a PHP version that still receives security fixes — by the php.net list "Supported
  Versions", or, for PHP from the distribution's own repositories, by the distribution's support period for
  that package (`php-security.md` Section 1). WordPress recommends PHP 8.3 or later; that it still runs on
  PHP 7.4 does not make 7.4 safe — php.net ended its support in 2022. An old PHP also holds back other
  fixes: automatic updates skip core, plugin and theme versions that need a newer PHP than the server has
  (WordPress 7.2 source code).
- **ALWAYS** back up the database and `wp-content`, encrypted and off the server, and test the
  restore. **NEVER** leave backups, database dumps or archives (`backup.zip`, `db.sql`) in the web
  root — the web server hands them out to anyone who guesses the name.
- **ALWAYS** test major updates on a staging copy first — with dummy data, not a copy of the personal
  data of the live site (`privacy-gdpr.md` Section 2). Mark the copy as `staging` (example in
  Section 4.1): without `WP_ENVIRONMENT_TYPE` it counts as `production`, and since WordPress 7.1 only
  production sends and accepts pingbacks and trackbacks (tested).
- Compare the core files with the official checksums of wordpress.org regularly, for example with
  `wp core verify-checksums` (WP-CLI); a changed core file is a sign of compromise.

```php
<?php
// ✅ DO — wp-content/mu-plugins/auto-updates.php: automatic updates for every plugin and theme
declare( strict_types=1 );
defined( 'ABSPATH' ) || exit;
add_filter( 'auto_update_plugin', '__return_true' );
add_filter( 'auto_update_theme', '__return_true' );
```

---

## 3. CHOOSING PLUGINS & THEMES

- **ALWAYS** check a plugin or theme before installing it, like any other dependency
  (`ai-agent-security.md` Section 7): who publishes it, when it was last updated, which WordPress
  version it was tested with, how many sites use it, whether support requests get answers, and where
  its source code is.
- **ALWAYS** prefer fewer plugins. A plugin for a small feature is a whole code base to keep updated.
- **NEVER** install "nulled" (cracked) commercial plugins or themes, or copies from unofficial download
  sites — they are a common way to distribute backdoors.
- **ALWAYS** replace a plugin that was closed in the official plugin directory. A closed plugin can no
  longer be downloaded there; the reason is often a security issue or a guideline violation.
- **ALWAYS** take a look when a plugin changes owner: a new owner can ship any code to every site
  through the next update. Read the changelog of the first releases after the change.
- **ALWAYS** check installed plugins and themes against a maintained vulnerability database that knows
  WordPress plugins by name and version and references CVEs, and subscribe to its alerts. Check its
  terms of use for commercial use before you build it into a tool.
- Commercial plugins update through the vendor's license server: make sure the license stays active
  and updates still install automatically.

---

## 4. CONFIGURATION (`wp-config.php` & WEB SERVER)

### 4.1 `wp-config.php`

- **ALWAYS** set unique keys and salts for every installation — from the wordpress.org secret-key
  service or generated locally. **NEVER** copy them between sites. Changing them logs out every user;
  do it after a suspected compromise.
- **NEVER** commit `wp-config.php` with the database password, keys and salts. Deploy it separately,
  readable only for its owner and the web server (`400` or `440`). WordPress also finds it one
  directory above the installation, outside the web root.
- **ALWAYS** set `DISALLOW_FILE_EDIT` — the code editor for plugins and themes turns a stolen
  administrator session into code execution. It does not stop an administrator from uploading a
  plugin; only `DISALLOW_FILE_MODS` does that (Section 2).
- **NEVER** show errors to visitors: `WP_DEBUG` is `false` in production, and `display_errors = Off` in
  the PHP configuration (`php-security.md` Section 11).
- **NEVER** set `WP_DEBUG_LOG` to `true` on a reachable site: it writes `wp-content/debug.log`, which
  the web server hands out like any other file (tested). When you need the log, give it a path
  outside the web root (WordPress 5.1+).
- **ALWAYS** use one database user per site, with rights on that site's database only — never a shared
  account or the administrator of the database server. A different table prefix is no protection: the
  official hardening guide files it under security through obscurity.

```php
// ✅ DO — wp-config.php in production
define( 'DISALLOW_FILE_EDIT', true );   // no code editor for plugins and themes in the admin area
define( 'WP_DEBUG', false );            // WP_DEBUG_DISPLAY and WP_DEBUG_LOG do nothing without it

// ✅ DO — staging: marked as staging, log outside the web root, no errors shown to visitors
define( 'WP_ENVIRONMENT_TYPE', 'staging' );   // not production: no pingbacks or trackbacks (7.1+)
define( 'WP_DEBUG', true );
define( 'WP_DEBUG_DISPLAY', false );
define( 'WP_DEBUG_LOG', '/var/log/wordpress/example.log' );   // a path, not true

// ❌ DON'T — true writes wp-content/debug.log, which the web server hands out to anyone
define( 'WP_DEBUG_LOG', true );
```

### 4.2 Files & web server

- **NEVER** let PHP run in the uploads directory: deny `.php` requests there, in nginx before the
  location that hands `.php` files to PHP — nginx uses the first regular-expression location that
  matches, so the same rule placed after it never applies (tested). On Apache, deny `.php` files in
  `wp-content/uploads` with the equivalent rule. Test it with a `.php` file in uploads.
- **ALWAYS** deny hidden files (`.git`, `.env`, `.htaccess`) — but keep `/.well-known/` reachable, or
  certificate renewal over HTTP-01 fails (tested).
- **ALWAYS** set file permissions as in the official hardening guide: files `644`, directories `755`,
  `wp-config.php` `400` or `440`. Only `wp-content` is meant to be writable for the web server.

```nginx
# ✅ DO — before the location that hands .php files to PHP
location ~* /(?:uploads|files)/.*\.php$ {
    deny all;
}
location ~ /\.(?!well-known/) {          # hidden files, but not /.well-known/
    deny all;
}
location = /xmlrpc.php {                 # only if nothing uses XML-RPC (Section 5)
    deny all;
}
location ~ \.php$ {
    include snippets/fastcgi-php.conf;   # Debian/Ubuntu
    fastcgi_pass unix:/run/php/php-fpm.sock;
}
# ❌ DON'T — the uploads rule after "location ~ \.php$": it never matches, uploads/shell.php runs
```

---

## 5. LOGIN & ACCOUNTS

- **ALWAYS** require two-factor authentication (or passkeys) for administrators and editors. Core has
  none: use a maintained plugin or your identity provider (single sign-on).
- **ALWAYS** limit login attempts — at the edge or in the web server, otherwise with a plugin. Protect
  `wp-login.php` and `xmlrpc.php` alike.
- **NEVER** name an account `admin` or `administrator`, and never share logins. Give editors the
  editor role, not administrator, and remove the accounts of people who leave.
- **ALWAYS** give every account a display name that differs from its login name. WordPress uses the
  login name as the default display name and derives the author slug from it, and both are public: in
  bylines, in `/author/<slug>/` and in the `slug` field of `/wp-json/wp/v2/users` (tested). Login names
  are not secrets — two-factor authentication and rate limiting protect the login. If the site does not
  need them, hide the user list and the author archives from visitors.
- **ALWAYS** switch off application passwords when no external client needs them. They are available
  on every HTTPS site by default and log in REST API requests (HTTP Basic authentication) and XML-RPC
  calls without the login form (tested) — two-factor authentication on the login form does not cover
  them. Where clients need them: one per client, revoked when no longer used.
- **NEVER** rely on the `xmlrpc_enabled` filter to switch off XML-RPC: it only switches off the methods
  that need a login (its own documentation says so). On a production site `pingback.ping` still works
  without a login and makes the site request a URL the caller chooses (tested). Test sites hide this:
  since WordPress 7.1 every other environment type removes the method (Section 2). If nothing uses
  XML-RPC (check mobile apps and plugins first), block `xmlrpc.php` in the web server (Section 4.2) and
  remove its methods (tested).

```php
// ✅ DO — no user list and no author archives for visitors who are not logged in
add_filter( 'rest_endpoints', static function ( array $endpoints ): array {
    if ( ! is_user_logged_in() ) {
        unset( $endpoints['/wp/v2/users'], $endpoints['/wp/v2/users/(?P<id>[\d]+)'] );
    }
    return $endpoints;
} );
add_action( 'template_redirect', static function (): void {
    if ( is_author() && ! is_user_logged_in() ) {
        global $wp_query;
        $wp_query->set_404();
        status_header( 404 );
    }
}, 1 );   // before redirect_canonical(), which sends /?author=1 on to /author/<slug>/

// ✅ DO — no external client uses passwords for the REST API: no application passwords
add_filter( 'wp_is_application_passwords_available', '__return_false' );

// ✅ DO — the site does not use XML-RPC: no WordPress methods, pingbacks included (system.* remains)
add_filter( 'xmlrpc_methods', static fn (): array => [] );

// ❌ DON'T — rely on this: it only switches off the methods that need a login
add_filter( 'xmlrpc_enabled', '__return_false' );
```

---

## 6. OWN PLUGINS & THEMES

`php-security.md` applies to all own code. WordPress adds its own APIs for the same problems — use
them.

### 6.1 Entry points & permissions (CWE-862, CWE-352)

- **ALWAYS** put `defined( 'ABSPATH' ) || exit;` at the top of every PHP file of a plugin or theme,
  directly after `declare( strict_types=1 );` — the files are reachable over HTTP, even when the plugin
  is deactivated (tested).
- **ALWAYS** check the capability (`current_user_can()`) **and** a nonce in every handler that changes
  something: forms and `admin-post.php` (`check_admin_referer()`), Ajax (`check_ajax_referer()`). The
  nonce stops forged requests from other sites (CSRF); it is no permission check — any logged-in user
  who gets a page with the nonce can send it (tested).
- **ALWAYS** give every REST route a `permission_callback` that checks a capability. `__return_true`
  belongs only on routes that are meant to be public and only read. A route without the argument is
  just as public — WordPress only adds a developer notice in debug mode (since 5.5, tested).
- **ALWAYS** declare the arguments of a REST route (`type`, `required`, `maxLength`, `enum`): WordPress
  rejects invalid requests before your callback runs. An own `sanitize_callback` replaces the default
  that checks `type`, `maxLength` and `enum` — add `'validate_callback' => 'rest_validate_request_arg'`,
  or only `required` is still checked (tested).
- **ALWAYS** treat `wp_ajax_nopriv_*` and `admin_post_nopriv_*` handlers as public endpoints — anyone
  can call them.

```php
<?php
// ✅ DO — at the top of every PHP file of a plugin or theme: nothing runs when it is called directly
declare( strict_types=1 );      // php-security.md Section 1: always the first statement
defined( 'ABSPATH' ) || exit;
```

```php
// ✅ DO — a route that changes data checks permissions and declares its arguments
add_action( 'rest_api_init', static function (): void {
    register_rest_route( 'example/v1', '/notes', [
        'methods'             => 'POST',
        'callback'            => 'example_create_note',
        'permission_callback' => static fn (): bool => current_user_can( 'edit_posts' ),
        'args'                => [
            'title' => [
                'type'              => 'string',
                'required'          => true,
                'maxLength'         => 200,
                'validate_callback' => 'rest_validate_request_arg',   // checks type and maxLength
                'sanitize_callback' => 'sanitize_text_field',
            ],
        ],
    ] );
} );

// ❌ DON'T — anyone on the internet can call it; without permission_callback it is just as public
register_rest_route( 'example/v1', '/notes', [
    'methods'             => 'POST',
    'callback'            => 'example_create_note',
    'permission_callback' => '__return_true',
] );
```

```php
// ✅ DO — form handler: the nonce stops forged requests, the capability check everyone else
add_action( 'admin_post_example_save', static function (): void {
    check_admin_referer( 'example_save' );   // stops with 403 without a valid nonce
    if ( ! current_user_can( 'manage_options' ) ) {
        wp_die( esc_html__( 'You are not allowed to do this.', 'example' ), 403 );
    }
    update_option( 'example_notice', sanitize_text_field( wp_unslash( $_POST['notice'] ?? '' ) ) );
    wp_safe_redirect( admin_url( 'options-general.php' ) );
    exit;
} );
// In the form: wp_nonce_field( 'example_save' );

// ❌ DON'T — without check_admin_referer() any web page an administrator opens can submit the form
add_action( 'admin_post_example_save', static function (): void {
    if ( current_user_can( 'manage_options' ) ) {
        update_option( 'example_notice', sanitize_text_field( wp_unslash( $_POST['notice'] ?? '' ) ) );
    }
} );
```

### 6.2 Database & output (CWE-89, CWE-79)

- **ALWAYS** pass values to SQL through `$wpdb->prepare()` with `%s`, `%d` and `%f`, and table or
  column names with `%i` (WordPress 6.2+). For `LIKE`, escape the term with `$wpdb->esc_like()` before
  adding the wildcards. **NEVER** put a variable into the SQL string.
- **ALWAYS** escape at output, for the context: `esc_html()` for text, `esc_attr()` for attributes,
  `esc_url()` for links, `wp_kses_post()` for HTML that may contain markup. Escaping when saving does
  not protect the output.
- **ALWAYS** sanitize input as it arrives (`sanitize_text_field()`, `absint()`, `sanitize_key()`), and
  remove the slashes WordPress adds to `$_GET`, `$_POST`, `$_COOKIE` and `$_SERVER` with
  `wp_unslash()` first.
- **NEVER** call `extract()` on input, and never `unserialize()` or `maybe_unserialize()` on data from
  outside — object injection (`php-security.md` Section 9).
- **NEVER** store API keys of a plugin in plain text in its options if a constant in `wp-config.php` or
  an environment variable can hold them — options are in the database and in every backup.

```php
// ✅ DO — placeholders for values (%s, %d) and for identifiers (%i, WordPress 6.2+)
$rows = $wpdb->get_results( $wpdb->prepare(
    'SELECT ID, post_title FROM %i WHERE post_status = %s AND post_author = %d',
    $wpdb->posts,
    $status,
    $author_id
) );

// ❌ DON'T — input in the SQL string: x' OR 1=1 -- (with a trailing space) returns every row
$rows = $wpdb->get_results( "SELECT ID, post_title FROM {$wpdb->posts} WHERE post_status = '$status'" );
```

```php
// ✅ DO — escape at output, for the context: link, attribute, text
printf(
    '<a href="%s" title="%s">%s</a>',
    esc_url( $link ),
    esc_attr( $title ),
    esc_html( $label )
);

// ❌ DON'T — values go out as they are: javascript: links, broken-out attributes, <script>
echo '<a href="' . $link . '" title="' . $title . '">' . $label . '</a>';
```

### 6.3 Redirects, outgoing requests & uploads (CWE-601, CWE-918, CWE-434)

- **ALWAYS** redirect with `wp_safe_redirect()`, which only allows the site's own host and the hosts of
  the `allowed_redirect_hosts` filter. **NEVER** pass a URL from input to `wp_redirect()` (tested).
- **ALWAYS** fetch URLs that come from users or other sites with `wp_safe_remote_get()` or
  `wp_safe_remote_post()`. They refuse loopback and private IPv4 addresses — since WordPress 7.1 also
  link-local (cloud metadata) and other special ranges — and allow only the ports 80, 443 and 8080
  (tested). The site's own host name skips the address check: where it resolves to the server itself,
  services on port 8080 of that server stay reachable (tested). They check the address once, before the
  request — where you can, also check the host against an allowlist of the services you expect.
- **ALWAYS** handle uploads with `wp_handle_upload()` (or `media_handle_upload()`) and an allowlist of
  types in `mimes`: WordPress checks the file name and, for images, the content (tested). **NEVER**
  move an uploaded file with its original name into a directory the web server serves.

```php
// ✅ DO — URL from a user or another site: wp_safe_remote_get() refuses internal targets
$response = wp_safe_remote_get( $url, [ 'timeout' => 5 ] );
if ( is_wp_error( $response ) ) {
    return null;   // refused or failed — never retry with wp_remote_get()
}

// ❌ DON'T — wp_remote_get() fetches whatever it gets, internal services included
$response = wp_remote_get( $url );
```

```php
// ✅ DO — own upload handler: allowlist of types; WordPress checks the name and the content
require_once ABSPATH . 'wp-admin/includes/file.php';
$result = wp_handle_upload( $_FILES['document'], [
    'test_form' => false,
    'mimes'     => [ 'pdf' => 'application/pdf', 'jpg|jpeg' => 'image/jpeg' ],
] );
if ( isset( $result['error'] ) ) {
    wp_die( esc_html( $result['error'] ), 400 );
}

// ❌ DON'T — keeps the uploader's file name: shell.php lands where the web server runs it
move_uploaded_file(
    $_FILES['document']['tmp_name'],
    wp_upload_dir()['path'] . '/' . $_FILES['document']['name']
);
```

---

## 7. PERSONAL DATA

`privacy-gdpr.md` applies; these are the places where WordPress collects personal data by itself.

- **ALWAYS** decide how long comments keep the commenter's IP address. WordPress stores it in full by
  default; store it shortened, or delete it after a fixed period (`privacy-gdpr.md` Section 5).
  `wp_privacy_anonymize_ip()` shortens IPv4 addresses to /24 but keeps 64 bits of an IPv6 address — a
  single network, often one household or device (tested). Shorten IPv6 to /48 as in `privacy-gdpr.md`
  Section 2.
- Avatars from Gravatar send a SHA-256 hash of the commenter's email address to an external service,
  and every visitor's browser loads the images from there. A hash of an email address is not
  anonymous: anyone can hash known addresses and compare. Turn avatars off ("Show Avatars"), host
  them locally, or load them only after consent (`privacy-gdpr.md` Sections 3 and 4).
- **NEVER** load fonts, videos, maps or social media embeds from external servers before the visitor
  consents — themes and plugins often do it by default (`privacy-gdpr.md` Section 3). Host fonts
  locally.
- **ALWAYS** set retention periods for data that plugins store: form submissions, logs, abandoned
  carts, newsletter sign-ups (`privacy-gdpr.md` Section 5).
- **ALWAYS** answer access and erasure requests with the built-in tools (Tools → Export Personal Data /
  Erase Personal Data), and let own plugins register their data with the
  `wp_privacy_personal_data_exporters` and `wp_privacy_personal_data_erasers` filters
  (`privacy-gdpr.md` Section 6).

```php
// ✅ DO — store comment IP addresses shortened: IPv4 to /24, IPv6 to /48
add_filter( 'pre_comment_user_ip', static function ( string $ip ): string {
    $packed = inet_pton( $ip );
    if ( false === $packed || 16 !== strlen( $packed ) ) {
        return wp_privacy_anonymize_ip( $ip );   // IPv4: 192.0.2.123 is stored as 192.0.2.0
    }
    return (string) inet_ntop( substr( $packed, 0, 6 ) . str_repeat( "\0", 10 ) );   // first 48 bits
} );

// ❌ DON'T — wp_privacy_anonymize_ip() alone: it keeps 64 bits of an IPv6 address
add_filter( 'pre_comment_user_ip', 'wp_privacy_anonymize_ip' );
```

---

## 8. DECOMMISSIONING OLD SITES

- **NEVER** leave a site online that nobody maintains: its plugins stop receiving updates, while the
  vulnerabilities in them become known. Keep it updated, take it offline, or replace it with a static
  copy without admin area, database and PHP.
- **ALWAYS** delete the personal data that is no longer needed before you archive or switch off a site
  — comments, form submissions, accounts — and delete backups that contain it when their retention
  period ends (`privacy-gdpr.md` Section 5).
- **ALWAYS** delete what the site leaves behind: files, database, database user, hosting and FTP
  accounts. Revoke the credentials it used (mail, payment and other API keys) and its application
  passwords.
- **NEVER** leave DNS records that point to the old host, and do not let a domain expire that was used
  for email or logins — whoever registers it next receives that mail (`network-security.md` Section 8).

---

## 9. AI-ASSISTED CODE — WORDPRESS SPECIFIC

- AI often registers REST routes with `'permission_callback' => '__return_true'` or without the
  argument — **always** check a capability (Section 6.1).
- AI often checks a nonce and forgets the capability, or the other way round — **always** check both
  (Section 6.1).
- AI adds a `sanitize_callback` to REST arguments and expects `type` and `maxLength` to be checked as
  before — **always** add `'validate_callback' => 'rest_validate_request_arg'` (Section 6.1).
- AI puts variables into SQL strings for `$wpdb->query()` and `$wpdb->get_results()` — **always** use
  `$wpdb->prepare()` (Section 6.2).
- AI echoes values without `esc_*()` — **always** escape at output (Section 6.2).
- AI suggests `add_filter( 'xmlrpc_enabled', '__return_false' )` to "disable XML-RPC" — it does not
  (Section 5).
- AI suggests `define( 'WP_DEBUG_LOG', true )` to debug a live site — **always** log to a path outside
  the web root, on staging (Section 4.1).
- AI uses `wp_remote_get()` for URLs from users — **always** use `wp_safe_remote_get()` (Section 6.3).
- AI suggests plugins by name — **always** verify that the plugin exists, who publishes it and whether
  it is maintained before installing it (slopsquatting; `ai-agent-security.md` Section 7).

---

## 10. ABSOLUTE DON'TS — WORDPRESS

| ❌ Never Do | Reason |
| --- | --- |
| Deactivated but not deleted plugins and themes | Their files stay reachable over HTTP |
| "Nulled" plugins or themes, downloads from unofficial sites | Backdoors |
| `WP_DEBUG_LOG` set to `true` on a reachable site | `wp-content/debug.log` is public |
| PHP execution in `wp-content/uploads` | Uploaded files become code (CWE-434) |
| Backups and database dumps in the web root | Anyone can download them |
| `wp-config.php` with passwords, keys or salts in version control | Credential exposure |
| Shared or `admin` accounts, administrators without two-factor authentication | Account takeover |
| `xmlrpc_enabled` as the only way to switch off XML-RPC | Pingbacks keep working |
| REST routes with `__return_true` or without `permission_callback` that change data | Anyone can call them (CWE-862) |
| Own `sanitize_callback` on a REST argument without `validate_callback` | `type`, `maxLength` and `enum` are not checked |
| Nonce check without capability check | Any logged-in user can act (CWE-862) |
| Variables in SQL strings | SQL injection (CWE-89) |
| Output without `esc_html()`, `esc_attr()`, `esc_url()` | XSS (CWE-79) |
| `wp_redirect()` with a URL from input | Open redirect (CWE-601) |
| `wp_remote_get()` with a URL from input | SSRF (CWE-918) |
| `move_uploaded_file()` with the original file name | Upload of executable files (CWE-434) |
| `wp_privacy_anonymize_ip()` as the only shortening of IPv6 addresses | 64 bits identify one network |
| Unmaintained sites left online | Known vulnerabilities, open to anyone |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · OWASP Top 10 · CWE Top 25 · CRA · GDPR*
