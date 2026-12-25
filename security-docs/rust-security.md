# Rust-Specific Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when Rust code (`.rs`) or a Cargo project (`Cargo.toml`) is in
> scope. Global security rules always apply — see `security.md`. Dependencies in general:
> `dependency-security.md`; algorithms and key lengths: `cryptography-security.md`.
> The focus is on command-line tools and libraries; web services and embedded code: Section 11.
> The examples, their failure cases and the lints were tested with Rust 1.100.1 (edition 2024) on
> macOS, the process-list case on Linux, with clap 4.6, serde 1.0, toml 1.2, serde_json 1.0,
> secrecy 0.10, tempfile 3.27, rand 0.10, getrandom 0.4, cargo-audit 0.23, cargo-deny 0.22 and
> cargo-vet 0.10. Windows behaviour (Section 5) is checked against the standard library documentation
> only; Miri, `cap-std` and `cargo auditable` are named, not tested. Last reviewed: 2026-12-24

---

## 1. GENERAL RULES

- **ALWAYS** build with the current stable toolchain and edition 2024. Rust has no long-term support
  releases: fixes for the compiler and the standard library ship only as new stable releases (e.g.,
  1.77.2 for CVE-2024-24576, Section 5). Update with `rustup update` — a new release comes every six
  weeks.
- **ALWAYS** configure lints in `Cargo.toml` (`[lints]`), not in an editor or on one developer's
  command line, so that every build and every CI run applies them.
- **ALWAYS** run Clippy with warnings as errors and build from the lock file in CI (Section 10).
- **NEVER** silence a lint for the whole crate to get a build through — allow it on the one item that
  needs it and say why in a comment.

```toml
# ✅ DO — Cargo.toml: lints for every build, overflow checks in release builds
[lints.rust]
unsafe_code = "forbid"                 # crates that need unsafe: "deny", allowed per module (Section 2)

[lints.clippy]
undocumented_unsafe_blocks = "deny"    # every unsafe block states why it is sound (Section 2)
unwrap_used = "deny"                   # no panics on external input (Section 3)
expect_used = "deny"
cast_possible_truncation = "deny"      # `as` cuts off silently (Section 4)

[profile.release]
overflow-checks = true                 # panic instead of silent wrap-around (Section 4)
```

```toml
# ✅ DO — clippy.toml: tests may unwrap, a failing test should stop with a panic
allow-unwrap-in-tests = true
allow-expect-in-tests = true
```

```bash
# ✅ DO — CI: the lock file decides the versions, warnings fail the build
cargo build --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo deny check                       # advisories, licenses, sources, bans (Section 10)
```

Every line of the `Cargo.toml` example was tested in both directions: the DON'T code of the
following sections fails with the line and passes without it.

---

## 2. UNSAFE CODE & FFI (CWE-119, CWE-416, CWE-787)

Safe Rust rules out buffer overflows, use after free and data races at compile time. An `unsafe`
block switches these checks off: from there on the developer, not the compiler, guarantees that the
code is sound — every unsafe block is a place where memory corruption can come back.

- **ALWAYS** forbid unsafe code in crates that do not need it (`unsafe_code = "forbid"`, Section 1).
  `forbid` cannot be lifted further down: an `#[allow(unsafe_code)]` in the code is a compile error
  (E0453, tested).
- Crates that need unsafe code (FFI, low-level data structures): **ALWAYS** deny it for the crate and
  allow it only in the module that needs it, so that new unsafe code anywhere else fails the build.
- **ALWAYS** keep unsafe blocks as small as possible and put a `// SAFETY:` comment before each one
  that says why the operation is sound (`clippy::undocumented_unsafe_blocks`). A public `unsafe fn`
  states what its callers must guarantee in a `# Safety` section (`clippy::missing_safety_doc`, on by
  default). Both tested.
- **ALWAYS** set `unsafe_op_in_unsafe_fn = "deny"`: since edition 2024 the body of an `unsafe fn` is
  no longer one big unsafe block, but the lint only warns by default (tested).
- At FFI boundaries, **ALWAYS** check pointers and lengths from the other side (null, alignment,
  size) before turning them into a slice or reference, and convert strings with `CStr` and `CString`.
  Return errors as codes: a panic that reaches the end of an `extern "C"` function aborts the process
  — `catch_unwind` around the call does not stop it (tested).
- **ALWAYS** run the tests of unsafe Rust code under Miri (`cargo +nightly miri test`). It reports
  undefined behaviour that ordinary tests miss: out-of-bounds access, use after free, invalid
  aliasing. It cannot run calls into most C libraries — test FFI code with sanitizers or fuzzing.
- **NEVER** use unsafe code to get around the borrow checker. Raw pointers or `std::mem::transmute`
  that stretch a lifetime or change a type compile once they are wrapped in `unsafe` — and produce
  undefined behaviour. Restructure the code instead (owned data, `Rc`/`Arc`, indices into a
  collection).
- Since edition 2024, `std::env::set_var` and `remove_var` are `unsafe`: another thread may read the
  environment at the same time (E0133, tested). Set variables for child processes with `Command::env`
  (Section 5) instead of changing your own environment.

```toml
# ✅ DO — a crate that needs unsafe code: deny it everywhere, allow it in one module
[lints.rust]
unsafe_code = "deny"
unsafe_op_in_unsafe_fn = "deny"        # also inside unsafe fn, every unsafe operation needs a block

[lints.clippy]
undocumented_unsafe_blocks = "deny"
```

```rust
#[allow(unsafe_code)]                  // the one module with unsafe code; denied everywhere else
pub mod ffi {
    use std::ffi::{CStr, c_char};

    unsafe extern "C" {
        fn strlen(s: *const c_char) -> usize;
    }

    // ✅ DO — the smallest possible unsafe block, with the reason why it is sound
    pub fn c_length(s: &CStr) -> usize {
        // SAFETY: `s` is a valid, NUL-terminated string that outlives the call.
        unsafe { strlen(s.as_ptr()) }
    }
}
```

---

## 3. ERRORS & PANICS (CWE-248, CWE-754)

- **ALWAYS** return `Result` from functions that can fail on input, files, the network or
  configuration, and pass errors on with `?`. `main` turns them into a message on stderr and a
  non-zero exit code.
- **NEVER** call `unwrap()` or `expect()` on values that depend on external input. A panic ends a
  command-line tool with exit code 101 and a panic message instead of an error message (tested); in a
  service, a request that can trigger it is a denial of service. Clippy finds both (Section 1).
- **NEVER** index or slice with positions from input (`v[i]`, `&s[a..b]`) — use `get()`, which returns
  `None` instead of panicking. `clippy::indexing_slicing` flags every index and slice operation —
  enable it for the modules that handle input (tested).
- **NEVER** treat `std::panic::catch_unwind` as error handling: it catches only panics that unwind,
  not those that abort the process (`panic = "abort"`, panics at `extern "C"` boundaries, Section 2).
- **ALWAYS** exit with a non-zero code when the tool did not do what was asked. Scripts rely on it: a
  failed check that exits with 0 lets the calling script carry on as if it had passed (fail closed,
  `security.md` Section 3.4).
- Error messages contain no secrets and no more internal detail than the user needs
  (`security.md` Section 3.4) — an error that wraps a request or a configuration can print a token
  through `Display` or `Debug` (Section 7).

```rust
// ✅ DO — errors leave main as a message and a non-zero exit code, not as a panic
fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("example-tool: {error}");
            ExitCode::FAILURE
        }
    }
}

// ❌ DON'T — a missing or malformed file ends in a panic (exit code 101), not in a message
let settings = example_tool::config::load(path).unwrap();
```

---

## 4. INTEGER ARITHMETIC & CONVERSIONS (CWE-190, CWE-191, CWE-197)

Integer overflow panics in debug builds but **wraps around silently in release builds** by default:
`4294967295 + 1` becomes `0` (tested). A length or offset from input that wraps to a small number
passes the next bounds check.

- **ALWAYS** compute sizes, lengths and offsets from input with `checked_*` (or `saturating_*` where
  clamping is the intended meaning) and handle the `None`.
- **ALWAYS** set `overflow-checks = true` in `[profile.release]` as a second line of defence
  (Section 1): an overflow that was missed then panics instead of continuing with a wrong value
  (tested).
- **NEVER** convert values from input with `as` between integer types. `as` keeps the low bits without
  a check — `65616 as u16 == 80` — and `overflow-checks` does not cover it (tested). Use `TryFrom` or
  `try_into()`. `clippy::cast_possible_truncation` flags truncating casts; `cast_sign_loss` and
  `cast_possible_wrap` flag sign changes (all tested).
- In parsers and decoders, `clippy::arithmetic_side_effects` flags every operation that can overflow
  (tested).

```rust
// ✅ DO — lengths and offsets from input: checked arithmetic and checked conversions
pub fn record_end(offset: u32, length: u32) -> Option<u32> {
    offset.checked_add(length)              // None instead of wrapping around
}

pub fn port(value: u32) -> Option<u16> {
    u16::try_from(value).ok()               // None instead of keeping the low 16 bits
}

// ❌ DON'T — wraps around in release builds without overflow-checks; `as` cuts off silently
let end = offset + length;              // 4294967295 + 1 == 0
let port = value as u16;                // 65616 as u16 == 80
```

---

## 5. RUNNING OTHER PROGRAMS (CWE-78, CWE-88, CWE-426)

- **ALWAYS** start programs with `std::process::Command` and pass every argument on its own with
  `.arg()` or `.args()`. **NEVER** hand a formatted string to a shell (`sh -c`, `cmd /C`): the shell
  runs whatever the input contains (tested).
- **ALWAYS** put `--` before arguments from input where the program supports it — otherwise input that
  starts with `-` becomes an option: `--output=<file>` makes `git log` write a file (tested).
- **ALWAYS** call programs by their absolute path in tools that run with other privileges, in other
  users' directories or from a directory others can write to. A bare name is looked up at run time:
  - Unix: in the child's `PATH` — the parent's, unless set with `.env("PATH", …)`. An empty entry
    (`::`) or `.` in `PATH` runs a planted file from the working directory (tested). After
    `env_clear()` without a new `PATH`, the operating system's default path is searched.
  - Windows: Rust resolves the name itself, in this order: the child's `PATH` if set with `.env()`,
    **the directory of the current executable**, the system directory, the Windows directory, and the
    parent's `PATH` — the last one also after `env_clear()`. Whoever can write to the tool's
    directory can place a `git.exe` there.
- **ALWAYS** decide which environment a child process gets — `.env_clear()`, then only the variables
  it needs. Otherwise it inherits every token and password in the parent's environment (tested).
- Batch files on Windows: `Command` runs `.bat` and `.cmd` files through `cmd.exe`, which splits
  arguments by its own rules. Since Rust 1.77.2 (CVE-2024-24576), arguments that cannot be escaped
  safely are refused with an error, and the standard library documentation says this behaviour may be
  removed. **NEVER** pass input to a batch file — call the program it would call.

```rust
// ✅ DO — absolute program path, one argument per call, "--" before input, no shell
pub fn show_history(repo: &Path, user_path: &str) -> std::io::Result<ExitStatus> {
    Command::new("/usr/bin/git")
        .args(["log", "--oneline", "--"])
        .arg(user_path)                     // "--output=x" stays a path, not an option
        .current_dir(repo)
        .env_clear()                        // the child gets none of the parent's secrets
        .env("PATH", "/usr/bin:/bin")
        .status()
}

// ❌ DON'T — the shell runs whatever the input contains: "x; rm -rf ~"
pub fn show_history_shell(repo: &Path, user_path: &str) -> std::io::Result<ExitStatus> {
    Command::new("sh")
        .arg("-c")
        .arg(format!("git log --oneline {user_path}"))
        .current_dir(repo)
        .status()
}
```

---

## 6. FILES, PATHS & TEMPORARY FILES (CWE-22, CWE-59, CWE-377)

- **ALWAYS** resolve a path from input with `canonicalize()` and check the result with
  `Path::starts_with(base)`, which compares whole path components. A string prefix check accepts the
  sibling directory `base-evil`, and `Path::join` with an absolute path replaces the base entirely
  (both tested). `canonicalize()` fails for paths that do not exist.
- Between the check and the use, another user can swap a directory for a symlink (TOCTOU, CWE-367).
  Where others can write into the directory tree, open files relative to a directory handle instead of
  by path — the `cap-std` crate provides this capability-based access — and create new files with
  `create_new(true)`, which fails instead of following a planted symlink (tested).
- **ALWAYS** create files that hold secrets with mode `0o600` from the start (`OpenOptionsExt::mode`
  on Unix). `fs::write` creates them with mode `0644` under the usual umask — readable by every local
  user (tested) — and a later `set_permissions` leaves a gap.
- **ALWAYS** create temporary files with the `tempfile` crate: random name, created exclusively,
  mode `0600` (tested). **NEVER** use a fixed name in a shared temporary directory — another user can
  create the file first or plant a symlink there.
- Windows has no mode bits: a new file gets the permissions of its directory. Keep secrets in the
  user's profile, not next to the executable or in a shared directory.

```rust
// ✅ DO — resolve the path first, then check that it is still inside the base directory
pub fn resolve_inside(base: &Path, user_path: &str) -> std::io::Result<PathBuf> {
    let base = base.canonicalize()?;
    let full = base.join(user_path).canonicalize()?;   // resolves "..", symlinks; fails if missing
    if full.starts_with(&base) {                        // compares whole path components
        Ok(full)
    } else {
        Err(Error::new(ErrorKind::PermissionDenied, "path is outside the base directory"))
    }
}

// ❌ DON'T — "../../etc/passwd", a symlink, or an absolute path (join replaces the base) lead out
pub fn resolve_unchecked(base: &Path, user_path: &str) -> PathBuf {
    base.join(user_path)
}
```

```rust
// ✅ DO — a new file only its owner can read; fails if the file or a planted symlink exists
pub fn save_token(path: &Path, token: &str) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)                   // O_EXCL: does not follow an existing symlink
        .mode(0o600)                        // Unix: set when the file is created
        .open(path)?;
    file.write_all(token.as_bytes())
}

// ❌ DON'T — mode 0644 with the usual umask: every local user can read the token
pub fn save_token_readable(path: &Path, token: &str) -> std::io::Result<()> {
    std::fs::write(path, token)
}

// ✅ DO — temporary files with a random name, readable only by their owner (tempfile crate)
let scratch = tempfile::NamedTempFile::new()?;

// ❌ DON'T — a fixed name in a shared directory: another user can create it first
let scratch = std::fs::File::create(std::env::temp_dir().join("example-tool.tmp"))?;
```

---

## 7. COMMAND-LINE INPUT & OUTPUT (CWE-20, CWE-150, CWE-214, CWE-532)

- **ALWAYS** parse arguments into types with ranges, for example with `clap` and
  `value_parser!(u16).range(1..)`. Invalid input then ends with a usage message and exit code 2 before
  any work starts (tested), not with a panic halfway through.
- **NEVER** accept secrets as command-line arguments (`--token`, `--password`). Every local user can
  read the arguments of running processes (`ps`, `/proc/<pid>/cmdline` — tested on Linux), and shells
  keep them in their history. Read secrets from an environment variable — `/proc/<pid>/environ` is
  readable only by the process owner (tested) — from a file with mode `0600`, from the operating
  system's credential store, or from a prompt that does not echo.
- **ALWAYS** keep secrets in a type that redacts itself: `secrecy::SecretString` prints `[REDACTED]`
  in `Debug` output and wipes its memory when dropped. `#[derive(Debug)]` on a struct with a plain
  `String` prints the token in every `{:?}`, log line and panic message (tested).
- **ALWAYS** remove control characters from untrusted text before printing it to a terminal — file
  names, server responses, log lines, configuration values. Escape sequences can clear the screen,
  overwrite earlier output, change the window title or fake a prompt (CWE-150). Formatting with
  `{:?}` escapes them as well (tested).
- Logs contain no tokens, passwords or personal data — `logging-security.md` Section 3.

```rust
// ✅ DO — typed, range-checked arguments; invalid input ends with a usage message and exit code 2
#[derive(Parser)]
struct Args {
    /// Port of the service (1-65535)
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    port: u16,
    /// Parallel jobs (1-32)
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u8).range(1..=32))]
    jobs: u8,
    /// Configuration file
    config: PathBuf,
}
```

```rust
// ✅ DO — the token comes from the environment or a file, never from an argument
let token = std::env::var("EXAMPLE_TOKEN").map_err(|_| "EXAMPLE_TOKEN is not set")?;
let token = SecretString::from(token);
```

```rust
// ✅ DO — the token is redacted in Debug output and logs; use it only where it is needed
#[derive(Debug)]
pub struct Credentials {
    pub user: String,
    pub token: SecretString,
}

// ❌ DON'T — derive(Debug) on a plain String prints the token in every {:?} and panic message
#[derive(Debug)]
pub struct PlainCredentials {
    pub user: String,
    pub token: String,
}
```

```rust
// ✅ DO — remove control characters (escape sequences) from untrusted text before printing it
pub fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control() || matches!(c, '\n' | '\t')).collect()
}
```

---

## 8. DESERIALIZATION & CONFIGURATION FILES (CWE-20, CWE-400, CWE-674)

serde runs no code from the input, unlike `pickle` in Python. The risks are settings that are
silently ignored, values nobody checked, and input that exhausts memory or the stack.

- **ALWAYS** mark configuration structs with `#[serde(deny_unknown_fields)]`. Without it, a misspelt
  setting (`readonly = true` for `read_only`) is ignored and the default applies — the user believes
  the tool runs read-only (tested).
- **ALWAYS** parse into the narrowest type — `IpAddr`, `u16`, an `enum` of the allowed values — so
  that invalid values fail when the file is loaded; check ranges and combinations afterwards.
- **ALWAYS** limit the size of the input before parsing (`Read::take`) and refuse input that reaches
  the limit instead of parsing a cut-off copy (tested, also with `/dev/zero`).
- Nesting: `serde_json` (128 levels) and `toml` reject deeply nested input with an error instead of
  overflowing the stack (tested with 100,000 levels). **NEVER** call `disable_recursion_limit()`
  (serde_json feature `unbounded_depth`) on untrusted input. Limits can have gaps: with the
  `raw_value` feature, serde_json before 1.0.157 could be crashed by nested input
  (RUSTSEC-2026-0650 — the published example overflowed the stack of 1.0.154 and was rejected by
  1.0.157, tested). Keep parsers current and scan for advisories (Section 10).

```rust
// ✅ DO — unknown keys are an error: a misspelt setting does not fall back to the default
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: String,
    #[serde(default)]
    pub read_only: bool,                    // "readonly = true" fails instead of being ignored
}

// ✅ DO — read at most the limit, and refuse the file instead of parsing a cut-off copy
pub fn load(path: &Path) -> Result<Config, Box<dyn std::error::Error>> {
    const MAX_SIZE: u64 = 64 * 1024;
    let mut text = String::new();
    std::fs::File::open(path)?.take(MAX_SIZE + 1).read_to_string(&mut text)?;
    if u64::try_from(text.len())? > MAX_SIZE {
        return Err("configuration file is larger than 64 KiB".into());
    }
    Ok(toml::from_str(&text)?)
}
```

---

## 9. CRYPTOGRAPHY & RANDOMNESS (CWE-208, CWE-295, CWE-327, CWE-338)

- **NEVER** implement cryptographic algorithms or protocols yourself (`security.md` Section 3.5). Use
  maintained libraries — `rustls` for TLS, `ring` or `aws-lc-rs` for primitives, or the RustCrypto
  crates — with the algorithms and key lengths of `cryptography-security.md`. Prefer high-level APIs
  (authenticated encryption, signature verification) over building blocks.
- **ALWAYS** take keys, tokens, nonces and salts from the operating system's generator:
  `getrandom::fill` or `rand::rngs::SysRng`. `rand::rng()` is a cryptographically secure generator
  seeded from the system and suitable for other random values; according to its documentation it is
  not reseeded after `fork()` or when a virtual machine snapshot is restored.
- **NEVER** use `SmallRng`, a seeded `StdRng` or a seed from the clock for security-relevant values:
  the same seed gives the same "random" value (tested).
- rand 0.10 no longer has `thread_rng()` or `OsRng` (compile errors, tested) — use `rand::rng()` and
  `SysRng`. AI assistants still suggest the old names (Section 12).
- **ALWAYS** compare secrets such as MACs and tokens in constant time (`subtle::ConstantTimeEq`):
  `==` on byte slices stops at the first difference and reveals its position through timing.
- **ALWAYS** clear key material from memory after use (`zeroize`; `secrecy` does it for its types).
- TLS: **NEVER** disable certificate validation — `danger_accept_invalid_certs(true)` or
  `tls_danger_accept_invalid_certs(true)` in reqwest, or a rustls `ServerCertVerifier` that accepts
  every certificate. For an internal CA, add its certificate as a trusted root of the client instead.

```rust
// ✅ DO — keys and tokens straight from the operating system's generator
let mut token = [0u8; 32];
getrandom::fill(&mut token)?;

// ✅ DO — rand::rng() (a CSPRNG seeded by the system) for everything else that is random
items.shuffle(&mut rand::rng());

// ❌ DON'T — SmallRng is fast but predictable; a seed from the clock is guessable
let mut rng = rand::rngs::SmallRng::seed_from_u64(seed);
```

---

## 10. DEPENDENCIES & SUPPLY CHAIN (CWE-829, CWE-1357)

The general rules are in `dependency-security.md`; this section adds what is specific to Cargo.

- **ALWAYS** commit `Cargo.lock` and build with `--locked` in CI: Cargo then fails when the lock file
  does not match `Cargo.toml`, instead of resolving new versions by itself (tested).
- **ALWAYS** set a release cooldown in `.cargo/config.toml` (Cargo 1.100 or later). It covers
  transitive dependencies, keeps the versions already in `Cargo.lock`, and applies when `cargo update`
  runs — which can move a version back (tested). The environment variable
  `CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE` overrides the file.
- The cooldown also holds back security fixes: `cargo update` stays on a vulnerable version without a
  warning as long as the fix is younger than the cooldown — only the advisory scan reports it. Take
  the fix in on purpose, for this one crate, under the conditions of `dependency-security.md`
  Section 4.2; the lock file keeps it afterwards (tested with RUSTSEC-2026-0650 in serde_json).
- Build scripts (`build.rs`) and procedural macros of every dependency run with your permissions at
  build time — also during `cargo check`, `cargo test` and in editor integrations that check the code
  (tested with `cargo check`). Review new dependencies that have them, and build unfamiliar projects
  — or open them in such an editor — only in a disposable container or virtual machine. `cargo tree`,
  `cargo metadata`, cargo-audit and cargo-deny run no build scripts (tested).
- **ALWAYS** scan for advisories in CI — on every pull request and on a schedule, because new
  advisories appear for unchanged code: `cargo audit` (RustSec database) or `cargo deny check
  advisories` (tested). Both only warn about yanked versions by default; a yank often means a broken
  or compromised release — use `cargo audit --deny yanked` or `yanked = "deny"` (tested).
- **ALWAYS** configure cargo-deny explicitly (example). The template from `cargo deny init` only warns
  about unknown registries and git sources. When `deny.toml` is missing — also when the file named with
  `--config` is missing — cargo-deny falls back to built-in defaults with only a log line, and unknown
  git sources pass (tested): let CI fail when the file is missing (example: `dependency-security.md`
  Section 3.2). The license check covers your own crates too, so give them a `license` field.
- `cargo vet` records who reviewed which crate version. `cargo vet init` exempts all current
  dependencies, so it checks only what is added later — one new direct dependency brought 13
  unreviewed crates in the test. Review them, or import the audits of organisations you trust.
- Release binaries: build them with `cargo auditable`, which embeds the dependency list, so that
  `cargo audit bin` can still scan a shipped binary when a new advisory appears — without it,
  `cargo audit bin` finds no dependency information (tested). SBOM: `dependency-security.md`
  Section 4.
- Before adding a crate, check it as described in `ai-agent-security.md` Section 7: `cargo info
  <crate>` shows repository, license and the latest version (tested); compare publisher, age and
  downloads on crates.io.
- Publishing your own crates: publish from CI with crates.io Trusted Publishing — a short-lived token
  through OIDC, on GitHub Actions with `rust-lang/crates-io-auth-action` — instead of a stored API
  token. Where a token is unavoidable, limit it to the crate and to publishing, with an expiry date.

```toml
# ✅ DO — .cargo/config.toml: cooldown for direct and transitive dependencies (Rust 1.100+)
[registry]
global-min-publish-age = "30 days"
```

```bash
# ✅ DO — a fix younger than the cooldown (here RUSTSEC-2026-0650): this one crate, on purpose
CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update -p serde_json --precise 1.0.157
```

```toml
# ✅ DO — deny.toml (cargo-deny): unlisted licenses and sources, wildcards and yanked versions fail
[advisories]
yanked = "deny"                          # the default only warns

[licenses]
allow = ["MIT", "Apache-2.0", "Unicode-3.0"]   # the licenses your project accepts

[bans]
wildcards = "deny"                       # "*" and git dependencies without a version

[sources]
unknown-registry = "deny"                # the generated template only warns
unknown-git = "deny"
allow-registry = ["https://github.com/rust-lang/crates.io-index"]
allow-git = []                           # add each reviewed repository
```

---

## 11. WEB SERVICES & EMBEDDED CODE

- Web services: request body limits, timeouts and rate limits as in `api-security.md`. A panic that a
  request can trigger is a denial-of-service bug (Section 3).
- **NEVER** block an async executor with blocking I/O or long computations — a few such calls stall
  every request on that executor. Move them to a thread pool for blocking work (e.g.,
  `tokio::task::spawn_blocking`).
- Embedded code (`no_std`): define the panic behaviour deliberately — the `#[panic_handler]` brings
  the device into a safe state (reset, or halt with outputs off) instead of continuing. Keep
  `overflow-checks` on where the timing allows. Secure boot and signed updates:
  `os-image-security.md`.

---

## 12. AI-ASSISTED CODE — RUST SPECIFIC

- AI often adds `unsafe`, raw pointers or `transmute` to make borrow-checker errors go away —
  **always** reject this and restructure the code (Section 2).
- AI uses `unwrap()` and `expect()` everywhere — **always** replace them with `?` and an error type
  (Section 3).
- AI converts numbers with `as` — **always** replace it with `try_from` (Section 4).
- AI builds commands with `format!` and `sh -c` — **always** use `Command` with `.arg()` (Section 5).
- AI suggests APIs that no longer exist (`rand::thread_rng`, `OsRng`) or outdated crate versions —
  **always** check against the documentation of the version in `Cargo.lock`.
- AI disables certificate validation to "fix" TLS errors — **never** accept it (Section 9).
- AI invents crate names or confuses similar ones — **always** check every crate before adding it
  (Section 10, `ai-agent-security.md` Section 7).
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 13. ABSOLUTE DON'TS — RUST

| ❌ Never Use | Reason |
| --- | --- |
| `unsafe`, raw pointers or `transmute` to get around the borrow checker | Undefined behaviour, memory corruption (CWE-119) |
| Unsafe blocks without a `// SAFETY:` comment | Soundness cannot be reviewed |
| `unwrap()` / `expect()` / `v[i]` on values from input | Panic — denial of service (CWE-248) |
| Unchecked arithmetic on input in release builds without `overflow-checks` | Silent wrap-around (CWE-190) |
| `as` casts on values from input | Silent truncation (CWE-197) |
| `sh -c` / `cmd /C` with a formatted command string | Command injection (CWE-78) |
| Input as an argument without `--` before it | Argument injection (CWE-88) |
| Input passed to `.bat` / `.cmd` files | `cmd.exe` argument parsing (CVE-2024-24576) |
| `Path::join` with input without `canonicalize()` and `starts_with()` | Path traversal (CWE-22) |
| `fs::write` for secrets; fixed names for temporary files | Readable by others, symlink attacks (CWE-377, CWE-59) |
| Secrets as command-line arguments | Visible to every local user (CWE-214) |
| `#[derive(Debug)]` on structs with plain `String` secrets | Secrets in logs and panic messages (CWE-532) |
| Untrusted text printed with its control characters | Terminal escape injection (CWE-150) |
| Configuration structs without `deny_unknown_fields` | Misspelt settings silently ignored |
| Parsing input without a size limit; `disable_recursion_limit()` | Memory or stack exhaustion (CWE-400, CWE-674) |
| `SmallRng`, seeded generators or clock seeds for tokens | Predictable values (CWE-338) |
| `==` on MACs or tokens | Timing side channel (CWE-208) |
| `danger_accept_invalid_certs(true)` / accept-all `ServerCertVerifier` | No server authentication (CWE-295) |
| Builds without `Cargo.lock` and `--locked` | Unreviewed dependency versions |
| A cooldown without an advisory scan | Known vulnerabilities kept without a warning |
| Unverified AI-suggested crates | Slopsquatting / typosquatting |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25*
