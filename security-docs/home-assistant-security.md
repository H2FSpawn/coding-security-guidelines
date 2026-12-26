# Home Assistant & Home Automation Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · GDPR

---

> This file is loaded by `security.md` when Home Assistant configuration (`configuration.yaml`,
> automations, scripts, dashboards, `secrets.yaml`), add-ons, HACS or custom integrations, MQTT,
> or other home automation and IoT setups are in scope.
> Global security rules always apply — see `security.md`. YAML rules: `yaml-security.md`;
> custom integration code: `python-security.md`.
> Configuration keys were checked against the Home Assistant source code; re-check them after
> major releases. Last reviewed: 2026-12-21

---

## 1. GENERAL RULES

- A home automation hub controls **physical things** — locks, heating, alarms, cameras — and knows
  who is at home. Treat it as a security-critical system, not as a gadget.
- **NEVER** expose the Home Assistant port (8123) directly to the internet — use a VPN or an
  authenticated tunnel / reverse proxy (Section 3).
- **ALWAYS** enable multi-factor authentication for every account with access from outside the home.
- **ALWAYS** keep secrets out of configuration files that are shared, synced or committed (Section 2).
- **ALWAYS** treat custom integrations, add-ons and HACS repositories as third-party code with full
  access to the system (Section 7).
- **ALWAYS** treat data from webhooks, MQTT, cloud APIs and devices as untrusted input (Sections 5–6).

---

## 2. SECRETS & TOKENS

- **ALWAYS** reference credentials with `!secret` and keep the values in `secrets.yaml`.
- **NEVER** commit `secrets.yaml`, `.storage/`, backups or local device keys (keys for local control of cloud devices) to Git —
  add them to `.gitignore` before the first commit.
- **ALWAYS** treat long-lived access tokens as full credentials of the user that created them:
  create them on a **dedicated non-admin user** per consumer (wall display, script, external service).
- **NEVER** put tokens into URLs, dashboard cards, automation text or chat messages.
- **ALWAYS** revoke tokens that are no longer used, and immediately when a device holding one is lost.
- **ALWAYS** rotate device-level keys and cloud credentials after they were exposed.
- **NEVER** connect an integration to a device or service (e.g., network equipment, storage, a
  cloud account) with its administrator account. Create a dedicated account per integration with
  only the rights it needs, restricted to the Home Assistant host's address where the device allows
  it. Credentials
  entered in an integration are stored in `.storage/` and in every backup — treat a backup as
  containing them. After switching, rotate the administrator password.
- **ALWAYS** check which account each integration actually uses (active sessions or login log on the
  device), not which account was meant to be used.

```yaml
# ✅ DO — configuration.yaml references secrets
rest_command:
  notify_backend:
    url: https://backend.home.example/api/notify
    method: post
    headers:
      authorization: !secret backend_auth_header   # "Bearer …" kept in secrets.yaml
    payload: '{"message": "{{ message }}"}'
```

```gitignore
# ✅ DO — .gitignore for a versioned Home Assistant configuration
secrets.yaml
.storage/
backups/
*.db
*.db-*
*.log
.cloud/
```

```yaml
# ❌ DON'T — secret value in a committed file
rest_command:
  notify_backend:
    url: https://backend.home.example/api/notify
    headers:
      authorization: "Bearer eyJhbGciOiJIUzI1NiJ9.hardcoded"
```

---

## 3. REMOTE ACCESS & REVERSE PROXY

- **ALWAYS** reach Home Assistant from outside through a VPN (e.g., WireGuard) or an authenticated
  tunnel / reverse proxy with TLS — never by forwarding port 8123.
- Behind a reverse proxy, **ALWAYS** list only the proxy's exact addresses in `trusted_proxies` — a
  broad range lets anyone in it spoof `X-Forwarded-For` and bypass IP bans.
- **ALWAYS** treat a vendor cloud remote-access service (a relay or tunnel to the login page) like a
  forwarded port: the login page is reachable from the internet, and its hostname can be found in
  public certificate transparency logs. Require MFA, IP bans and an alert on failed logins.
- Before adding `trusted_proxies` for a tunnel or relay, **ALWAYS** check in the log of a failed login
  whether the real client address already arrives. If it does, configure no proxy at all.
- **ALWAYS** enable `ip_ban_enabled` with a low `login_attempts_threshold`. IP bans are on by default,
  but without a threshold no address is ever banned.
- Recent versions manage these HTTP settings in the UI (**Settings → System → Network**); after the
  migration an `http:` block in `configuration.yaml` is ignored. **ALWAYS** verify the effective setting
  where the system actually reads it, not only in the file you edited.
- **ALWAYS** keep the IoT network separate: devices in their own VLAN without internet access where
  possible; Home Assistant reaches into it, devices do not reach out. Before blocking internet access,
  give the segment a local time source and resolver, and check client isolation against device pairs
  that talk locally (`network-security.md` Sections 6.2 and 6.3).

```yaml
# ✅ DO — reverse proxy / tunnel in front, exact proxy address, IP bans
# (YAML form of older versions; newer versions: same values in the UI, see above)
http:
  use_x_forwarded_for: true
  trusted_proxies:
    - 10.0.0.5            # the reverse proxy or tunnel connector — exact address only
  ip_ban_enabled: true
  login_attempts_threshold: 5
```

```yaml
# ❌ DON'T — any host in a large range may set X-Forwarded-For
http:
  use_x_forwarded_for: true
  trusted_proxies:
    - 0.0.0.0/0
```

---

## 4. USERS, AUTHENTICATION & DASHBOARDS

- **ALWAYS** require multi-factor authentication for every user who logs in remotely. Home Assistant
  cannot enforce MFA: the TOTP module is available by default, but each user activates it in their own
  profile. Check every account with remote access; set "local access only" for those without MFA.
- **ALWAYS** alert on failed logins and IP bans outside Home Assistant (e.g., a push message) — a
  notification inside the UI is seen too late.
- **ALWAYS** give each person their own account; use **administrator** rights only for the people who
  maintain the system.
- **ALWAYS** set "local access only" for accounts that never need remote access (e.g., a wall panel).
- **ALWAYS** run wall panels and kiosk displays with a dedicated **non-admin** user and a restricted
  dashboard; a stolen panel must not unlock doors or change configuration.
- **NEVER** use the `trusted_networks` auth provider with `allow_bypass_login` for networks that guests
  or IoT devices can reach.
- **NEVER** put door locks, alarm panels or garage doors on dashboards that unauthenticated or shared
  devices can reach without a confirmation step or code.
- A dashboard can stop receiving updates while it stays connected and shows no error — it then
  displays outdated states of doors, lights or alarms. On permanently mounted panels that show
  security-relevant states, **ALWAYS** show a value that must change regularly (e.g., the time or a
  heartbeat sensor) so that staleness is visible, and restart the panel's browser when updates stop.
  **NEVER** rely on a wall panel alone to signal an alarm.
- When a security function is taken out of service (alarm panel, lock, access code), **ALWAYS** remove
  or adapt every automation, script, dashboard and group that refers to it. Otherwise they keep
  running into nothing and suggest a protection that no longer exists. **NEVER** leave old codes or
  PINs in the configuration as comments — they stay in backups and Git history
  (`secrets-security.md` Section 2).

```yaml
# ✅ DO — push message on failed logins and IP bans (Home Assistant creates the
# persistent notifications "http-login" and "ip-ban"; the automation reacts to them)
automation:
  - alias: "Failed login alert"
    mode: single
    max_exceeded: silent
    triggers:
      - trigger: persistent_notification
        notification_id: http-login
        update_type: [added, updated]
      - trigger: persistent_notification
        notification_id: ip-ban
        update_type: [added, updated]
    actions:
      - action: notify.mobile_app_admin_phone
        data:
          title: "Home Assistant: failed login"
          message: "{{ trigger.notification.message | truncate(200) }}"
      - delay: "00:10:00"   # at most one message per 10 minutes
```

---

## 5. WEBHOOKS & EXTERNAL TRIGGERS

A webhook ID is a **bearer secret**: whoever knows it can trigger the automation.

- **ALWAYS** generate webhook IDs randomly (long, unguessable) and store them like passwords.
- **ALWAYS** keep `local_only: true` (the default) unless the webhook must be reachable from the
  internet — and then restrict `allowed_methods` and validate the payload.
- **ALWAYS** validate webhook payloads in the automation (expected keys, types, value ranges) before
  acting on them.
- **NEVER** log webhook IDs or put them into dashboards, notifications or shared screenshots.

```yaml
# ✅ DO — local-only webhook with a random ID, payload validated before acting
automation:
  - alias: "Doorbell pressed"
    triggers:
      - trigger: webhook
        webhook_id: !secret doorbell_webhook_id
        local_only: true
        allowed_methods: [POST]
    conditions:
      - condition: template
        value_template: "{{ trigger.json is mapping and trigger.json.get('event') == 'ring' }}"
    actions:
      - action: notify.alerts
        data:
          message: "Doorbell"
```

---

## 6. TEMPLATES, SHELL COMMANDS & UNTRUSTED DATA

Webhook payloads, MQTT messages, cloud API responses and device names can be attacker-controlled.

- **NEVER** pass untrusted values into `shell_command`, `command_line` or `rest_command` without an
  allowlist. Without a template, `shell_command` runs through a **shell**; with a template it runs
  without a shell, but the rendered text is split with `shlex.split` — spaces or quotes in a value
  **inject additional arguments**.
- **ALWAYS** map untrusted input to a fixed set of values before it reaches a command.
- **ALWAYS** prefer a native integration or service over a shell command.
- **NEVER** render untrusted text into Markdown cards or notifications that support links or HTML
  without checking it — it can carry phishing links.

```yaml
# ✅ DO — untrusted input mapped to a fixed command; no free text reaches the shell
shell_command:
  backup_mode_full: /config/scripts/backup.sh --mode full
  backup_mode_quick: /config/scripts/backup.sh --mode quick

automation:
  - alias: "Backup on request"
    triggers:
      - trigger: webhook
        webhook_id: !secret backup_webhook_id
    conditions:
      - condition: template
        value_template: "{{ trigger.json.mode in ['full', 'quick'] }}"
    actions:
      - action: "shell_command.backup_mode_{{ trigger.json.mode }}"
```

```yaml
# ❌ DON'T — payload text becomes command arguments
shell_command:
  backup: "/config/scripts/backup.sh --mode {{ mode }}"
# mode = "quick --target /share/exposed" injects an extra argument
```

---

## 7. ADD-ONS, HACS & CUSTOM INTEGRATIONS (SUPPLY CHAIN)

Custom integrations run **inside the Home Assistant process** with access to every entity, token and
secret. Add-ons run as containers — some with host network or full hardware access.

- **ALWAYS** prefer core integrations; use HACS or custom repositories only when no core option exists.
- **ALWAYS** review a custom repository before installing: maintainer, activity, open security issues,
  what the code does on startup and which hosts it contacts.
- **ALWAYS** pin to a release, read release notes before updating, and remove what is no longer used.
- When a custom integration must be installed outside HACS (a manual transition release, a pinned
  version), the marketplace checks no longer apply. **ALWAYS** verify the downloaded archive before
  copying it into the configuration: checksum against the digest published with the release, the
  signing identity where a signature is provided (release workflow at the expected tag), and the
  content against the source at that tag. Install with a command that aborts on a checksum mismatch
  (`sha256sum -c`); general rules: `dependency-security.md` Section 4.
- In **own** custom integrations, **ALWAYS** register actions that change configuration or have
  security implications with `async_register_admin_service`, so that non-admin users (wall panels,
  shared accounts) cannot call them.
- The message of a `HomeAssistantError` raised in an action is logged at error level **and** returned
  to the calling client (frontend, app, API). **NEVER** put library exception text (`str(err)`), URLs,
  device or account IDs into it: raise your own message and log only the exception type
  (`logging-security.md` Section 3.1). A retry or clean-up path that must not stop on unexpected
  errors catches `Exception` as well — not only `HomeAssistantError` — and still logs only the type.
- **ALWAYS** check an add-on's security rating and permissions (host network, full access, privileged)
  and keep **protection mode** enabled unless an add-on documents why it needs it disabled.
- **ALWAYS** treat browser-based editors and terminals (code server, SSH/terminal add-ons) as full
  administrative access: strong authentication, not exposed outside the home network, stopped when not in use.
- Apply the dependency checklist (`ai-agent-security.md` Section 7) to repositories suggested by an AI.

---

## 8. MQTT & DEVICE COMMUNICATION

- **NEVER** run an MQTT broker with anonymous access.
- **ALWAYS** give each device or bridge its own credentials and restrict topics with ACLs.
- **ALWAYS** use TLS for MQTT traffic that leaves a trusted network segment.
- **NEVER** expose the broker (1883/8883) or bridge web interfaces (e.g., Zigbee2MQTT frontend) to the internet.
- **ALWAYS** prefer local control over cloud control where the device supports it; document which
  devices depend on which cloud and what happens when that cloud is unavailable.
- **ALWAYS** monitor the availability of security-relevant sensors (smoke, water, door, motion) and
  integrations, not only their events: a device that lost its connection or an integration whose
  authentication expired often keeps showing its last value. Alert when a device has not reported
  within its expected interval or an integration requires re-authentication.
- **ALWAYS** check the effective interval of monitoring automations: a `time_pattern` trigger with
  `minutes: "20"` fires once per hour at minute 20, not every 20 minutes (`minutes: "/20"`).
- For alarms that signal danger to life (smoke, gas, water), **ALWAYS** send notifications that
  override silent and focus modes (e.g., critical alerts of the mobile app) and name the triggering
  device and its area. Repeat them until a person acknowledges, with an upper limit, and tell all
  recipients who acknowledged. Notify each recipient in its own step that continues on error, so one
  failed target does not stop the others, and use an automation `mode` that does not drop a second
  alarm while the first is still running (`parallel` or `queued`, not `single`). Test the whole path
  on every receiving device, including the acknowledgement.
- Radio protocols with a duty-cycle limit (e.g., 868 MHz devices) drop or delay commands once the
  limit is reached. In automations that run during an alarm (escape lighting, sirens, unlocking),
  **ALWAYS** send a command only to devices not already in the target state and avoid short fixed
  re-send loops, so that repeated commands do not block the ones that matter. Monitor the duty-cycle
  level where the gateway reports it.
- After enabling authentication on a device, **ALWAYS** verify it with a request to a **protected**
  endpoint, once with and once without (or with wrong) credentials. Many devices answer info or status
  endpoints without authentication on purpose; a check against those reports protection that is not
  there. Before enabling it, list actions, scripts and webhooks on the device that call the device
  itself or other devices over HTTP — they can fail silently once authentication is on. Prefer
  built-in settings (e.g., auto-on after a delay) over self-calls via loopback.
- **ALWAYS** confirm commands that change a device configuration (schedules, setpoints, modes) by
  reading the state back: client libraries for cloud APIs do not always report a rejected command as
  an error, and the cloud may return the old state for some seconds after a write. Retry the read with
  increasing delays before treating the change as failed.
- When an automation changes a device configuration temporarily, **ALWAYS** record the intended change
  (persistently) **before** sending it, so that it is undone even if the confirmation fails or the
  system restarts, and alert when the undo does not succeed.
- When the automation undoes such a change, **ALWAYS** restore the **previous state**, not the
  device's default mode: a device may hold a temporary manual override (e.g., a setpoint that lasts
  until the next schedule switch point) that a mode reset discards. Record the value and its expiry
  together with the intended change.

```conf
# ✅ DO — Mosquitto: no anonymous access, password file, per-client ACLs
listener 1883
allow_anonymous false
password_file /mosquitto/config/passwords
acl_file /mosquitto/config/acl
```

---

## 9. BACKUPS & UPDATES

- **ALWAYS** encrypt backups — they contain `secrets.yaml`, tokens, device keys and location history.
- **ALWAYS** store the backup encryption key separately from the backups (e.g., in a password manager)
  and test a restore.
- **ALWAYS** keep Home Assistant, the operating system and add-ons updated; read breaking changes
  before updating and take a backup first.
- **ALWAYS** flash device and adapter firmware from a file verified against the publisher's release
  checksum or signature — not from download lists that the flashing tool resolves at runtime from a
  mutable branch. Back up the configuration first and record the old and new version.

---

## 10. PRIVACY (GDPR)

Home Assistant records presence, location, camera images, energy use and daily routines of every
person in the household — and of guests.

- **ALWAYS** limit what the recorder stores and for how long (`purge_keep_days`, `exclude`).
- **ALWAYS** exclude high-resolution location and presence history unless it serves a clear purpose.
- **ALWAYS** inform household members and guests about cameras, presence detection and what is stored.
- **NEVER** point cameras at public areas or neighbours' property.
- **ALWAYS** check where cloud integrations and voice assistants send data before enabling them.

```yaml
# ✅ DO — limited retention, location trackers excluded from history
recorder:
  purge_keep_days: 10
  exclude:
    domains:
      - device_tracker
    entity_globs:
      - sensor.*_geocoded_location
```

---

## 11. AI-ASSISTED CONFIGURATION & VOICE / LLM CONTROL

- AI models invent integration names, platforms and configuration keys — validate every change with
  the configuration check before restarting.
- **ALWAYS** expose only the entities an assistant needs; **NEVER** expose locks, alarm panels, garage
  doors or security cameras to a voice or LLM assistant without confirmation (excessive agency, OWASP LLM03:2026).
- **NEVER** paste `secrets.yaml`, tokens or backups into an AI tool.

---

## 12. ABSOLUTE DON'TS — HOME ASSISTANT

| ❌ Never | Reason |
| --- | --- |
| Port 8123 forwarded to the internet | Direct attack surface on the control system |
| `trusted_proxies` with broad ranges | `X-Forwarded-For` spoofing, IP-ban bypass |
| Remote accounts without MFA | Account takeover controls the house |
| `secrets.yaml`, `.storage/` or backups in Git | Credential and token exposure |
| Long-lived tokens on admin accounts for devices or scripts | Full system access on compromise |
| `trusted_networks` with `allow_bypass_login` on shared networks | Login bypass for guests and IoT devices |
| Untrusted payloads in `shell_command` arguments | Command or argument injection |
| Guessable or logged webhook IDs | Anyone can trigger the automation |
| Anonymous MQTT or broker exposed to the internet | Device takeover, data leakage |
| Unreviewed HACS repositories or custom integrations | Third-party code with full access |
| Unencrypted backups | Secrets and location history exposed |
| Integrations logged in with a device's administrator account | One leaked backup gives full control of the device |
| Danger-to-life alarms as ordinary push messages without acknowledgement | Alarm is silenced or missed |
| Locks and alarms exposed to voice / LLM assistants | Physical access via prompt or voice |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · GDPR*
