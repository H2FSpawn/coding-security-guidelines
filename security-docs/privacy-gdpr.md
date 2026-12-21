# Privacy & GDPR Rules for Developers

Aligned with: GDPR · TDDDG (German implementation of the ePrivacy rules) · IEC 62443-4-1

---

> This file is loaded by `security.md` when code collects, stores, displays, exports or deletes
> personal data, sets cookies or uses browser storage, embeds third-party content, adds analytics,
> or sends personal data to external services.
> Global security rules always apply — see `security.md`. Logging of personal data:
> `logging-security.md`.
> These rules translate data protection principles into engineering practice. They are **not legal
> advice** and do not replace the data protection officer, a lawyer, or a data protection impact
> assessment. Last reviewed: 2026-12-21

---

## 1. GENERAL RULES

- **Personal data** is any information relating to an identifiable person — including IP addresses,
  device and cookie IDs, wallet addresses, location, and pseudonymous IDs that can be linked back.
- **ALWAYS** apply the GDPR principles in code (Art. 5): lawful and transparent, a defined purpose,
  only the data the purpose needs, accurate, kept no longer than needed, secured.
- **ALWAYS** build privacy in by design and choose the most privacy-friendly setting **by default**
  (Art. 25): opt-in instead of opt-out, private instead of public, short retention instead of long.
- **ALWAYS** know the legal basis for every processing purpose (Art. 6) before writing the code — and
  document it next to the data model.
- **NEVER** use production personal data in development, tests, demos or AI tools — use synthetic or
  anonymized data.

---

## 2. DATA INVENTORY & MINIMISATION

- **ALWAYS** keep a data map: which personal fields exist, why, legal basis, retention period, who
  receives them. This feeds the record of processing activities (Art. 30).
- **ALWAYS** ask for each new field: is it needed for the stated purpose? Optional data stays optional.
- **ALWAYS** mark special categories (health, religion, biometrics, sexual orientation, etc. — Art. 9)
  and avoid them unless the purpose strictly requires them.
- **ALWAYS** prefer aggregated or pseudonymised data for statistics and analytics.
- **NEVER** pseudonymise with a plain hash: e-mail addresses, phone numbers and IPs can be recovered by
  hashing candidate values. Use a keyed hash (HMAC) with a secret key stored separately.
- When a monitoring or management agent must collect **less** on some devices (e.g., no login events
  or process lists on private devices), do not rely on the centrally distributed configuration alone:
  it can often only add settings, not remove sources that the agent's local default configuration
  already collects. **ALWAYS** restrict the local configuration at installation as well, keep the
  central setting as a second layer, and verify on the server side what actually arrives from such a
  device (`logging-security.md` Section 5).

```python
# ✅ DO — data map next to the model (documented purpose, basis, retention)
class Customer(Base):
    """Personal data:
    - email:      contract communication | Art. 6(1)(b) | until 30 days after contract end
    - newsletter: marketing (opt-in)     | Art. 6(1)(a) | until consent is withdrawn
    """
```

```python
# ✅ DO — keyed pseudonym for analytics: stable per person, not reversible without the key
import hashlib
import hmac


def pseudonym(value: str, key: bytes) -> str:
    """HMAC-SHA-256 of a normalized identifier; the key lives in the secrets manager, not with the data."""
    return hmac.new(key, value.strip().lower().encode(), hashlib.sha256).hexdigest()


# ✅ DO — truncate IP addresses before storing them for statistics
import ipaddress


def truncate_ip(address: str) -> str:
    """Keep the network part only: IPv4 /24, IPv6 /48."""
    ip = ipaddress.ip_address(address)
    prefix = 24 if ip.version == 4 else 48
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False).network_address)
```

```python
# ❌ DON'T — plain hash is not anonymisation: every known e-mail address can be hashed and matched
user_ref = hashlib.sha256(email.encode()).hexdigest()
```

---

## 3. COOKIES, BROWSER STORAGE & TRACKING (TDDDG § 25)

Storing or reading information on the user's device — cookies, `localStorage`, `sessionStorage`,
IndexedDB, fingerprinting, tracking pixels — requires **prior consent**, unless it is strictly
necessary for a service the user explicitly requested (e.g., session cookie, shopping cart,
the consent choice itself).

- **NEVER** load analytics, advertising, social media or other non-essential scripts, pixels or
  cookies **before** consent — not even "anonymous" ones.
- **ALWAYS** make rejecting as easy as accepting (same level, same effort); no pre-ticked boxes.
- **ALWAYS** let users withdraw consent as easily as they gave it, at any time (Art. 7(3)).
- **ALWAYS** store proof of consent (what, when, which version of the text) — without storing more
  personal data than needed for that proof (Art. 7(1)).
- **ALWAYS** self-host fonts, icons and scripts where possible — loading them from a third-party CDN
  transmits the visitor's IP address to that provider.
- **ALWAYS** use two-click embeds for videos, maps and social media: load the third-party content only
  after the user clicks.

```javascript
// ✅ DO — load analytics only after explicit consent, and never before
const CONSENT_KEY = "consent.analytics.v2"; // storing the choice itself is strictly necessary

function hasAnalyticsConsent() {
  return localStorage.getItem(CONSENT_KEY) === "granted";
}

function loadAnalytics() {
  if (!hasAnalyticsConsent() || document.getElementById("analytics")) return;
  const script = document.createElement("script");
  script.id = "analytics";
  script.src = "/vendor/analytics.js"; // self-hosted
  document.head.append(script);
}

function setAnalyticsConsent(granted) {
  localStorage.setItem(CONSENT_KEY, granted ? "granted" : "denied");
  if (granted) loadAnalytics();
  else {
    // Removing the tag does not stop code that already ran: also call the tool's opt-out /
    // disable function, delete its cookies and storage, or reload the page.
    document.getElementById("analytics")?.remove();
  }
}

loadAnalytics(); // no-op until the user has opted in
```

```html
<!-- ❌ DON'T — tracker and third-party font load before any consent -->
<script src="https://analytics.example.net/tag.js"></script>
<link rel="stylesheet" href="https://fonts.example-cdn.net/css?family=Inter">
```

---

## 4. THIRD PARTIES, PROCESSORS & TRANSFERS

- **ALWAYS** list every external service that receives personal data — hosting, e-mail, payment,
  error tracking, analytics, CDN, AI APIs — with its purpose and the data it receives.
- **ALWAYS** have a data processing agreement (Art. 28) with processors before sending data.
- **ALWAYS** check transfers outside the EU/EEA (Chapter V): adequacy decision or other safeguards;
  for the USA, whether the recipient is certified under the current EU–US framework.
- **ALWAYS** strip or pseudonymise personal data before sending it to error tracking, logs or AI services.
- **ALWAYS** prefer EU-hosted services and self-hosting where the risk is high or the benefit small.

---

## 5. RETENTION & DELETION

- **ALWAYS** define a retention period per data category and **enforce it with code** (scheduled
  deletion jobs) — not only in a policy document.
- **ALWAYS** delete or anonymise derived data, files and caches together with the source record.
- **ALWAYS** let backups expire on a defined schedule; document that deleted data disappears from
  backups when they rotate out.
- Where commercial or tax law requires longer retention (e.g., invoices), **restrict** processing
  (Art. 18) — keep only what the law requires, separated from active data — instead of keeping the
  full account.

```python
# ✅ DO — scheduled deletion job enforcing documented retention
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete

RETENTION = {
    ContactRequest: timedelta(days=180),
    LoginEvent: timedelta(days=90),
}


async def purge_expired(session) -> dict[str, int]:
    """Delete rows older than their retention period; returns counts only (no personal data)."""
    now = datetime.now(UTC)
    deleted = {}
    for model, keep in RETENTION.items():
        result = await session.execute(delete(model).where(model.created_at < now - keep))
        deleted[model.__name__] = result.rowcount
    await session.commit()
    return deleted
```

---

## 6. DATA SUBJECT RIGHTS AS FEATURES

Rights are only real if the system can fulfil them — build them as features, not as manual work.

| Right | Implementation |
| --- | --- |
| Access (Art. 15) | Export of all data about the person, including derived data, logs linked to the account, recipients |
| Rectification (Art. 16) | Users can correct their data; corrections propagate to copies |
| Erasure (Art. 17) | Account deletion that cascades to related data, files and third parties; documented exceptions |
| Restriction (Art. 18) | Flag that blocks processing except storage |
| Portability (Art. 20) | Machine-readable export (JSON or CSV) of data the person provided |
| Objection (Art. 21) | Switch off processing based on legitimate interest, e.g., profiling or direct marketing |

- **ALWAYS** answer requests within one month (Art. 12(3)) — design the export and deletion paths so
  this is possible without manual database work.
- **ALWAYS** verify the requester's identity before disclosing data — an access request from an
  impostor is a data breach.
- **NEVER** require more personal data for verification than the account already holds.

---

## 7. SECURITY OF PROCESSING & BREACHES

- **ALWAYS** encrypt personal data in transit (TLS) and at rest where the platform allows; restrict
  access by role; log access to sensitive records (Art. 32).
- **ALWAYS** be able to detect a breach: which data, how many people, since when.
- **ALWAYS** prepare the notification path: the supervisory authority must be notified within
  72 hours of becoming aware of a breach (Art. 33), affected people without undue delay when the
  risk is high (Art. 34).
- **ALWAYS** run a data protection impact assessment (Art. 35) before building high-risk processing —
  large-scale tracking or profiling, special categories, systematic monitoring.

---

## 8. FORMS, ACCOUNTS & COMMUNICATION

- **ALWAYS** mark which form fields are required and why; everything else optional.
- **ALWAYS** use double opt-in for newsletters and store the confirmation as proof.
- **NEVER** reveal whether an e-mail address has an account (registration, login, password reset) —
  it discloses that the person uses the service.
- **ALWAYS** check age requirements where services are offered to children (Art. 8).
- **ALWAYS** show the privacy notice where data is collected, written for the actual processing.

---

## 9. AI-ASSISTED CODE — PRIVACY SPECIFIC

- AI suggestions often add analytics, tracking pixels, third-party fonts or CDN scripts by default —
  remove them or put them behind consent.
- AI often logs full request objects, user records or e-mail addresses — check every log statement
  (`logging-security.md`).
- **NEVER** paste real customer data, database dumps or support tickets into AI tools.

---

## 10. ABSOLUTE DON'TS — PRIVACY

| ❌ Never | Reason |
| --- | --- |
| Non-essential cookies, storage or trackers before consent | TDDDG § 25 / GDPR violation |
| Reject option harder to reach than accept | Consent not freely given |
| Third-party fonts, scripts or embeds loaded without need or consent | IP address transmitted to third parties |
| Plain hashes as "anonymisation" | Reversible by matching candidate values |
| Production personal data in dev, test or AI tools | Unlawful purpose change, leakage |
| Retention only in a policy, not in code | Data kept indefinitely |
| Deletion that misses files, caches or derived data | Erasure not fulfilled |
| Data export without identity verification | Data breach via impostor request |
| Revealing whether an e-mail address is registered | Discloses use of the service |
| Personal data sent to processors without an agreement | Art. 28 violation |

---

*Maintained by: H2FSpawn*
*Aligned with: GDPR · TDDDG · IEC 62443-4-1*
