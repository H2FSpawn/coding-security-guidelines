# Cryptography Rules (Algorithms, Key Lengths, Post-Quantum Migration)

Aligned with: BSI TR-02102 · NIST FIPS 203/204/205 · IEC 62443-4-2 · CRA · OWASP Top 10

---

> This file is loaded by `security.md` when code encrypts, signs, hashes, derives keys, configures
> TLS, chooses key lengths, or plans the migration to post-quantum cryptography.
> It is the **single reference** for algorithms and key lengths — language files point here.
> Key storage, rotation and secrets managers: `secrets-security.md`. Password hashing details:
> `auth-security.md`. TLS server configuration: `network-security.md`.
> Aligned with BSI TR-02102 (parts 1 and 2) as of the review date; check the current TR versions
> once a year — key lengths and algorithm lists change. Last reviewed: 2026-11-28

---

## 1. GENERAL RULES

- **NEVER** implement cryptographic algorithms, modes or protocols yourself.
- **ALWAYS** prefer complete protocols (TLS 1.3, SSH, signed and encrypted formats from maintained
  libraries) over composing primitives in application code.
- **ALWAYS** use authenticated encryption (AEAD) — never encryption without integrity protection.
- **ALWAYS** build **crypto agility** in: algorithm identifiers and versions stored with every
  ciphertext, signature and hash; algorithms configured centrally, not hard-coded in many places.
- **ALWAYS** keep a cryptography inventory (CBOM): which algorithms, key lengths and libraries are used
  where, and which data they protect for how long. It is the starting point of every migration.
- Where a regulatory context requires BSI TR-02102 conformity, use only the algorithms marked as
  BSI-listed below.

---

## 2. APPROVED ALGORITHMS & MINIMUM KEY LENGTHS

| Purpose | Use | Minimum | Never |
| --- | --- | --- | --- |
| Symmetric encryption | AES-GCM, AES-CCM | AES-128; **AES-256** for data that must stay confidential beyond ~2030 | DES, 3DES, RC4, Blowfish, ECB, CBC without MAC |
| Symmetric encryption (non-BSI) | ChaCha20-Poly1305 | 256-bit key | — (sound, but not in the BSI TR-02102 list) |
| Hashing | SHA-256, SHA-384, SHA-512, SHA3-256 and up | SHA-256 | MD5, SHA-1 |
| Message authentication | HMAC-SHA-256 or stronger, KMAC | 128-bit key | Plain hash of key + message |
| Password hashing | Argon2id | see `auth-security.md` | Fast hashes, unsalted hashes |
| Key derivation (high-entropy input) | HKDF-SHA-256 or stronger | — | Truncated hashes, home-made KDFs |
| Signatures (classical) | RSA-PSS, ECDSA, EdDSA (Ed25519) | RSA **3000 bit** (use 3072); EC **250 bit** (P-256, brainpoolP256r1) | RSA < 3000 bit, DSA, PKCS#1 v1.5 for new designs |
| Key agreement (classical) | ECDH (P-256/P-384), X25519, DH | EC 250 bit; finite-field DH **3000 bit** | Static RSA key transport, DH < 3000 bit |
| Public-key encryption | RSA-OAEP | RSA 3000 bit | RSA PKCS#1 v1.5 encryption (padding oracles) |
| Post-quantum key establishment | ML-KEM-768 / ML-KEM-1024 (FIPS 203), **hybrid** with ECDH | ML-KEM-768 | ML-KEM-512 for long-term confidentiality |
| Post-quantum signatures | ML-DSA-65 / ML-DSA-87 (FIPS 204), SLH-DSA (FIPS 205); XMSS / LMS for firmware | ML-DSA-65 | Stateful hash-based signatures without reliable state management |
| TLS | TLS 1.3; TLS 1.2 only with ECDHE + AEAD | TLS 1.2 | SSL, TLS 1.0, TLS 1.1, static RSA key exchange |

- RSA below 3000 bits is no longer covered by BSI TR-02102 — RSA-2048 keys and certificates must be
  replaced at their next rotation.
- Ed25519 and X25519 are widely deployed and sound; check whether your compliance context accepts them
  or requires BSI-listed curves.
- BSI additionally lists FrodoKEM and Classic McEliece as conservative post-quantum alternatives.

---

## 3. CORRECT USE OF PRIMITIVES

- **ALWAYS** use a unique nonce per key for AES-GCM: 96-bit random nonces are fine for up to 2³²
  messages per key — beyond that, use counters or rotate the key. A repeated nonce breaks
  confidentiality **and** integrity.
- **ALWAYS** bind context with associated data (record ID, purpose, key version) so ciphertexts cannot
  be moved between records.
- **ALWAYS** use RSA-PSS for signatures and RSA-OAEP for encryption.
- **ALWAYS** compare MACs, tokens and signatures in constant time.
- **ALWAYS** draw keys, nonces, salts and tokens from the operating system's CSPRNG (`secrets`,
  `crypto.randomBytes`, `RandomNumberGenerator`, `random_bytes`).
- **NEVER** derive keys from passwords with a plain hash — use Argon2id (or PBKDF2 where FIPS is required).
- **NEVER** reuse one key for different purposes (encryption and signing, two applications).

```python
# ✅ DO — AES-256-GCM with associated data and a key version (PyCA cryptography)
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_VERSION = b"v3"  # stored with the ciphertext — enables rotation and algorithm migration


def encrypt_field(key: bytes, plaintext: bytes, record_id: str) -> bytes:
    nonce = os.urandom(12)
    aad = KEY_VERSION + b"|customer.iban|" + record_id.encode()  # binds ciphertext to its record
    return KEY_VERSION + nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt_field(keys: dict[bytes, bytes], blob: bytes, record_id: str) -> bytes:
    version, nonce, ciphertext = blob[:2], blob[2:14], blob[14:]
    aad = version + b"|customer.iban|" + record_id.encode()
    return AESGCM(keys[version]).decrypt(nonce, ciphertext, aad)  # raises InvalidTag on tampering
```

```python
# ❌ DON'T — static IV, no integrity, no version
cipher = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16))
```

---

## 4. POST-QUANTUM MIGRATION

Data encrypted today can be recorded now and decrypted once a sufficiently large quantum computer
exists ("harvest now, decrypt later"). Signatures are only at risk from that point on.

- **ALWAYS** start with the inventory (Section 1) and rank by **how long data must stay confidential**.
- **ALWAYS** migrate **key establishment** first — TLS and other key exchanges protecting long-lived data.
- **ALWAYS** use post-quantum algorithms in **hybrid** mode during the transition (classical ECDH +
  ML-KEM), as recommended by BSI: the result stays secure as long as one of the two holds.
- **ALWAYS** prefer protocol support (TLS 1.3 hybrid groups such as `X25519MLKEM768`) over
  application-level constructions.
- The EU's coordinated roadmap (2025) asks to begin the transition by the end of 2026 and to complete
  it for high-risk use cases by the end of 2030.

```bash
# ✅ DO — check whether a server negotiates hybrid post-quantum key exchange (OpenSSL 3.5+)
openssl s_client -connect example.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>/dev/null \
  | grep -E "Negotiated TLS1.3 group"
# expected: Negotiated TLS1.3 group: X25519MLKEM768
```

```nginx
# ✅ DO — nginx built against OpenSSL 3.5+: hybrid group first, classical fallback for old clients
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

```python
# ✅ DO — application-level hybrid key establishment (only where no protocol fits)
# X25519 + ML-KEM-768; both shared secrets and the transcript go into HKDF.
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

RAW = serialization.Encoding.Raw, serialization.PublicFormat.Raw


def combine(ss_pq: bytes, ss_ec: bytes, transcript: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"app-hybrid-kem-v1|" + transcript).derive(ss_pq + ss_ec)


def sender(recipient_ec: x25519.X25519PublicKey, recipient_pq: mlkem.MLKEM768PublicKey):
    eph = x25519.X25519PrivateKey.generate()
    ss_pq, ct_pq = recipient_pq.encapsulate()            # returns (shared secret, ciphertext)
    ss_ec = eph.exchange(recipient_ec)
    eph_pub = eph.public_key().public_bytes(*RAW)
    key = combine(ss_pq, ss_ec, ct_pq + eph_pub + recipient_ec.public_bytes(*RAW))
    return key, ct_pq, eph_pub                           # send ct_pq and eph_pub to the recipient


def recipient(ec_key: x25519.X25519PrivateKey, pq_key: mlkem.MLKEM768PrivateKey,
              ct_pq: bytes, eph_pub: bytes) -> bytes:
    ss_pq = pq_key.decapsulate(ct_pq)
    ss_ec = ec_key.exchange(x25519.X25519PublicKey.from_public_bytes(eph_pub))
    return combine(ss_pq, ss_ec, ct_pq + eph_pub + ec_key.public_key().public_bytes(*RAW))
```

---

## 5. AI-ASSISTED CODE — CRYPTOGRAPHY SPECIFIC

- AI models still suggest RSA-2048, AES-CBC without MAC, static IVs, MD5/SHA-1 and `random` for
  tokens — check every cryptographic call against Section 2.
- AI models invent APIs for new algorithms (post-quantum modules change quickly) — verify names and
  return values against the library documentation and with a test.
- **NEVER** accept AI-written cryptographic constructions (custom combiners, padding, protocols) without
  review by someone who knows cryptography.

---

## 6. ABSOLUTE DON'TS — CRYPTOGRAPHY

| ❌ Never | Reason |
| --- | --- |
| Self-implemented algorithms, modes or protocols | Subtle, exploitable flaws |
| RSA below 3000 bits for new keys | Below BSI TR-02102 minimum |
| MD5, SHA-1, DES, 3DES, RC4 | Broken or deprecated |
| ECB, or CBC/CTR without authentication | Pattern leakage, malleability |
| Reused AES-GCM nonce under the same key | Breaks confidentiality and integrity |
| RSA PKCS#1 v1.5 encryption | Padding oracle attacks |
| Ciphertexts without algorithm / key version | No rotation or migration possible |
| Post-quantum algorithms alone during transition | No fallback if the new scheme fails |
| `random` / `Math.random` for keys, nonces or tokens | Predictable values |

---

*Maintained by: H2FSpawn*
*Aligned with: BSI TR-02102 · NIST FIPS 203/204/205 · IEC 62443-4-2 · CRA · OWASP Top 10*
