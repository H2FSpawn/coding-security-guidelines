# Operating System Image, Boot Chain & Update Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · IEC 62443-3-3 · CRA · UEFI Secure Boot

---

> This file is loaded by `security.md` when an operating system image, bootloader, Secure Boot
> configuration, firmware, disk encryption with a TPM, or an update mechanism is built or configured —
> for physical devices, embedded systems and virtual machines alike.
> Global security rules always apply — see `security.md`. Algorithms and key lengths:
> `cryptography-security.md`; key storage: `secrets-security.md`; build pipelines and containers:
> `infrastructure-security.md`.
> The `sbverify`, `sbsign`, `systemd-cryptenroll` (recovery key, slot wiping) and `cryptsetup reencrypt`
> examples were tested with systemd 255 and cryptsetup 2.7, including the failure cases; the TPM
> policy options were checked against `systemd-cryptenroll(1)` only, without a TPM. Test them on the
> target before relying on them. Last reviewed: 2026-12-10 (Sections 2, 5, 6, 8 and 9: 2026-12-23)

---

## 1. GENERAL RULES

- **ALWAYS** treat the boot chain as one security control: every stage verifies the next one before
  running it, from firmware to the root file system. A single unverified stage breaks the chain.
- **ALWAYS** ship images in a secure-by-default configuration (CRA Annex I Part I (2)(b)) and protect
  the integrity of programs and configuration against unauthorised modification (Part I (2)(f)).
- **ALWAYS** decide who owns the platform keys, signing keys and recovery keys **before** the first
  production use — changing it later means re-enrolling every deployed system.
- **NEVER** let an image contain secrets that are shared between devices: no common passwords,
  SSH host keys, TLS keys or disk encryption master keys (CWE-798, CWE-321).
- **ALWAYS** test the boot chain with negative tests on the target platform (Section 7).

---

## 2. SECURE BOOT CHAIN (CWE-347)

UEFI Secure Boot verifies the signature of the EFI binaries the firmware loads. It does **not** verify
anything those binaries load afterwards — that is the job of the next stage.

- **ALWAYS** sign the kernel, initrd and kernel command line **together**, for example as a Unified
  Kernel Image (UKI). A separately loaded initrd or command line is not covered by the signature.
- **ALWAYS** embed the command line in the signed image. Without it, a loader may accept local
  overrides (UAPI Group UKI specification); then anyone at the console can change the boot parameters.
- **ALWAYS** accept add-ons or extensions (extra command line, initrd or device tree parts) only when
  they are signed by your own key.
- **ALWAYS** verify the root file system as well: read-only with integrity verification (for example
  dm-verity, with the root hash inside the signed image), or encrypted with a key released only to a
  verified boot (Section 4).
- **ALWAYS** enforce signed kernel modules and drivers in production images — on Linux with
  `CONFIG_MODULE_SIG_FORCE` or `module.sig_enforce=1`, otherwise unsigned modules load and only taint
  the kernel (kernel module signing documentation).
- **NEVER** enable test-signing or switch off driver signature enforcement on production systems
  (Windows `bcdedit /set testsigning on` or `nointegritychecks`, shim `mokutil --disable-validation`).
  These modes load every driver signed with any test certificate; Windows marks them with "Test Mode"
  on the desktop. Where only test-signed drivers exist, keep them on isolated test systems and use
  drivers from the platform's production signing process everywhere else.
- **NEVER** import a test or vendor development certificate into a production trust store (Windows
  certificate stores, UEFI db, shim MOK list): it then accepts everything that certificate's key ever
  signed. Enrol a MOK only for your own production module-signing key, and record it (Section 3).
- **ALWAYS** plan revocation: how a vulnerable bootloader or kernel is blocked on deployed systems
  (dbx updates, SBAT generation numbers for shim-based chains). The dbx variable has limited space;
  revoking by image hash does not scale (shim SBAT documentation).
- **ALWAYS** prevent rollback to older signed images with known vulnerabilities — a valid signature
  alone does not mean the image is still acceptable (CWE-1328).
- **ALWAYS** protect firmware or hypervisor settings: setup password, no boot from external media or
  network unless required, no option to disable Secure Boot without authentication.

---

## 3. SIGNING KEYS & PLATFORM KEYS

- **ALWAYS** document which keys are in PK, KEK and db, and why: own keys only, or additionally a
  vendor CA. Every certificate in db authorises everything it ever signed.
- **ALWAYS** keep signing keys in an HSM or a signing service. Build machines request a signature;
  they never hold the private key.
- **NEVER** use test or development keys in production images. Keep them in separate key stores and
  name them so they cannot be confused.
- **ALWAYS** check on every build that the image is signed with the expected production certificate,
  and fail the build otherwise.

```bash
# ✅ DO — build step: fail unless the UKI verifies against the production certificate (sbsigntools)
set -euo pipefail
sbverify --cert "${PROD_DB_CERT}" build/linux.efi
```

```bash
# ❌ DON'T — sign in the build job with a key file lying on the build machine
sbsign --key keys/db.key --cert keys/db.crt --output build/linux.efi build/linux.efi
```

---

## 4. DISK ENCRYPTION WITH A TPM

Sources: `systemd-cryptenroll(1)`, `cryptsetup(8)`, UAPI Group UKI specification.

- **NEVER** bind the disk key to PCR 7 alone when systems or image versions must be told apart.
  PCR 7 records the Secure Boot state and which certificate authorised the boot — not the image. Every
  image those keys ever signed, including older vulnerable ones, can then unlock the volume.
- **ALWAYS** add a signed PCR policy (PCR 11 measured by the UKI stub, expected values signed at build
  time) or a pcrlock policy, so that only images you signed a policy for release the key.
- **ALWAYS** keep PCR 7 in the policy as well. With Secure Boot disabled, untrusted code could replay
  the expected PCR 11 measurements; PCR 7 ties the key to the Secure Boot state.
- **ALWAYS** define recovery before the first deployment. If the TPM is the only key slot, losing,
  clearing or replacing the TPM, or a firmware update that changes the measurements, loses the data.
  Enroll a recovery key **per device** and store it outside the device — never one shared key.
- **NEVER** ship a pre-encrypted image to many devices: they would all share the same volume master
  key. Create the encrypted volume on each device at first boot, or re-encrypt it there.
- **ALWAYS** plan key handling for a **virtual TPM** before rollout: migration, failover, backup and
  restore. The vTPM state is a file or object on the host, often protected by host-side keys; a restore
  without it locks the VM out, and a copy of it is a copy of the key.
- Consider a TPM PIN where an attacker can get physical access to the whole device.

```bash
# ✅ DO — per-device recovery key plus a TPM slot bound to PCR 7 and a signed PCR 11 policy
systemd-cryptenroll --recovery-key /dev/disk/by-partlabel/root
systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=7 \
  --tpm2-public-key=/etc/systemd/tpm2-pcr-public-key.pem --tpm2-public-key-pcrs=11 \
  /dev/disk/by-partlabel/root
```

```bash
# ❌ DON'T — TPM as the only slot, bound to the Secure Boot state alone
systemd-cryptenroll --wipe-slot=password --tpm2-device=auto --tpm2-pcrs=7 /dev/sda3
```

---

## 5. IMAGE CONTENTS & SECURE DEFAULTS (CWE-1188)

- **ALWAYS** harden images against a recorded baseline and scan them before release
  (`system-hardening-security.md`).
- **ALWAYS** build images reproducibly from a pinned package snapshot or repository mirror, not from
  whatever the mirror serves on build day. Repositories and their keys: `dependency-security.md`
  Section 5.1.
- **ALWAYS** generate an SBOM **per image** and keep it with the release; review the licenses of
  everything the image ships (`security.md` Section 3.6).
- **NEVER** allow root login with a password; use key-based or individual accounts.
- **NEVER** ship shared default credentials. Generate a unique initial secret per device or force a
  change at first login. Applications: `auth-security.md` Section 1.
- **ALWAYS** generate per-device identities at first boot: SSH host keys, machine ID, TLS keys.
- **NEVER** leave development banners, debug consoles, serial getty, debug services or test accounts
  in production images.
- **ALWAYS** start with all network services off and enable only what the product needs.
- **ALWAYS** offer a reset to the secure original state (CRA Annex I Part I (2)(b)).

---

## 6. UPDATE MECHANISM

- **ALWAYS** verify the signature of an update on the device before installing it, independent of the
  transport. TLS protects the download, not the content.
- **ALWAYS** reject updates older than the installed security version (CWE-1328).
- **ALWAYS** install atomically (for example A/B partitions) and fall back only to an image that is
  still trusted and not revoked.
- **ALWAYS** keep the update signing key separate from the boot signing key where the platform allows
  it, and document what happens when one of them is compromised.
- **ALWAYS** plan the update mechanism, its signing keys and certificates for the whole support period
  (`security.md` Section 3.10) — a certificate or key that expires earlier ends updates in the field.

---

## 7. TESTING THE BOOT CHAIN

Run these negative tests on the **target firmware or hypervisor**, not only in an emulator: platforms
differ in key handling, measurements and how strictly they enforce Secure Boot. Keep the results as
evidence for the technical documentation.

| Test | Expected result |
| --- | --- |
| Boot image with one changed byte | Firmware refuses to boot it |
| Image signed with another key (for example a test key) | Firmware refuses to boot it |
| Older signed image that has been revoked | Refused (dbx / SBAT), or the disk key is not released |
| Changed kernel command line at the boot menu | Change is ignored, or the disk key is not released |
| Unsigned kernel module | Loading is refused |
| Changed block in the verified root file system | Read error, system does not continue with the modified data |
| Secure Boot disabled in firmware or hypervisor | The TPM does not release the disk key |
| TPM cleared or vTPM state missing | Recovery key works; nothing else unlocks the volume |

---

## 8. AI-ASSISTED CODE — OS IMAGE SPECIFIC

- AI often suggests `--tpm2-pcrs=7` as the complete TPM setup — **always** check whether image versions
  must be told apart and add a recovery key.
- AI may generate signing steps with key files in the repository or on the build machine — **always**
  use the signing service or HSM.
- AI may disable Secure Boot or module signature enforcement "to get it booting", or enable test-signing
  to load a driver — **never** accept that for anything beyond a disposable test system.
- AI may bake SSH host keys or a default password into image build scripts — **always** generate them
  per device at first boot.

---

## 9. ABSOLUTE DON'TS — OS IMAGE & BOOT CHAIN

| ❌ Never Do | Reason |
| --- | --- |
| Use test or development signing keys in production images | Anyone with the test key can sign a bootable image |
| Test-signing mode, disabled driver signature enforcement or a test CA in the trust store | Any driver signed with a test key loads with kernel privileges |
| Keep signing keys on build machines | A compromised build host can sign malicious images |
| Load an initrd or command line that is not covered by the signature | Boot parameters and early userspace can be replaced |
| Bind the disk key to PCR 7 alone where versions must be distinguished | Older vulnerable signed images unlock the data |
| Use the TPM as the only key slot | Data loss when the TPM or its measurements change |
| Ship one pre-encrypted image or one recovery key to many devices | One leaked key opens every device |
| Ship shared default credentials or SSH host keys | One device compromises all (CWE-798) |
| Allow root login with a password | Brute force and credential reuse |
| Leave debug services or consoles in production images | Unauthenticated access paths |
| Accept updates without a signature check on the device | Malicious or downgraded firmware |
| Rely only on emulator tests for the boot chain | Target platforms enforce differently |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · IEC 62443-3-3 · CRA · UEFI Secure Boot*
