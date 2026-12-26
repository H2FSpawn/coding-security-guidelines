# System Hardening & Configuration Baseline Rules

Aligned with: IEC 62443-3-3 · IEC 62443-4-2 · CRA · NIS2 · BSI Grundschutz++

---

> This file is loaded by `security.md` when operating systems, containers, Kubernetes clusters or
> cloud accounts are hardened, when a hardening baseline (CIS Benchmarks, BSI recommendations,
> DISA STIG, vendor security baselines) is chosen or applied, or when compliance scan results are
> evaluated.
> Global security rules always apply — see `security.md`. Image builds and secure defaults of
> products: `os-image-security.md`; IaC and cloud: `infrastructure-security.md`; Kubernetes
> manifests: `yaml-security.md`.
> This file describes **how** to use existing, maintained baselines. It does not contain or replace
> their settings — always work from the current version published by their maintainer.
> Last reviewed: 2026-12-21 (Section 2: 2026-12-25; Sections 5 and 7: 2026-12-23)

---

## 1. GENERAL RULES

- **ALWAYS** harden against a published, maintained baseline instead of a self-made list of settings —
  baselines are reviewed by many parties and updated with new releases of the platform.
- **ALWAYS** record which baseline applies to each platform: name, version and profile.
- **ALWAYS** apply hardening as code, test it before production, and check the result automatically
  and repeatedly.
- **ALWAYS** document every deviation from the baseline with a reason.
- **NEVER** run a hardening script downloaded from the internet or suggested by an AI without reading
  and testing it first — it runs with full administrative rights.
- Hardening implements secure-by-default configuration (CRA Annex I Part I (2)(b)), basic cyber
  hygiene (NIS2 Art. 21(2)(g)) and the configuration requirements of IEC 62443 (3-3 and 4-2:
  SR/CR 7.6 network and security configuration settings, SR/CR 7.7 least functionality).

---

## 2. KNOWN BASELINES

Use the one that the project, customer or regulator requires; otherwise pick one per platform and
stay with it. The list gives orientation only — check the publisher's site for current versions.

| Baseline | Publisher | Covers | Notes |
| --- | --- | --- | --- |
| CIS Benchmarks | Center for Internet Security | Operating systems, browsers, databases, containers, Kubernetes, cloud accounts, network devices | Profiles Level 1 (broadly applicable) and Level 2 (stricter, may affect function); free PDFs for non-commercial use |
| BSI recommendations | German Federal Office for Information Security (BSI) | Grundschutz++ requirements in the machine-readable *Stand der Technik Bibliothek* (successor of the IT-Grundschutz modules); detailed configuration recommendations for some platforms (e.g., SiSyPHuS for Windows) | Fits organisations working with Grundschutz++ or, during the transition, IT-Grundschutz; the catalogues are updated continuously — record the date of the version you use |
| DISA STIGs | US Defense Information Systems Agency | Operating systems, applications, network devices | Very detailed; written for US government systems |
| SCuBA Secure Configuration Baselines | US Cybersecurity and Infrastructure Security Agency (CISA) | Microsoft 365, Google Workspace | Public domain (CC0); written for US authorities; automatic check with ScubaGear and ScubaGoggles (`collaboration-platform-security.md` Section 8) |
| Vendor security baselines | Platform vendors (e.g., operating system and cloud vendors) | Their own products | Often shipped as ready-made policies for the vendor's management tools |

- **ALWAYS** respect the license of the baseline. CIS Benchmarks are published under CC BY-NC-SA 4.0
  and the CIS Controls under CC BY-NC-ND 4.0 (check the current terms): refer to them by name,
  version and recommendation number — do not copy their text into your own documentation or code
  that you distribute. The same applies to the BSI catalogues (CC BY-SA 4.0 at the time of review):
  cite requirement identifiers and titles with the catalogue date, never their text.
- A baseline for the operating system does not harden the applications on it. **ALWAYS** add the
  application-level rules (web server, database, runtime) from the respective files in this
  repository.

---

## 3. APPLYING A BASELINE

- **ALWAYS** start with the broadly applicable profile (e.g., CIS Level 1). Use stricter profiles
  (Level 2, high-security variants) only after assessing what they switch off — they can disable
  remote access, services, logging paths or control functions that the system needs.
- **ALWAYS** implement the settings as versioned, reviewed code: configuration management (e.g.,
  Ansible roles), group policies or device management profiles, container build files, Kubernetes
  admission policies, cloud policy definitions.
- Prefer remediation content that the baseline's publisher or the platform vendor maintains over
  third-party collections; review and pin third-party roles or modules like any dependency
  (`dependency-security.md`, `ai-agent-security.md` Section 7).
- **ALWAYS** apply changes first to a test system that runs the same services, and keep a way back
  (snapshot, previous configuration version, console access that does not depend on the network
  settings being changed).
- **ALWAYS** roll out in stages on systems that control physical processes or have no second access
  path: availability can matter more than a single setting (`logging-security.md` Section 8.1).
- Harden images at build time where possible (`os-image-security.md`); for systems already in
  operation, apply the same code in place.

---

## 4. DEVIATIONS & EXCEPTIONS

- **ALWAYS** keep a deviation register per system or system type: recommendation number, the reason
  (technical need, conflicting requirement, accepted risk), any compensating measure, owner, and a
  review date.
- **NEVER** skip a recommendation silently or disable a scan rule just to raise the score.
- **ALWAYS** review the register when the baseline gets a new version or the system changes its
  purpose — a reason that was valid once can expire.
- A deviation that weakens a control needs the same approval as any other security-relevant change
  (`security.md` Section 4).

```text
# ✅ DO — deviation register entry (no setting text copied from the baseline)
Baseline:    CIS <benchmark name> v<version>, Level 1 – Server
Item:        <recommendation number>
Status:      not applied
Reason:      monitoring agent needs the service; required by the operations contract
Compensation: service bound to the management network only; firewall rule restricts sources
Owner:       platform team          Review: at the next baseline version or by <date>
```

---

## 5. CHECKING & DRIFT

- **ALWAYS** check compliance automatically with a tool that reads the baseline's own machine-readable
  content (e.g., SCAP data streams with OpenSCAP and the SCAP Security Guide, CIS-CAT, kube-bench for
  Kubernetes, cloud posture tools for CIS cloud benchmarks). Use the version of the content that
  matches your baseline version.
- **ALWAYS** scan images in CI before they are released, and running systems on a schedule and after
  every update — updates and manual fixes can revert settings (drift).
- **ALWAYS** compare results with the deviation register: a finding that is a documented deviation is
  accepted; everything else is a defect to fix or a deviation to document.
- **ALWAYS** read failed and "not applicable" results, not only the score — a tool may skip checks it
  cannot evaluate in the environment (e.g., inside a container).
- When you write your own check, a check that cannot collect its data **MUST** report the item as "not
  evaluated", never pass it or leave it out — a missing file, a failed command or a localized output
  text otherwise produces a cleaner report than the system deserves. Detect failure by exit code or
  structured output (example for PowerShell: `powershell-security.md` Section 4).
- A high score is not a proof of security: scans check configuration, not vulnerabilities in installed
  software (`dependency-security.md` Section 3) and not the design of the system.

---

## 6. REPORTS & EVIDENCE

- Scan reports list host names, installed packages, open services and weaknesses. **ALWAYS** store
  them with restricted access; **NEVER** publish them or give them to an AI tool unredacted
  (`security.md` Section 2.1).
- **ALWAYS** keep the baseline version, the deviation register and dated scan results as evidence for
  audits and the technical documentation (CRA, NIS2, IEC 62443).
- Share findings in public projects only after they are fixed, and then without system details
  (`security.md` Section 8.2).

---

## 7. AI-ASSISTED CODE — HARDENING SPECIFIC

- AI often writes hardening settings from memory — **always** check them against the current version
  of the baseline; recommendation numbers and settings change between versions.
- AI may suggest disabling a hardening setting to make something work (e.g., SELinux or AppArmor off,
  firewall off, root login on, driver test-signing on — `os-image-security.md` Section 2) — **never**
  accept that outside a disposable test system; document a targeted deviation instead.
- AI may suggest a popular community hardening script or role — **always** apply the dependency
  checklist (`ai-agent-security.md` Section 7) and read what it changes before running it.
- AI may present a compliance score as proof of security — **always** state what the scan does not
  cover.

---

## 8. ABSOLUTE DON'TS — SYSTEM HARDENING

| ❌ Never Do | Reason |
| --- | --- |
| Run unreviewed hardening scripts from the internet or an AI suggestion | Full administrative access for unknown code |
| Harden without recording baseline, version and profile | Results cannot be reproduced or audited |
| Apply strict profiles directly to production | Services, remote access or control functions break |
| Skip recommendations or disable scan rules silently | Hidden gaps, misleading score |
| Copy baseline text into distributed documentation or code | License violation (e.g., CC BY-NC-SA) |
| Scan once and never again | Updates and manual changes cause drift |
| Publish scan reports or paste them into AI tools | Discloses hosts, packages and weaknesses |
| Treat a compliance score as proof of security | Scans do not cover vulnerabilities or design |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-3-3 · IEC 62443-4-2 · CRA · NIS2 · BSI Grundschutz++*
