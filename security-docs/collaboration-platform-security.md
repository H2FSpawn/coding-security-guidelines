# Shared Cloud Storage & Collaboration Platform Security Rules

Aligned with: GDPR · NIS2 · IEC 62443

---

> This file is loaded by `security.md` when a shared cloud storage or collaboration platform
> (SharePoint, OneDrive, Microsoft Teams, Google Drive, Nextcloud, Dropbox, Box) is set up, reviewed or
> connected to code, when files are shared with people outside the organisation, or when a guest or
> member leaves.
> Global security rules always apply — see `security.md`. File servers (SMB/NFS): `network-security.md`
> Section 6.1; accounts and MFA: `auth-security.md`; app credentials: `secrets-security.md`; personal
> data: `privacy-gdpr.md`; assistants that read the files: `llm-app-security.md`.
> This file names the controls, not every setting. Setting names, defaults and plan limits change: use
> the baselines in Section 8 and the vendor's current documentation.
> Last reviewed: 2026-12-25

---

## 1. GENERAL RULES

- On these platforms, a single link or group membership can disclose a whole folder — no vulnerability
  is needed. Treat sharing settings like the access rules of an application (GDPR Art. 25 and 32,
  NIS2 Art. 21(2)(i)).
- **ALWAYS** create one space (site, team, shared drive) per audience: per customer, project or
  department. **NEVER** serve several customers from one space and keep them apart with folder
  permissions.
- **ALWAYS** give every space an owner, a deputy, a purpose and a review date. Close spaces that nobody
  owns any more.
- **ALWAYS** set the value for the whole organisation first. On some platforms it is the upper limit for
  every space: make it no more open than the most open space really needs, and set all other spaces and
  the default for new ones to a stricter value.
- **NEVER** rely on the vendor's defaults. Several platforms start with external sharing switched on, new
  spaces start with different values depending on their type, and a changed default may apply to new
  spaces only.
- **ALWAYS** decide which data may be stored in which kind of space. Confidential content belongs in a
  space with external sharing switched off, not in one where nobody has shared it yet.
- **NEVER** keep passwords, keys or recovery codes in shared documents, lists or chats
  (`secrets-security.md`).

---

## 2. SHARING & LINKS (IEC 62443 FR2)

- **NEVER** use links that work without signing in ("anyone with the link") for content that is not
  public. Such a link works like a password that anybody can pass on: it ends up in mailboxes, chats and
  browser histories, and the log does not show who used it. Personal data must not become accessible to an
  indefinite number of people by default (GDPR Art. 25(2)).
- **ALWAYS** make the safe choice the preselected one: named people, view only, with an end date.
- Where a link without sign-in cannot be avoided (a single file for a one-time contact, an upload folder):
  password sent through another channel, short end date, view only or upload only.
- **NEVER** share a working folder by link. The link also opens everything that is added to the folder
  later.
- **ALWAYS** check the existing shares of a file before it moves to a confidential place — it can keep
  its links and direct shares.
- **ALWAYS** decide who may share. By default, people who received a file can often pass it on, on some
  platforms even with a public link. Switch this off for guests and for confidential spaces.
- **ALWAYS** limit external sharing to known domains or invited guests, and test what the limit covers.
  Guests who already have an account and shares between servers of the same product (federation) can be
  exempt.

### 2.1 Stricter settings do not clean up

- A new requirement (password, end date, allowed groups or domains) often applies to new shares only.
  **ALWAYS** list the existing shares after such a change and remove or replace them.
- Switching links or external sharing off can merely pause the existing shares: once it is switched on
  again, old links and guests have access again. **ALWAYS** delete what must not come back.

### 2.2 Check from the outside

Owners and administrators see too much to notice a mistake. **ALWAYS** test a space before outsiders get
access, and again after changes to structure or permissions:

```text
# ✅ DO — acceptance check for a space with external access (keep the result with its date)
Private window, not signed in    every address leads to the sign-in page and shows no file names
Test guest of customer A         sees the space of customer A
                                 no access: space of customer B, parent site, list of members
                                 restricted area: not reachable by address, not listed in the search
                                 cleaned-up document: older versions not available
Test guest removed again         none of the addresses opens any more
```

---

## 3. GUESTS & LEAVERS (IEC 62443 FR1)

- **ALWAYS** give every external person their own guest account with MFA. **NEVER** invite shared mailboxes.
  A one-time code by e-mail only proves access to the mailbox.
- **ALWAYS** grant access through a group per space, with an internal contact and an end date.
- **ALWAYS** restrict who may invite guests, and what guests can see of the organisation: member lists,
  groups, directory.
- **ALWAYS** let the owner confirm the guests of a space at a fixed interval. Access that nobody confirms
  ends.
- **ALWAYS** work through all steps when a guest or member leaves. Each step ends only part of the access:

| Step | What can remain |
| --- | --- |
| Remove from the group | Files shared with the person directly; the guest account and everything else it can open |
| Remove one share | Access that the person has passed on to others |
| Reset the password | App passwords, tokens, open sessions, synchronised devices |
| Lock the account | Links and shares the person has created, depending on platform and version |
| Delete the account | On some platforms, shares from the person's own storage until a retention period ends. Afterwards the files are gone, including those the team still needs |

- **ALWAYS** keep this order: lock the account, end sessions and revoke tokens and app passwords, hand
  over files and automations (Section 5), remove direct shares and links, delete the account.
- **NEVER** keep team files in personal storage (OneDrive, "My Drive", a private folder). They disappear
  with the account.
- A guest account is personal data itself. Delete it when its purpose has ended.
- Chats and meetings open the organisation as well. **ALWAYS** limit contact from outside to known domains
  and let people without an account wait in the lobby. Chat files and recordings are ordinary files:
  Sections 2 and 6 apply to them.

---

## 4. PERMISSIONS & STRUCTURE (IEC 62443 FR2)

- **ALWAYS** assign permissions to groups, on the level of the space or library.
- **ALWAYS** give restricted content its own space or library with its own group instead of closing a
  subfolder for some of the members. Some platforms cannot give a person less access than on the parent
  folder. Others copy the permissions of the parent once; from then on, every change has to be made twice.
- **ALWAYS** look up what a permission level contains before assigning it. Names mislead: ordinary members
  may delete whole lists, contributors may delete older versions, and readers may open them.
- **NEVER** use groups such as "everyone" or "all employees" on spaces with confidential content. Check
  the type of a space, too: a "public" team is open to the whole organisation.
- **ALWAYS** keep the number of administrators small (at least two), with separate accounts and
  phishing-resistant MFA. Administrators can usually give themselves access to any space: log it and
  raise an alert.

---

## 5. APPS, AUTOMATION & AI ASSISTANTS

- **ALWAYS** require an administrator's approval before an app gets access to files. Otherwise a single
  click on a consent page hands over everything the user can open.
- **ALWAYS** limit an app to the spaces and files it needs:

| Platform | ❌ Too broad | ✅ Instead |
| --- | --- | --- |
| Microsoft 365 | `Files.ReadWrite.All`, `Sites.ReadWrite.All`, `Sites.FullControl.All` as application permission | `Sites.Selected`, then grant the app a role on the one site; finer scopes exist for lists and files |
| Google Workspace, app with user consent | `https://www.googleapis.com/auth/drive` | `https://www.googleapis.com/auth/drive.file`: only files the user opens or creates with the app |
| Google Workspace, service account | Domain-wide delegation: the account can act as any user | No delegation; share only the folder it needs with the service account |
| Nextcloud | A person's account and password | A separate account that sees only the folder it needs, with an app password |

- **ALWAYS** give automation its own identity, with a certificate, managed identity or short-lived token
  instead of a password (`secrets-security.md`).
- Flows and scripts (Power Automate, installable triggers in Apps Script) usually run with the rights of
  the account that connected them, even when somebody else triggers them. **ALWAYS** use a service account
  with few rights, and keep the list of people who may edit the flow short and free of guests.
- **ALWAYS** verify incoming change notifications (`api-security.md` Section 2.1).
- **ALWAYS** clean up excessive permissions before an AI assistant or a search across all spaces is
  switched on: it finds everything a person *may* open, including what nobody has noticed so far. Hiding a
  space from the search is not an access control.
- Documents from guests are untrusted input for an assistant (`llm-app-security.md` Section 2). **NEVER**
  let an assistant that reads them share, send or change permissions without confirmation.

---

## 6. DATA, VERSIONS & DELETION

- Removing text from a document does not remove it from the platform: older versions keep it, and on some
  platforms people with read access can open them. **ALWAYS** hand out a new file or an export instead of
  the cleaned-up original, and delete old versions when personal data has to be erased (GDPR Art. 17).
- **ALWAYS** include versions, recycle bins, synchronised copies, retention rules and backups in the
  deletion concept (`privacy-gdpr.md` Section 5). Remove the shares before deleting a file: restoring it
  from the recycle bin can bring its links back.
- **NEVER** treat versions and recycle bin as a backup. They expire, and the same account that deletes or
  encrypts the files can often empty them. Keep a separate backup with its own credentials and test the
  restore.
- **ALWAYS** allow synchronisation only on managed, encrypted devices. Other devices get access in the
  browser without download, or none.
- **ALWAYS** treat files from outside as untrusted: scan them for malware and keep upload folders apart
  from working folders.
- **ALWAYS** clarify the data processing agreement, storage region and transfers to other countries before
  personal data is stored (`privacy-gdpr.md` Section 4).

---

## 7. MONITORING & REVIEW (IEC 62443 FR6)

- **ALWAYS** switch on the audit log and export it when the platform keeps it for a shorter time than
  required — often only six months (`logging-security.md` Section 6).
- **ALWAYS** raise an alert on new links without sign-in, changed sharing settings, new administrators, new
  app permissions, and mass downloads or deletions.
- **ALWAYS** review each space at a fixed interval: links, guests, owners, separate permissions, apps and
  flows. Use the sharing reports of the platform and keep the result.
- These logs show what employees do. Define purpose, access and retention first, and involve the data
  protection officer and the works council where required.

---

## 8. BASELINES & CHECK TOOLS

Use a maintained baseline instead of writing your own list of settings, and record version and deviations
as described in `system-hardening-security.md`. Check the publisher's site for current versions.

| Platform | Baseline | Automatic check |
| --- | --- | --- |
| Microsoft 365 | [CISA SCuBA](https://github.com/cisagov/ScubaGear), CIS Microsoft 365 Foundations Benchmark | ScubaGear |
| Google Workspace | [CISA SCuBA](https://github.com/cisagov/ScubaGoggles), CIS Google Workspace Foundations Benchmark | ScubaGoggles |
| Nextcloud | [Hardening guide](https://docs.nextcloud.com/server/latest/admin_manual/installation/harden_server.html) | `occ setupchecks`, [Nextcloud Security Scan](https://scan.nextcloud.com/) |

- The SCuBA baselines are written for US authorities. Decide on every deviation instead of copying them
  unread.
- **ALWAYS** check which rights a tool needs before it runs. Prefer an interactive run with a read-only
  administrator role to a permanent app registration: for unattended runs, ScubaGear needs full control of
  all SharePoint sites. ScubaGoggles needs a super administrator account.
- These tools read settings. They do not show which links already exist or who is in a group — a clean
  result does not replace the review in Section 7.

---

## 9. SELF-HOSTED PLATFORMS

- **ALWAYS** run a supported major version and install security releases promptly; the server is reachable
  from the internet and holds everybody's files. Read the advisories: a fix can consist of a changed
  default, and a value set in the local configuration overrides it.
- **ALWAYS** enforce MFA, keep brute-force protection switched on and self-registration switched off.
- **ALWAYS** keep the data directory outside the web root, and run the vendor's self-check after every
  update.
- **ALWAYS** put the server in its own network segment. Users can make it contact other addresses
  (external storage, federation), so it must not reach internal systems (`network-security.md` Section 6).
- **ALWAYS** switch off federation with other servers, public upload and external storage unless they are
  used.
- Additional apps are third-party code with access to all files. Install few, and check them first
  (`ai-agent-security.md` Section 7).
- **ALWAYS** back up files, database and configuration from the same point in time, and test the restore.

---

## 10. AI-ASSISTED CONFIGURATION

- AI often suggests the broadest permission because it works at once: `Sites.FullControl.All`, the full
  `drive` scope, domain-wide delegation, a link for "anyone". **NEVER** accept that; use Section 5.
- AI suggests interfaces that no longer exist, such as SharePoint add-ins and app-only access through
  Azure ACS (retired in April 2026). **ALWAYS** check commands and permission names against the vendor's
  current documentation.
- **NEVER** give an agent an administrator account or a synchronised folder with all files. It gets its own
  identity with read access to one space; sharing and permission changes need confirmation each time.
- **NEVER** paste sharing reports, member lists or audit logs into an AI tool without removing names
  (`security.md` Section 2.1).

---

## 11. ABSOLUTE DON'TS — COLLABORATION PLATFORMS

| ❌ Never Do | Reason |
| --- | --- |
| "Anyone with the link" for content that is not public | Works for everyone who gets hold of the link, without a trace |
| Several customers in one space, separated by folder permissions | One mistake shows the data of the others |
| Link to a working folder | Also opens everything added later |
| Tighten a setting without checking existing shares | Old links stay open or come back |
| Remove a leaver from the group and stop there | Direct shares, links, app passwords and the account remain |
| Groups such as "everyone" on confidential spaces | The whole organisation, its search and its assistants can read them |
| Apps with access to all sites or drives | One leaked credential opens everything |
| Flows that run with a person's account | Everyone who can edit the flow uses that person's rights |
| Pass on a cleaned-up document with its version history | The removed text is still readable |
| Versions and recycle bin as the only backup | They expire and can be emptied by the same account |
| Hand over a space without a test as a guest | Owners do not see what outsiders can see |

---

*Maintained by: H2FSpawn*
*Aligned with: GDPR · NIS2 · IEC 62443*
