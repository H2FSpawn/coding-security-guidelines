# Source Code Hosting Platform Security Rules

Aligned with: IEC 62443-4-1 · CRA · NIS2 · OpenSSF

---

> This file is loaded by `security.md` when an organisation, group, project or repository on a source
> code hosting platform (GitHub, GitLab, Azure DevOps, Bitbucket, a self-hosted forge) is set up,
> reviewed or handed over, or when members, integrations or protection rules are changed.
> Global security rules always apply — see `security.md`. Workflow and pipeline files:
> `yaml-security.md` Section 10; pipeline identities, approval gates and releases:
> `infrastructure-security.md` Section 11; secrets in Git and commit signing: `secrets-security.md`
> Sections 3 and 10; AI agents with repository access: `ai-agent-security.md` Section 6.
> This file names the controls and where to find them. It does not replace the platform's own
> documentation — setting names and plan limits change; check the vendor's current documentation.
> Last reviewed: 2026-12-23 (Section 8: 2026-12-25)

---

## 1. GENERAL RULES

- The hosting platform is part of the supply chain: whoever can push to the default branch, change a
  workflow or approve a deploy can ship code to every user. Protect it like production
  (CRA Annex I, NIS2 Art. 21(2)(d) and (i), IEC 62443-4-1 SM-7 development environment security).
- **ALWAYS** enforce protection on the server side — local hooks and agent settings are guard rails,
  not controls.
- **ALWAYS** configure at the highest level the platform offers (enterprise, organisation, group) and
  let repositories inherit it; per-repository settings drift.
- **ALWAYS** record which controls the plan does **not** offer and what compensates for them
  (`infrastructure-security.md` Section 11). Many controls depend on the plan and on the
  repository being public or private.
- **ALWAYS** review the settings when the organisation is created, when someone leaves, and at a fixed
  interval — and keep the result, not only the intention.

---

## 2. ACCOUNTS & AUTHENTICATION (IEC 62443 FR1)

- **ALWAYS** require two-factor authentication for every member, including outside collaborators
  and service accounts; prefer phishing-resistant methods (passkeys, security keys) and allow only
  those where the platform offers that restriction.
- **ALWAYS** connect the organisation to the company identity provider (SSO) where the plan offers it,
  so that disabling a person centrally also ends repository access.
- **ALWAYS** remove access the same day a person leaves or changes role — accounts, personal access
  tokens, SSH keys, deploy keys they created, and their authorisations of third-party apps.
- **NEVER** share accounts. Automation uses its own identity with the narrowest token
  (Section 6), never a person's account.

---

## 3. ORGANISATION & MEMBERSHIP (IEC 62443 FR2)

- **ALWAYS** set the base permission of members to none or read; grant write per team and per
  repository.
- **ALWAYS** keep the number of owners and administrators small (at least two, so that access is not
  lost) and review it regularly.
- **ALWAYS** restrict who may invite outside collaborators and give them access per repository, with
  an end date where the platform supports it.
- **ALWAYS** allow only owners to change repository visibility, and to delete or transfer
  repositories. Making a private repository public is a disclosure that cannot be undone — its
  history may already contain secrets or internal details.
- **NEVER** create new repositories as public by default.

---

## 4. PROTECTING BRANCHES AND TAGS (IEC 62443 FR3)

- **ALWAYS** protect the default branch and release branches:
  - no force push and no deletion;
  - changes only through a pull or merge request with at least one approval by someone other than the
    author; new commits dismiss earlier approvals;
  - required status checks (tests, security scans) must pass before merge;
  - signed commits where the platform supports it (`secrets-security.md` Section 10.2).
- **ALWAYS** protect release tags as well: only release automation or maintainers may create them, and
  nobody may move or delete them (`infrastructure-security.md` Section 11.2).
- **ALWAYS** assign owners (`CODEOWNERS` or the platform's equivalent) to workflow and pipeline files,
  agent instruction and configuration files (`AGENTS.md`, `CLAUDE.md`, `.mcp.json`, hooks), the owners
  file itself, and security-relevant code — and require their review. A change to a workflow is a
  change to who can publish.
- **ALWAYS** keep the list of people and apps that may bypass these rules short and documented.
  Administrators who bypass silently defeat the rule.
- Prefer rulesets that apply to many repositories and can be enforced at organisation level over
  per-repository branch settings.

---

## 5. CI/CD SETTINGS

Workflow files are covered in `yaml-security.md` Section 10. The settings below live on the platform,
not in the repository, and are easy to overlook:

- **ALWAYS** allow only actions, components and templates from approved sources, pinned to a commit.
- **ALWAYS** set the default permission of the pipeline token to read-only, and limit what the token
  of one project may reach in other projects.
- **ALWAYS** require approval before pipelines from forks or first-time contributors run, and
  **NEVER** give such pipelines secrets or a write token.
- **ALWAYS** make secrets and runners for deploys available only to protected branches and tags, and
  put deploys behind environments with required reviewers (`infrastructure-security.md` Section 11).
- **NEVER** attach self-hosted runners to public repositories — any pull request can run code on
  them. Use ephemeral runners for private repositories, separated by trust level.

---

## 6. INTEGRATIONS, TOKENS & KEYS

- **ALWAYS** approve third-party apps and OAuth apps centrally before they get access to the
  organisation; grant the fewest repositories and scopes they need, and remove unused ones.
- **ALWAYS** prefer short-lived, fine-grained tokens with an expiry date over classic tokens and
  passwords for automation. Use the platform's app or service identity, not a personal token.
- **ALWAYS** set a maximum lifetime for tokens in the platform's settings where it offers one (Section 8) —
  otherwise members can create tokens that never expire, for example classic personal access tokens on GitHub.
- **ALWAYS** use deploy keys and access tokens per repository and read-only unless the job must push.
  **NEVER** reuse one key across repositories.
- **ALWAYS** protect webhooks with a secret and verify the signature on the receiving side; deliver
  only to HTTPS endpoints and only the events needed.
- **ALWAYS** review integrations, tokens, keys and webhooks with the same interval as members.

---

## 7. MONITORING & VULNERABILITY HANDLING

- **ALWAYS** keep the platform's audit log and forward it to central logging where the plan allows it
  — the retention on the platform is limited (`logging-security.md`). Alert on changes to protection
  rules, visibility, owners and integrations.
- **ALWAYS** turn on secret scanning with push protection where available, so that a secret is
  blocked before it reaches the server (`secrets-security.md` Section 3).
- **ALWAYS** publish a `SECURITY.md` with a reporting channel and enable private vulnerability
  reporting where the platform offers it — the CRA requires a contact for vulnerability reports
  (CRA Annex I Part II).
- **ALWAYS** turn on dependency alerts and automated update pull requests (`dependency-security.md`
  Section 7).

---

## 8. SETTING NAMES BY PLATFORM

Orientation only — names, locations and plan limits change. "—" means the control was not found in
the vendor's documentation at the time of review; look it up there.

| Control | GitHub | GitLab | Azure DevOps | Bitbucket Cloud |
| --- | --- | --- | --- | --- |
| Require 2FA | Organization → Authentication security → *Require two-factor authentication for everyone* | Group → General → Permissions → *All users in this group must set up two-factor authentication* | Microsoft Entra ID (MFA, Conditional Access) | Workspace settings → *Access controls* → *Require two-step verification* (Premium) |
| SSO | *Require SAML SSO authentication* (Enterprise Cloud) | Group → *SAML SSO*, *Enforce SSO-only authentication* (GitLab.com, Premium) | Microsoft Entra ID | *SAML single sign-on* (Atlassian Guard Standard) |
| Base permission | Member privileges → *Base permissions* | Membership roles per group and project | Project-level security groups | Workspace and repository permissions |
| Visibility and deletion | Member privileges → *Allow members to change repository visibilities*, *Allow members to delete or transfer repositories* | Admin → *Restricted visibility levels*, *Deletion protection* (self-managed) | Organization policies → *Allow public projects*, *External guest access* | *Access controls* → *Do not allow public content inside this workspace* (Premium); *Forking* per repository |
| Protect branches | Rulesets → *Block force pushes*, *Restrict deletions*, *Require a pull request before merging*, *Require status checks to pass*, *Require signed commits* | Repository → *Branch rules* (*Allowed to force push*); push rules → *Reject unsigned commits* (Premium) | Branch policies → *Require a minimum number of reviewers*, *Build validation*; repository permission *Force push*, *Bypass policies when pushing* | Repository → Workflow → *Branch restrictions*; merge checks (enforced: Premium); Repository details → *Require all commits to have a verified signature* (Premium) |
| Author cannot approve | Default (authors cannot approve their own pull request) | *Prevent approval by merge request creator* (Premium) | Turn off *Allow requestors to approve their own changes* | Authors can approve, but this does not count towards the merge check *Minimum number of approvals* |
| Code owners | `CODEOWNERS`, *Require review from Code Owners* | `CODEOWNERS`, *Require approval from code owners* (Premium) | *Automatically included reviewers* | `.bitbucket/CODEOWNERS` only suggests reviewers; merge check *Minimum number of approvals from default reviewers* |
| Protect tags | Tag rulesets | *Protected tags* | Repository permissions on tags | — |
| Allowed actions | Actions → *Allow OWNER, and select non-OWNER, actions and reusable workflows*, *Require actions to be pinned to a full-length commit SHA* | — (pin CI/CD components to a commit SHA) | Organization settings → Pipelines → Settings → *Task restrictions* (disable Marketplace tasks) | — |
| Pipeline token | Actions → *Workflow permissions* (read) | *CI/CD job token allowlist* | *Limit job authorization scope to current project*, *Protect access to repositories in YAML pipelines* | — |
| Forks | *Approval for running fork pull request workflows from contributors* | Run fork pipelines in the parent project only after review (warning shown) | *Make secrets available to builds of forks* off, *Require a team member's comment before building a pull request* | Pull requests from forks do not start the pipeline |
| Protected secrets and runners | Environment secrets, *Required reviewers*, *Prevent self-review* | *Protect variable*, *Masked and hidden*, runner *Protected* | Environments → *Approvals and checks* (*Approval*, *Branch control*) | *Secured* variables; deployment permissions (Premium) |
| Third-party apps | *OAuth app access restrictions* (on by default for new organizations) | Admin → *User OAuth applications* (self-managed) | Organization policies → *Third-party application access through OAuth* | Workspace settings → *Installed apps*; keep *Enable development mode* off (it allows apps from any URL) |
| Token lifetime | Personal access tokens → *Set maximum lifetimes for personal access tokens* (set it for classic tokens, too) | Admin → *Maximum allowable lifetime for access tokens (days)* (self-managed, Ultimate) | Organization settings → Microsoft Entra → *Enforce maximum personal access token lifespan* | Workspace settings → Access tokens → *Access token expiry date range* |
| Secret push protection | *Push protection* | *Secret push protection* (Ultimate) | GitHub Advanced Security for Azure DevOps | — |
| Vulnerability reports | *Private vulnerability reporting*, `SECURITY.md` | `SECURITY.md` | — | — |
| Audit log | Organization audit log | *Audit events* (group and project: Premium) | *Auditing*, audit streams | Audit log of the Atlassian organization (Atlassian Guard Standard) |

Vendor guidance to start from:

- GitHub: [Best practices for organizations](https://docs.github.com/en/organizations/collaborating-with-groups-in-organizations/best-practices-for-organizations)
- GitLab: [Hardening recommendations](https://docs.gitlab.com/security/hardening/) (self-managed)
- Azure DevOps: [Make your Azure DevOps secure](https://learn.microsoft.com/en-us/azure/devops/organizations/security/security-overview)
- Bitbucket Cloud: [Branch restrictions](https://support.atlassian.com/bitbucket-cloud/docs/use-branch-permissions/)
  and [merge checks](https://support.atlassian.com/bitbucket-cloud/docs/suggest-or-require-checks-before-a-merge/),
  [access controls of a workspace](https://support.atlassian.com/bitbucket-cloud/docs/control-access-to-private-content-in-a-workspace/)

---

## 9. CHECKING THE CONFIGURATION

- **ALWAYS** check settings with a maintained tool instead of a self-written list, and repeat the check
  — settings change through the UI without review.
- [OpenSSF Scorecard](https://github.com/ossf/scorecard) rates repositories on GitHub, GitLab and Azure
  DevOps (branch protection, token permissions, dangerous workflows, code review, security policy,
  pinned dependencies, signed releases); not every check is available on every platform.
- [OpenSSF Allstar](https://github.com/ossf/allstar) enforces such policies continuously on GitHub; the
  hosted app was retired, so it must be self-hosted.
- Check whether the tool is still maintained before relying on it, and apply the dependency checklist
  (`ai-agent-security.md` Section 7) before installing it.
- A good score is not proof of security: these tools see settings, not who holds which token.

---

## 10. SELF-HOSTED FORGES

A self-hosted forge (e.g., Gitea, Forgejo, GitLab self-managed) adds the server itself to the attack
surface:

- **ALWAYS** keep it updated — forges are internet-facing applications with regular security releases.
- **ALWAYS** turn off open self-registration, require 2FA, and keep the administration interface
  reachable only from the management network.
- **ALWAYS** back up repositories and the database, and test the restore.
- **ALWAYS** run CI runners on separate hosts, never on the forge server.
- Harden the host against a baseline (`system-hardening-security.md`) and the network access
  (`network-security.md`).

---

## 11. AI-ASSISTED CONFIGURATION

- AI often names settings from memory — **always** check names, locations and plan limits against
  the vendor's current documentation.
- AI may suggest disabling a protection rule or adding a bypass to get a merge through — **never**
  accept that; fix the cause or document a time-limited exception.
- **NEVER** give an agent an administrator token for the organisation; agents work with the
  permissions of `ai-agent-security.md` Section 6.
- **NEVER** paste audit logs, member lists or settings exports into an AI tool without removing names
  and identifiers (`security.md` Section 2.1).

---

## 12. ABSOLUTE DON'TS — SOURCE CODE HOSTING

| ❌ Never Do | Reason |
| --- | --- |
| Members without 2FA | One phished password gives push access |
| Base permission write or admin for all members | Every account can change every repository |
| Members may make repositories public | History with secrets or internal details leaks |
| Default branch without protection, or force push allowed | Unreviewed code and rewritten history reach users |
| Workflow and agent configuration files without required owner review | A pipeline change decides who can publish |
| Silent or broad bypass of protection rules | The rule exists only on paper |
| Fork pipelines with secrets or write tokens | Any contributor can read the secrets |
| Self-hosted runners on public repositories | Any pull request runs code on your host |
| Personal tokens or shared accounts for automation | Access survives offboarding and cannot be traced |
| Unreviewed third-party and OAuth apps | Broad access to code and secrets outside your control |
| No audit log forwarding and no review | Changes to protection go unnoticed |
| Settings from AI memory without checking the vendor documentation | Names and plan limits change |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · CRA · NIS2 · OpenSSF*
