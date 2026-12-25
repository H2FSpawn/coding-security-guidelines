# Infrastructure Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when infrastructure code is in scope:
> Terraform, Bicep, CloudFormation, Ansible, cloud console configurations (Azure / AWS / GCP),
> network architecture, TLS/PKI, firewall rules, or cloud IAM.
> Global security rules always apply — see `security.md`. Last reviewed: 2026-12-21 (Section 3: 2026-12-23;
> plan and scan steps in Sections 3 and 11: 2026-12-25)

---

## 1. GENERAL RULES

- **ALWAYS** treat infrastructure as code (IaC) — every resource must be defined, versioned, and reviewed in VCS.
- **NEVER** make manual changes directly in cloud consoles or via CLI in production — all changes go through IaC + CI/CD.
- **ALWAYS** apply the principle of **least privilege** to every identity, service account, and role.
- **NEVER** use root accounts or global admin accounts for day-to-day operations.
- **ALWAYS** enforce **MFA** for all human identities — especially privileged accounts.
- **NEVER** expose management interfaces (SSH, RDP, Kubernetes API, database ports) directly to the internet.
- Run **Checkov** or **Trivy** (tfsec has been merged into Trivy) on all IaC in CI/CD — fail on High/Critical findings (Section 11).
- Maintain an **SBOM** and asset inventory for all infrastructure components.
- **ALWAYS** harden hosts, clusters and cloud accounts against a recorded baseline (e.g., CIS Benchmarks) and check them for drift — `system-hardening-security.md`.
- Vendor-managed systems (appliances, NAS, firewalls) may silently revert local changes to system files (sudoers, cron, scripts) during updates. Keep customisations in locations the vendor documents as persistent, re-apply them with an idempotent task at boot, and **verify every custom integration after each update**.

---

## 2. SECRETS & CREDENTIALS IN IaC (CWE-312 / CWE-798)

- **NEVER** hardcode secrets, passwords, API keys, or connection strings in Terraform, Bicep, or CloudFormation files.
- **NEVER** commit Terraform state files to VCS — they contain plaintext secrets.
- **ALWAYS** store state files in encrypted remote backends with access control and versioning.
- **ALWAYS** mark sensitive Terraform outputs with `sensitive = true`.
- Use **Azure Key Vault**, **AWS Secrets Manager**, or **HashiCorp Vault** for all secret injection at runtime.
- Use **ephemeral resources** (Terraform ≥ 1.10) for secrets that must not persist in state.

```hcl
# ✅ DO — Terraform: secret from Azure Key Vault, not hardcoded
data "azurerm_key_vault_secret" "db_password" {
  name         = "my-app-db-password"
  key_vault_id = azurerm_key_vault.main.id
}

resource "azurerm_linux_web_app" "main" {
  app_settings = {
    DB_PASSWORD = data.azurerm_key_vault_secret.db_password.value
  }
}

# ✅ DO — sensitive output
output "connection_string" {
  value     = azurerm_postgresql_flexible_server.main.connection_string
  sensitive = true   # suppressed in CLI output and logs
}

# ❌ DON'T — hardcoded secret
resource "azurerm_linux_web_app" "main" {
  app_settings = {
    DB_PASSWORD = "SuperSecret123!"
  }
}

# ❌ DON'T — state file in VCS
# terraform.tfstate committed to git — contains plaintext secrets
```

```hcl
# ✅ DO — remote encrypted backend (Azure)
terraform {
  backend "azurerm" {
    resource_group_name  = "rg-tfstate"
    storage_account_name = "exampletfstate"
    container_name       = "tfstate"
    key                  = "production.terraform.tfstate"
    # encryption at rest enforced by Azure Storage
  }
}
```

---

## 3. TERRAFORM — IaC SECURITY

- **ALWAYS** pin provider and module versions exactly — never use open ranges or `latest`.
- **ALWAYS** use remote state with locking (Azure Blob, S3 + DynamoDB, Terraform Cloud).
- **NEVER** run `terraform apply` directly in CI without a plan review step.
- Run **`terraform plan`** in CI on every PR — review diff before apply.
- Run **Checkov** or **Trivy** on `terraform plan -out` JSON output in CI — fail on High/Critical.
- Implement **drift detection** — run `terraform plan -refresh-only` on a schedule; alert on unexpected drift.
- **NEVER** disable resource deletion protection on production databases or storage.
- Use **`prevent_destroy = true`** lifecycle rules on critical resources.
- **ALWAYS** manage DNS records in the same code as the resource they point to, so that both are removed
  together — a record left behind allows subdomain takeover (`network-security.md` Section 8).

```hcl
# ✅ DO — pinned provider versions
terraform {
  required_version = ">= 1.9.0, < 2.0.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "= 5.11.0"    # exact pin — the examples in this file use v5 argument names
    }
  }
}

# ✅ DO — prevent_destroy on critical resources
resource "azurerm_postgresql_flexible_server" "main" {
  # ...
  lifecycle {
    prevent_destroy = true
  }
}

# ✅ DO — CI pipeline: plan → scan → apply
# 1. terraform plan -out=tfplan
# 2. terraform show -json tfplan > tfplan.json          (Checkov cannot read the binary plan)
# 3. checkov -f tfplan.json --framework terraform_plan  (full example: Section 11)
# 4. manual approval gate
# 5. terraform apply tfplan

# ❌ DON'T — open version range
required_providers {
  azurerm = {
    source  = "hashicorp/azurerm"
    version = ">= 3.0"   # unpredictable — breaking changes possible
  }
}

# ❌ DON'T — auto-apply without review
terraform apply -auto-approve
```

---

## 4. CLOUD IAM — LEAST PRIVILEGE (CWE-285 / CWE-732)

- **ALWAYS** use **managed identities** (Azure) / **IAM roles** (AWS) / **service accounts** (GCP) — never long-lived static credentials.
- **NEVER** use root (AWS) or Global Administrator (Azure) accounts for automated workloads.
- **NEVER** assign broad built-in roles (`Owner`, `Contributor`, `AdministratorAccess`) to workloads or pipelines.
- Create **custom roles** with only the specific permissions required.
- **NEVER** use wildcard actions (`"*"`) or wildcard resources (`"*"`) in IAM policies for production workloads.
- Enable **Privileged Identity Management (PIM)** (Azure) or **AWS IAM Access Analyzer** for just-in-time access.
- Review and rotate service account keys regularly — prefer keyless authentication where possible.
- **NEVER** share service account credentials between environments (dev / staging / production).

```hcl
# ✅ DO — Azure: custom role with minimal permissions
resource "azurerm_role_definition" "my_app_role" {
  name  = "MyApp-StorageReader"
  scope = azurerm_storage_account.main.id

  permissions {
    actions = [
      "Microsoft.Storage/storageAccounts/blobServices/containers/read",
      "Microsoft.Storage/storageAccounts/blobServices/generateUserDelegationKey/action"
    ]
    not_actions = []
  }
}

resource "azurerm_role_assignment" "my_app" {
  scope                = azurerm_storage_account.main.id
  role_definition_id   = azurerm_role_definition.my_app_role.id
  principal_id         = azurerm_linux_web_app.main.identity[0].principal_id
}

# ❌ DON'T — Owner role on subscription scope
resource "azurerm_role_assignment" "bad" {
  scope                = "/subscriptions/${var.subscription_id}"
  role_definition_name = "Owner"
  principal_id         = azurerm_linux_web_app.main.identity[0].principal_id
}
```

```jsonc
// ❌ DON'T — AWS: wildcard IAM policy
{
  "Effect": "Allow",
  "Action": "*",
  "Resource": "*"
}

// ✅ DO — AWS: scoped IAM policy
{
  "Effect": "Allow",
  "Action": [
    "s3:GetObject",
    "s3:ListBucket"
  ],
  "Resource": [
    "arn:aws:s3:::my-app-bucket",
    "arn:aws:s3:::my-app-bucket/*"
  ]
}
```

---

## 5. NETWORK SECURITY & SEGMENTATION

- **ALWAYS** implement a **default deny-all** posture — allow only explicitly required traffic.
- **NEVER** expose management ports (22/SSH, 3389/RDP, 5432/PostgreSQL, 1433/MSSQL, 27017/MongoDB) to `0.0.0.0/0`.
- Use **private endpoints** for all PaaS services (databases, storage, Key Vault) — disable public network access.
- Implement **network segmentation** — separate tiers (DMZ, application, data) into distinct subnets / VNets / VPCs.
- Use **Network Security Groups (NSG)** / **Security Groups** / **VPC Firewall Rules** with explicit allow rules only.
- Restrict egress traffic — prevent unauthorized data exfiltration and C2 communication.
- Use **Azure Firewall**, **AWS Network Firewall**, or equivalent for centralized egress filtering.
- **NEVER** use `/0` CIDR ranges in inbound rules unless behind a WAF or load balancer.

```hcl
# ✅ DO — Azure NSG: deny all inbound, allow only HTTPS from load balancer
resource "azurerm_network_security_group" "app" {
  name                = "nsg-app"
  location            = var.location
  resource_group_name = var.resource_group_name

  security_rule {
    name                       = "allow-https-from-lb"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "AzureLoadBalancer"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "deny-all-inbound"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

# ✅ DO — private endpoint for Azure SQL (no public access)
resource "azurerm_mssql_server" "main" {
  public_network_access_enabled = false   # disable public access
}

resource "azurerm_private_endpoint" "sql" {
  name                = "pe-sql"
  location            = var.location
  resource_group_name = var.resource_group_name
  subnet_id           = azurerm_subnet.data.id

  private_service_connection {
    name                           = "sql-connection"
    private_connection_resource_id = azurerm_mssql_server.main.id
    subresource_names              = ["sqlServer"]
    is_manual_connection           = false
  }
}

# ❌ DON'T — SSH open to the internet
security_rule {
  name                       = "allow-ssh"
  access                     = "Allow"
  destination_port_range     = "22"
  source_address_prefix      = "0.0.0.0/0"   # internet-wide — never
}
```

---

## 6. TLS / mTLS & CERTIFICATE MANAGEMENT

- **ALWAYS** enforce **TLS 1.2** as minimum — prefer **TLS 1.3**.
- **NEVER** use SSL 3.0, TLS 1.0, or TLS 1.1 — disable them explicitly.
- **NEVER** use self-signed certificates in production — use CA-signed certificates.
- **ALWAYS** validate the full certificate chain, expiry, and hostname on every connection.
- Use **mTLS** for service-to-service communication in zero-trust environments.
- **NEVER** disable certificate validation (`verify=False`, `InsecureSkipVerify: true`, `rejectUnauthorized: false`).
- Automate certificate issuance and renewal with **Let's Encrypt** (ACME), **Azure Managed Certificates**, or internal PKI.
- Monitor certificate expiry — alert at 30 days, rotate before 14 days.
- Store private keys in **HSM-backed** Key Vaults — never on disk or in VCS.
- Use **short-lived certificates** for internal service identities (hours to days).

```hcl
# ✅ DO — Azure App Service: enforce TLS 1.2 minimum
resource "azurerm_linux_web_app" "main" {
  https_only = true

  site_config {
    minimum_tls_version = "1.2"
    http2_enabled       = true
  }
}

# ✅ DO — Azure Key Vault: HSM-backed key for certificate private key
resource "azurerm_key_vault_certificate" "main" {
  name         = "my-app-cert"
  key_vault_id = azurerm_key_vault.main.id

  certificate_policy {
    issuer_parameters { name = "my-ca-issuer" }   # issuer configured in the vault
    key_properties {
      exportable = false          # private key stays in HSM
      key_type   = "RSA"
      key_size   = 4096
      reuse_key  = false
    }
    lifetime_action {
      action { action_type = "AutoRenew" }
      trigger { days_before_expiry = 30 }
    }
    secret_properties { content_type = "application/x-pkcs12" }
    x509_certificate_properties {
      subject            = "CN=my-app.example.com"
      validity_in_months = 12
    }
  }
}

# ❌ DON'T — TLS 1.0 allowed
site_config {
  minimum_tls_version = "1.0"
}

# ❌ DON'T — certificate validation disabled (any language)
# Python:  requests.get(url, verify=False)
# Go:      InsecureSkipVerify: true
# Node.js: rejectUnauthorized: false
# curl:    curl -k https://...
```

---

## 7. ZERO TRUST ARCHITECTURE

- **ALWAYS** design with **"assume breach"** — no implicit trust based on network location.
- **ALWAYS** authenticate and authorize every request explicitly — network perimeter is not a security boundary.
- Implement **microsegmentation** — isolate workloads at the pod, VM, or container level.
- Use **identity-based access** (managed identities, workload identity) — not IP-based trust.
- Enforce **continuous verification** — short-lived tokens, session timeouts, re-authentication for sensitive operations.
- Implement **just-in-time (JIT)** access for privileged operations — no standing admin access.
- Log and monitor **all** access attempts — authenticated and denied.

```hcl
# ✅ DO — Azure: Conditional Access + PIM for JIT admin access
# Defined in Entra ID / Azure AD — no standing Owner/Contributor assignments
# Activate via PIM with approval workflow and time-limited assignment (max 8h)

# ✅ DO — Workload identity for pod-to-Azure-service auth (no credentials)
resource "azurerm_federated_identity_credential" "main" {
  name                = "my-app-workload-identity"
  user_assigned_identity_id = azurerm_user_assigned_identity.main.id
  audience            = ["api://AzureADTokenExchange"]
  issuer              = var.aks_oidc_issuer_url
  subject             = "system:serviceaccount:production:my-app-sa"
}
# → pod authenticates to Azure Key Vault via OIDC — no secrets needed
```

---

## 8. CLOUD STORAGE SECURITY

- **NEVER** create publicly accessible storage buckets / blob containers unless explicitly required and approved.
- **ALWAYS** block public access at the storage account level — not just the container level.
- Enable **soft delete** and **versioning** on all storage accounts.
- Enable **logging** for all storage access — integrate with SIEM.
- **NEVER** use storage account keys directly — use managed identities or SAS tokens with minimal scope and short expiry.
- Enforce **HTTPS only** — disable HTTP access.
- Enable **Azure Defender for Storage** / **AWS Macie** / **GCP SCC** for threat detection.

```hcl
# ✅ DO — Azure Storage Account: hardened configuration
resource "azurerm_storage_account" "main" {
  name                            = "examplemyappstorage"
  resource_group_name             = var.resource_group_name
  location                        = var.location
  account_tier                    = "Standard"
  account_replication_type        = "GRS"

  # Security settings
  https_traffic_only_enabled      = true
  min_tls_version                 = "TLS1_2"
  public_network_access           = "Disabled"     # private endpoint only
  allow_nested_items_to_be_public = false          # no public blobs

  blob_properties {
    delete_retention_policy {
      days = 30                                    # soft delete
    }
    versioning_enabled = true
  }

  network_rules {
    default_action = "Deny"                        # deny all by default
    bypass         = ["AzureServices"]
  }
}

# ❌ DON'T — public storage
resource "azurerm_storage_account" "bad" {
  public_network_access           = "Enabled"
  allow_nested_items_to_be_public = true
  min_tls_version                 = "TLS1_0"
  https_traffic_only_enabled      = false
}
```

---

## 9. ENCRYPTION AT REST & KEY MANAGEMENT

- **ALWAYS** encrypt all data at rest — use platform-managed keys as minimum, customer-managed keys (CMK) for sensitive data.
- **ALWAYS** use **HSM-backed** key stores for CMK (Azure Key Vault Premium / Managed HSM, AWS CloudHSM, GCP Cloud HSM).
- **NEVER** store encryption keys alongside the data they protect.
- Rotate encryption keys on a defined schedule — at minimum annually, or immediately after suspected compromise.
- Enable **key versioning** — retain old versions for decryption of existing data during rotation.
- **NEVER** export private keys from HSMs — use in-place signing and decryption.
- Apply **RBAC** on Key Vault access — separate key management from key usage roles.

```hcl
# ✅ DO — Azure Key Vault: HSM-backed, RBAC-enabled, soft-delete, purge protection
resource "azurerm_key_vault" "main" {
  name                        = "kv-example-myapp-prod"
  location                    = var.location
  resource_group_name         = var.resource_group_name
  tenant_id                   = var.tenant_id
  sku_name                    = "premium"          # HSM-backed

  rbac_authorization_enabled  = true               # RBAC over access policies
  soft_delete_retention_days  = 90
  purge_protection_enabled    = true               # prevents accidental deletion

  network_acls {
    default_action = "Deny"
    bypass         = ["AzureServices"]
  }
}

# ✅ DO — CMK for Azure SQL encryption
resource "azurerm_mssql_server_transparent_data_encryption" "main" {
  server_id        = azurerm_mssql_server.main.id
  key_vault_key_id = azurerm_key_vault_key.sql_cmk.id   # customer-managed key
}

# ❌ DON'T — Key Vault without purge protection
resource "azurerm_key_vault" "bad" {
  sku_name                 = "standard"   # no HSM
  purge_protection_enabled = false        # keys can be permanently deleted
  soft_delete_retention_days = 7
}
```

---

## 10. LOGGING, MONITORING & SIEM

- **ALWAYS** enable diagnostic logging on every cloud resource — forward to a central SIEM.
- **NEVER** disable audit logging — it is required for IEC 62443 and compliance.
- Log all: authentication events, authorization failures, IAM changes, network rule changes, secret access, resource creation/deletion.
- Set **log retention** per compliance requirements — minimum 90 days hot, 1 year cold.
- Configure **alerts** for: failed login attempts, privilege escalation, public storage creation, firewall rule changes, certificate expiry.
- A check that runs on the monitored device cannot report that device's failure — add an **external availability check** for critical systems.
- States that need manual action after a restart (e.g., an encrypted volume or folder without auto-unlock) need an **alert that fires on every cause**, not only on reboot — and automatic updates that reboot count as reboots.
- **NEVER** store logs in the same account/subscription as the resources they monitor — use a dedicated log sink.
- Enable **Microsoft Defender for Cloud** / **AWS Security Hub** / **GCP Security Command Center**.

```hcl
# ✅ DO — Azure: diagnostic settings for Key Vault → Log Analytics
resource "azurerm_monitor_diagnostic_setting" "key_vault" {
  name                       = "diag-kv-to-law"
  target_resource_id         = azurerm_key_vault.main.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.siem.id

  enabled_log {
    category = "AuditEvent"      # all key access and management operations
  }

  enabled_metric {
    category = "AllMetrics"
  }
}

# ✅ DO — alert on public storage account creation
resource "azurerm_monitor_activity_log_alert" "public_storage" {
  name                = "alert-public-storage-created"
  location            = "global"
  resource_group_name = var.resource_group_name
  scopes              = ["/subscriptions/${var.subscription_id}"]

  criteria {
    operation_name = "Microsoft.Storage/storageAccounts/write"
    category       = "Administrative"
  }

  action {
    action_group_id = azurerm_monitor_action_group.security.id
  }
}

# ❌ DON'T — no diagnostic settings (default: no logging)
# ❌ DON'T — logs stored in same subscription as workload
```

---

## 11. CI/CD PIPELINE INFRASTRUCTURE SECURITY

- **NEVER** use long-lived service principal credentials in CI/CD — use **OIDC federated identity** (keyless auth).
- **NEVER** grant CI/CD pipelines `Owner` or `Contributor` at subscription scope — scope to resource group minimum.
- **ALWAYS** use separate service principals / identities per environment (dev / staging / production).
- Require **manual approval gates** before `terraform apply` in production.
- Store pipeline secrets in the platform secret store — **NEVER** in pipeline YAML or environment variables visible in logs.
- Enable **branch protection** — require PR reviews and passing security scans before merge.
- If the platform plan does not offer branch protection, **document the gap** and add compensating measures: a local `pre-push` hook that blocks pushes to the protected branch (it only covers machines where it is installed and is bypassed with `--no-verify` — a guard rail, not a control), the smallest possible set of accounts with write access, and a manual approval step before deploys where the platform offers one.
- Run **Checkov** / **Trivy** on every PR — fail on High/Critical IaC findings, and prove once that the step
  fails (`dependency-security.md` Section 3.2). These calls pass on insecure code (all tested):
  - `trivy config .` reports findings but exits with 0 — add `--exit-code 1`.
  - Checkov knows severities only with a platform API key. Without one, `--check HIGH,CRITICAL` runs no check
    at all and `--hard-fail-on HIGH` never fails. Let every failed check count and exclude single checks by
    ID with a documented reason — or filter by severity with Trivy, which needs no key.
  - Checkov exits with 0 when the plan is binary, damaged, empty or missing — validate the JSON file first.
- Treat plan files like a secret: `tfplan` and its JSON form contain sensitive variables in plain text,
  although the printed plan masks them (tested). **NEVER** upload the JSON form. If a later job applies the
  plan, restrict who can download the artifact and keep it only as long as needed.
- Locally installed plugins, collections or packages can hide failures that a clean CI runner reports. **Reproduce CI conditions locally** before trusting a green local run (e.g., an empty `HOME` or a fresh container).
- **Test and lint with the tool versions production runs** (interpreter, automation engine, runtime). Record the production versions next to the pipeline; a green run on newer tooling does not prove the code works on the older one.

```yaml
# ✅ DO — GitHub Actions: OIDC keyless auth to Azure (no stored credentials)
- name: Azure Login (OIDC — no secrets)
  uses: azure/login@a641126d1b8aa4d1fa005f4f92df94a3a4c4c906  # v3.1.0
  with:
    client-id: ${{ vars.AZURE_CLIENT_ID }}
    tenant-id: ${{ vars.AZURE_TENANT_ID }}
    subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
    # No client-secret — uses OIDC federation

# With hashicorp/setup-terraform set terraform_wrapper: false — the wrapper copies everything a command
# prints, here the sensitive values in the JSON, into a step output
- name: Terraform Plan
  run: |
    terraform plan -out=tfplan
    terraform show -json tfplan > tfplan.json
    jq -e .format_version tfplan.json > /dev/null   # Checkov passes on a damaged or empty file

- name: Checkov Scan
  uses: bridgecrewio/checkov-action@c10e2438743528f9e4549758fad8b7a62052541d  # v12.3136.0
  with:
    file: tfplan.json
    framework: terraform_plan

# Manual approval gate before apply — configured in GitHub Environments

# ❌ DON'T — long-lived client secret in pipeline
- name: Azure Login
  with:
    client-id: ${{ secrets.SP_CLIENT_ID }}
    client-secret: ${{ secrets.SP_CLIENT_SECRET }}   # long-lived — rotate risk
```

### 11.1 Deploying over SSH / SFTP

Learned while replacing a third-party SFTP deploy action on a static website: the action disabled
host key checking, and its `put -r ./dist/*` upload had never deployed the site's `.htaccess`.

- **NEVER** use `StrictHostKeyChecking=no` (or a deploy action that sets it) — a server between the
  runner and the target goes unnoticed and receives every upload. Check third-party deploy actions
  for this before using them.
- **ALWAYS** pin the target's host key in the workflow (`known_hosts` line, one algorithm via
  `HostKeyAlgorithms`) and use `StrictHostKeyChecking=yes`. Fetch the key once with `ssh-keyscan`,
  compare its fingerprint with the provider's documentation or panel where available, and test that a
  wrong key fails (`Host key verification failed`).
- **ALWAYS** write the private key from the secret store to a `0600` temp file that a `trap` removes —
  never echo it. OpenSSH needs a trailing newline after the `END` line (otherwise
  `Load key …: error in libcrypto`); appending one with `printf '%s\n'` is harmless if it already exists.
- **NEVER** rely on `sftp put -r dir/*`: the glob skips dotfiles, so `.htaccess` and similar files
  never reach the server. Upload each top-level entry (`dotglob`), and check in CI that critical
  dotfiles are part of the upload.
- Prefer a short script in the repository over a third-party deploy action — it runs the runner's
  maintained OpenSSH instead of a container image, and the secret only reaches code you reviewed.

```bash
# ✅ DO — deploy step script (run from the workflow with the secret in an env var)
set -euo pipefail
umask 077
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

printf '%s\n' "$SSH_PRIVATE_KEY" > "$work/key"     # trailing newline required by OpenSSH
printf '%s\n' "$KNOWN_HOST" > "$work/known_hosts"  # e.g. "deploy.example.com ssh-ed25519 AAAA…"

shopt -s dotglob nullglob                          # include .htaccess & co.
for entry in dist/*; do
  if [ -d "$entry" ]; then printf 'put -r "%s" "%s/"\n' "$entry" "$REMOTE_PATH"
  else printf 'put "%s" "%s/"\n' "$entry" "$REMOTE_PATH"; fi
done > "$work/batch"

sftp -F /dev/null -b "$work/batch" \
  -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$work/known_hosts" -o GlobalKnownHostsFile=/dev/null \
  -o HostKeyAlgorithms=ssh-ed25519 \
  -o IdentitiesOnly=yes -o IdentityFile="$work/key" \
  "$DEPLOY_USER@$DEPLOY_HOST"

# ❌ DON'T — host key not checked, dotfiles silently skipped
# sftp -o StrictHostKeyChecking=no -b <(echo "put -r ./dist/* /var/www/") user@host
```

### 11.2 Publishing releases

A published release is what others download and build on. Once it is out, it must not be possible to
swap its files or move its tag unnoticed — not by a stolen token, not by a mistake.

- **ALWAYS** enable immutable releases where the platform offers them (GitHub: repository
  **Settings → Releases → Enable release immutability**). After publication the assets and the tag
  are locked, and GitHub creates a signed release attestation. The setting applies only to releases
  published after it was switched on.
- **ALWAYS** create a release as a draft, attach every asset, and publish only then — assets cannot be
  added to a published immutable release. `gh release create <tag> <files>` does this itself: it
  creates a draft, uploads the files, publishes, and deletes the draft if an upload fails.
- **ALWAYS** build release artifacts in CI from the tagged commit, with write permission only in the
  release job, and publish a SHA-256 checksum next to each artifact.
- **ALWAYS** tag only a reviewed commit on the default branch. A faulty immutable release cannot be
  repaired: publish a new version instead.
- **ALWAYS** tell users how to verify a download: the checksum detects damage in transit; the
  attestation also proves that the file belongs to that release of that repository.

```bash
# ✅ DO — verify a downloaded asset against the release attestation (GitHub CLI)
gh release verify-asset v1.2.3 ./my-asset.zip -R owner/repo   # exit code 0 only if the digest is attested
```

---

## 12. AI-ASSISTED CODE — INFRASTRUCTURE SPECIFIC

- AI frequently suggests `source_address_prefix = "0.0.0.0/0"` for NSG rules — **always** restrict to specific CIDRs or service tags.
- AI may suggest `public_network_access_enabled = true` — **always** disable and use private endpoints.
- AI may suggest `purge_protection_enabled = false` on Key Vault — **always** set to `true` in production.
- AI may suggest `sku_name = "standard"` for Key Vault — **always** use `"premium"` (HSM-backed) for production keys.
- AI may suggest open IAM roles (`Owner`, `Contributor`, `"*"`) — **always** create custom least-privilege roles.
- AI may suggest hardcoded secrets in Terraform variables — **always** use Key Vault data sources.
- AI may omit `prevent_destroy` on critical resources — **always** add lifecycle protection.
- AI may suggest `minimum_tls_version = "1.0"` — **always** enforce `"1.2"` minimum.
- AI may omit diagnostic settings — **always** add logging to every resource.
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 13. ABSOLUTE DON'TS — INFRASTRUCTURE

| ❌ Never Do | Reason |
| --- | --- |
| Hardcode secrets in Terraform / Bicep / CloudFormation | Credential exposure (CWE-798) |
| Commit `terraform.tfstate` to VCS | Contains plaintext secrets |
| Use root / Global Admin for automated workloads | Unrestricted access — blast radius |
| Assign `Owner` / `Contributor` / `AdministratorAccess` to workloads | Over-privileged (CWE-732) |
| Use wildcard IAM actions or resources (`"*"`) | Over-privileged (CWE-285) |
| Expose SSH / RDP / DB ports to `0.0.0.0/0` | Direct internet attack surface |
| Enable public network access on databases / storage | Data exposure |
| Create public storage buckets / blob containers | Data exposure |
| Use TLS 1.0 / 1.1 / SSL 3.0 | Broken cryptography (POODLE, BEAST) |
| Disable certificate validation | MitM attack (CWE-295) |
| `StrictHostKeyChecking=no` in deploy pipelines | MitM attack, uploads go to any server (CWE-295) |
| Store private keys on disk or in VCS | Key compromise |
| Use non-HSM Key Vault for production CMK | Key extraction risk |
| Disable `purge_protection` on Key Vault | Accidental / malicious key deletion |
| Use long-lived service principal secrets in CI/CD | Credential theft — use OIDC |
| Run `terraform apply -auto-approve` in production | No change review — config drift |
| Use open version ranges in Terraform providers | Unpredictable breaking changes |
| Make manual changes in cloud console (production) | Config drift — untracked |
| Disable audit logging on any cloud resource | Compliance violation — IEC 62443 |
| Store logs in same account as monitored workload | Log tampering by attacker |
| No alert on IAM / firewall / storage changes | Silent privilege escalation |
| Skip Checkov / Trivy scan in CI/CD | IaC misconfigurations reach production |
| No `prevent_destroy` on production databases | Accidental data loss |
| Share service accounts across environments | Blast radius across dev/prod |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25*
