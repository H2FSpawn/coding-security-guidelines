# TLS, Firewall & Network Segmentation Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · IEC 62443-3-3 · OWASP Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when network configuration, TLS,
> firewall rules, network segmentation, network devices, or infrastructure code is in scope.
> Global security rules always apply — see `security.md`.
> Applies to all environments: AWS, Azure, GCP, on-premise, Kubernetes,
> small office and home networks, and hybrid deployments. Last reviewed: 2026-12-21 (Section 8: 2026-12-23;
> key exchange groups in Section 2 and Section 2.1: 2026-12-25;
> Section 5.1: 2026-12-24 — its nftables and iptables rules were tested with network namespaces, nftables 1.1.6
> and iptables 1.8.11 with the nf_tables backend, including the sources that must be rejected; IaC scan in
> Section 9: 2026-12-25)

---

## 1. GENERAL RULES

- **NEVER** transmit sensitive data over unencrypted channels — CWE-319.
- **ALWAYS** enforce TLS 1.2 as the absolute minimum — prefer TLS 1.3 exclusively.
- **NEVER** disable certificate validation in any environment — CWE-295.
- **ALWAYS** apply network segmentation — never place all services in a flat network.
- **NEVER** expose internal services directly to the public internet without a gateway or proxy.
- **ALWAYS** follow a default-deny firewall policy — explicitly allow only required traffic.
- **NEVER** use unencrypted protocols: HTTP, FTP, Telnet, SMTP without STARTTLS, SNMPv1/v2.
- **ALWAYS** enforce mutual TLS (mTLS) for service-to-service communication in production.
- Run **automated network scanning** (e.g., Nmap, Trivy, AWS Security Hub) in the CI/CD pipeline.

---

## 2. TLS CONFIGURATION (CWE-326, CWE-327)

- **ALWAYS** use TLS 1.3 where supported — fall back to TLS 1.2 only when required. BSI TR-02102-2
  (2026-01) recommends TLS 1.2 only until the end of 2031 and DHE cipher suites only until 2029.
- **ALWAYS** enable hybrid post-quantum key exchange where server and TLS library support it: the groups
  `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` accepted by BSI and `X25519MLKEM768` for browsers, then — after a
  `/`, not a `:` — classical groups as fallback (`cryptography-security.md` Section 4). Classical key exchange
  alone is recommended by BSI only until the end of 2031.
- **ALWAYS** use certificates and signature schemes with RSA-PSS or ECDSA — BSI no longer recommends
  the PKCS#1 v1.5 schemes `rsa_pkcs1_*` (since the end of 2025). Prefer ECDSA certificates.
- **NEVER** accept 0-RTT (early data) for anything that changes state — it is not protected against
  replay; BSI does not recommend sending or accepting it.
- **NEVER** enable TLS 1.0 or TLS 1.1 — they are deprecated and cryptographically broken.
- **NEVER** enable SSL 2.0 or SSL 3.0 — they are critically vulnerable (POODLE, DROWN).
- **ALWAYS** use strong cipher suites — disable weak, export-grade, and NULL ciphers.
- **ALWAYS** enable HSTS with a minimum `max-age` of 1 year, `includeSubDomains`, and `preload`.
- **ALWAYS** automate certificate renewal — never allow certificates to expire.
- **NEVER** use self-signed certificates in staging or production — use a trusted CA.
- Enable OCSP stapling only where your CA still operates OCSP — several CAs (e.g., Let's Encrypt in
  2025) have ended OCSP in favour of short-lived certificates and CRLs.

| TLS Version | Status |
| --- | --- |
| TLS 1.3 | ✅ Required (preferred) |
| TLS 1.2 | ✅ Acceptable (fallback only; BSI: until end of 2031) |
| TLS 1.1 | ❌ Never — deprecated RFC 8996 |
| TLS 1.0 | ❌ Never — deprecated RFC 8996 |
| SSL 3.0 | ❌ Never — POODLE vulnerable |
| SSL 2.0 | ❌ Never — critically broken |

| Cipher Suite | Status |
| --- | --- |
| TLS_AES_256_GCM_SHA384 (TLS 1.3) | ✅ Required (BSI-listed) |
| TLS_CHACHA20_POLY1305_SHA256 (TLS 1.3) | ✅ Acceptable — not in BSI TR-02102-2 |
| TLS_AES_128_GCM_SHA256 (TLS 1.3) | ✅ Required (BSI-listed) |
| ECDHE-RSA-AES256-GCM-SHA384 (TLS 1.2) | ✅ Acceptable |
| ECDHE-RSA-AES128-GCM-SHA256 (TLS 1.2) | ✅ Acceptable |
| RC4, DES, 3DES, NULL, EXPORT ciphers | ❌ Never |
| RSA key exchange (no forward secrecy) | ❌ Never |

```nginx
# ✅ DO — Nginx: TLS 1.3 + 1.2 only, strong ciphers, HSTS, OCSP
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;

    ssl_certificate     /etc/ssl/certs/example.com.pem;
    ssl_certificate_key /etc/ssl/private/example.com.key;

    ssl_protocols TLSv1.2 TLSv1.3;
    # ssl_ciphers applies to TLS 1.2 only — TLS 1.3 suites are configured separately and are all strong
    ssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256';
    # hybrid post-quantum groups, after the "/" classical ones for old clients (cryptography-security.md Section 4)
    ssl_ecdh_curve SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519MLKEM768/prime256v1:secp384r1:X25519;
    ssl_early_data off;   # no 0-RTT: early data can be replayed
    ssl_prefer_server_ciphers on;
    ssl_session_timeout 1d;
    ssl_session_cache shared:SSL:50m;
    ssl_session_tickets off;

    # OCSP stapling only if your CA still runs OCSP (Let's Encrypt ended OCSP in 2025);
    # it then needs a resolver — prefer your own over public third-party DNS.

    # HSTS — 1 year, includeSubDomains, preload
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;

}

server {
    listen 80;
    listen [::]:80;
    return 301 https://$host$request_uri;
}

# ❌ DON'T
ssl_protocols TLSv1 TLSv1.1 TLSv1.2;  # TLS 1.0/1.1 enabled
ssl_ciphers ALL;                         # all ciphers including broken ones
```

```apache
# ✅ DO — Apache: TLS hardening
SSLEngine on
SSLProtocol -all +TLSv1.2 +TLSv1.3
# applies to TLS 1.2 only; TLS 1.3 suites would be set with "SSLCipherSuite TLSv1.3 …" (defaults are strong)
SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256
SSLHonorCipherOrder on
SSLSessionTickets off
# SSLUseStapling only if your CA still operates OCSP
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"

# ❌ DON'T
SSLProtocol all          # enables SSLv3, TLS 1.0, TLS 1.1
SSLCipherSuite DEFAULT   # includes weak ciphers
```

```python
# ✅ DO — Python: enforce TLS with certificate validation
import ssl
import urllib.request

context = ssl.create_default_context()
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.verify_mode = ssl.CERT_REQUIRED
context.check_hostname = True

with urllib.request.urlopen("https://api.example.com", context=context) as response:
    data = response.read()

# ✅ DO — requests library: always verify certificates
import requests
response = requests.get("https://api.example.com", verify=True, timeout=10)

# ❌ DON'T
response = requests.get("https://api.example.com", verify=False)  # disables cert validation
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
```

```javascript
// ✅ DO — Node.js: enforce TLS with certificate validation
import https from "https";
import tls from "tls";

const options = {
  hostname: "api.example.com",
  port: 443,
  path: "/endpoint",
  method: "GET",
  minVersion: "TLSv1.2",
  rejectUnauthorized: true,  // always true
};

const req = https.request(options, (res) => { /* … */ });

// ❌ DON'T
const options = {
  rejectUnauthorized: false,  // disables certificate validation — CWE-295
};

process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";  // disables globally — never use
```

```csharp
// ✅ DO — .NET: enforce TLS 1.2+ with certificate validation
using System.Net.Http;
using System.Net.Security;
using System.Security.Authentication;

var handler = new HttpClientHandler
{
    SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
    ServerCertificateCustomValidationCallback = null,  // use default validation
};
var client = new HttpClient(handler);

// ❌ DON'T
var handler = new HttpClientHandler
{
    ServerCertificateCustomValidationCallback = (_, _, _, _) => true,  // bypasses validation
    SslProtocols = SslProtocols.Ssl3 | SslProtocols.Tls,              // broken protocols
};
```

### 2.1 Clients that do not check the certificate by default

A client has to check two things: that a trusted CA issued the certificate, and that it was issued for the
host the client connects to. Some check only the first or neither until you configure it, and nothing tells
you. Anyone on the network path can then read and change the connection (CWE-295, CWE-297).

| Client | Checks by default | Full check |
| --- | --- | --- |
| nginx as a proxy to an HTTPS backend | Nothing | `proxy_ssl_verify on;` with `proxy_ssl_trusted_certificate` |
| Python `smtplib`, `imaplib`, `poplib`, `ftplib` | Nothing | `context=ssl.create_default_context()` (`python-security.md` Section 10) |
| Fluent Bit outputs | The CA, not the host name | `tls.verify_hostname: on` (`logging-security.md` Section 5) |
| PostgreSQL clients (libpq) | Nothing | `sslmode=verify-full`; other databases: `sql-security.md` Section 10 |

- **ALWAYS** prove that the check works: point the client to `wrong.host.badssl.com` (trusted CA, other host
  name) and to `self-signed.badssl.com`, with test data only. Both connections must fail, and one to a server
  with a correct certificate must succeed. That is how the first three rows were tested (nginx 1.31.11,
  Python 3.14 and 3.15, Fluent Bit 5.2.1); the last one follows the PostgreSQL documentation.

```nginx
# ✅ DO — Nginx: check the certificate of the backend
location / {
    proxy_pass https://backend.internal.example.com;
    proxy_ssl_server_name on;                 # send the host name (SNI)
    proxy_ssl_verify on;                      # default: off
    proxy_ssl_trusted_certificate /etc/nginx/ca/internal-ca.crt;
    proxy_ssl_verify_depth 2;                 # the default 1 rejects chains with two intermediate CAs
}

# ❌ DON'T — encrypted, but any certificate is accepted
location / {
    proxy_pass https://backend.internal.example.com;
}
```

---

## 3. CERTIFICATE MANAGEMENT

- **ALWAYS** automate certificate issuance and renewal — use cert-manager (Kubernetes), ACM (AWS), or Let's Encrypt with auto-renewal.
- **NEVER** use wildcard certificates for internal service-to-service communication — use per-service certificates.
- **ALWAYS** monitor certificate expiry — alert at 30 days, 14 days, and 7 days before expiry.
- **ALWAYS** use a minimum RSA key size of 3072 bits (BSI TR-02102: ≥ 3000) — prefer ECDSA P-256 / P-384
  certificates. Replace RSA-2048 certificates at their next renewal.
- **NEVER** reuse private keys across services or environments.
- **ALWAYS** store private keys in a secrets manager or HSM — never on disk unencrypted.
- **ALWAYS** implement Certificate Transparency (CT) log monitoring.

```yaml
# ✅ DO — Kubernetes: cert-manager with Let's Encrypt (ACME)
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: api-tls
  namespace: production
spec:
  secretName: api-tls-secret
  duration: 2160h    # 90 days
  renewBefore: 720h  # renew 30 days before expiry
  issuerRef:
    name: letsencrypt-prod
    kind: ClusterIssuer
  dnsNames:
    - api.example.com
---
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: letsencrypt-prod
spec:
  acme:
    server: https://acme-v02.api.letsencrypt.org/directory
    email: security@example.com
    privateKeySecretRef:
      name: letsencrypt-prod-key
    solvers:
      - http01:
          ingress:
            class: nginx

# ❌ DON'T — self-signed certificate in production
apiVersion: v1
kind: Secret
metadata:
  name: api-tls-secret
type: kubernetes.io/tls
data:
  tls.crt: <self-signed-base64>
  tls.key: <private-key-base64>
```

- A shared enrollment or registration secret (agent enrollment, device onboarding) protects nothing
  if the client sends it before verifying the server. **ALWAYS** make the client verify the server
  certificate first — chain to a pinned CA and the name or address it connects to in the
  subjectAltName (IP addresses as `IP:` entries). Set this up **before** the first clients enroll:
  verification only takes effect during enrollment, so clients enrolled earlier gain nothing until
  they enroll again.

```bash
# ✅ DO — check that only the right CA and the right address are accepted (OpenSSL 1.1.0+)
openssl s_client -connect 10.0.0.20:8443 -CAfile enroll-ca.pem -verify_ip 10.0.0.20 \
  -verify_return_error </dev/null      # must succeed
openssl s_client -connect 10.0.0.20:8443 -CAfile other-ca.pem -verify_ip 10.0.0.20 \
  -verify_return_error </dev/null      # must fail: unknown CA
openssl s_client -connect 10.0.0.20:8443 -CAfile enroll-ca.pem -verify_ip 10.0.0.21 \
  -verify_return_error </dev/null      # must fail: address not in subjectAltName
```

---

## 4. MUTUAL TLS (mTLS) — SERVICE-TO-SERVICE

- **ALWAYS** enforce mTLS for all service-to-service communication in production.
- **NEVER** rely on network-level trust alone for internal service authentication.
- **ALWAYS** use a service mesh (Istio, Linkerd) or explicit mTLS configuration for microservices.
- **ALWAYS** rotate service certificates automatically — use short-lived certificates (24–72 hours).
- **NEVER** disable mTLS for "internal" services — insider threats and lateral movement are real risks.
- **ALWAYS** issue client certificates from a **private CA** you control. Public CAs are ending TLS
  client authentication because browser root programs require separate server and client PKIs
  (Let's Encrypt stopped issuing certificates with the client authentication EKU in 2026). A setup
  that uses public server certificates as client certificates breaks at the next renewal.

```yaml
# ✅ DO — Istio: enforce strict mTLS across the entire mesh
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata:
  name: default
  namespace: production
spec:
  mtls:
    mode: STRICT  # STRICT — never PERMISSIVE in production

# ❌ DON'T
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata:
  name: default
  namespace: production
spec:
  mtls:
    mode: PERMISSIVE  # allows plaintext — never in production
```

```python
# ✅ DO — Python gRPC: mTLS client + server
import grpc

# Server
server_credentials = grpc.ssl_server_credentials(
    [(open("server.key", "rb").read(), open("server.crt", "rb").read())],
    root_certificates=open("ca.crt", "rb").read(),
    require_client_auth=True,  # enforce mTLS
)
server.add_secure_port("[::]:50051", server_credentials)

# Client
channel_credentials = grpc.ssl_channel_credentials(
    root_certificates=open("ca.crt", "rb").read(),
    private_key=open("client.key", "rb").read(),
    certificate_chain=open("client.crt", "rb").read(),
)
channel = grpc.secure_channel("service:50051", channel_credentials)

# ❌ DON'T
server.add_insecure_port("[::]:50051")
channel = grpc.insecure_channel("service:50051")
```

---

## 5. FIREWALL RULES & DEFAULT-DENY POLICY

- **ALWAYS** apply a default-deny policy — block all traffic and explicitly allow only what is required.
- **NEVER** use `0.0.0.0/0` as a source for inbound rules on sensitive ports.
- **NEVER** expose management ports (SSH: 22, RDP: 3389, database ports) to the public internet.
- **ALWAYS** restrict database access to the application subnet only — never expose databases publicly.
- **ALWAYS** use separate security groups / NSGs per service tier (web, app, database).
- **NEVER** use a single security group for all services.
- **ALWAYS** audit firewall rules regularly and remove unused rules.

| Port / Service | Allowed Source | Notes |
| --- | --- | --- |
| 443 (HTTPS) | `0.0.0.0/0` | Public-facing only via load balancer |
| 80 (HTTP) | `0.0.0.0/0` | Redirect to HTTPS only — block all other traffic |
| 22 (SSH) | Bastion host IP only | Never `0.0.0.0/0` |
| 3389 (RDP) | Bastion host IP only | Never `0.0.0.0/0` |
| 5432 / 3306 / 1433 (DB) | App subnet CIDR only | Never public |
| 6379 (Redis) | App subnet CIDR only | Never public |
| 9200 (Elasticsearch) | App subnet CIDR only | Never public |
| 2379 / 2380 (etcd) | Control plane only | Never public |

```hcl
# ✅ DO — Terraform: AWS Security Group — default deny, explicit allow
resource "aws_security_group" "app" {
  name        = "app-sg"
  description = "Application tier security group"
  vpc_id      = var.vpc_id

  ingress {
    description     = "HTTPS from load balancer only"
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id]  # only from ALB
  }

  egress {
    description = "Allow outbound to DB subnet only"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = [var.db_subnet_cidr]
  }

  # No default egress 0.0.0.0/0 — explicit only
}

# ❌ DON'T — open ingress from anywhere
resource "aws_security_group_rule" "allow_all" {
  type        = "ingress"
  from_port   = 0
  to_port     = 65535
  protocol    = "-1"
  cidr_blocks = ["0.0.0.0/0"]  # all ports from anywhere
  security_group_id = aws_security_group.app.id
}
```

```yaml
# ✅ DO — Kubernetes: NetworkPolicy — default deny all, explicit allow
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: production
spec:
  podSelector: {}  # applies to all pods
  policyTypes:
    - Ingress
    - Egress
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-api-to-db
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: postgres
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: api-server
      ports:
        - protocol: TCP
          port: 5432

# ❌ DON'T — no NetworkPolicy = all pods can communicate with all pods
```

### 5.1 Source-address allowlists behind NAT, VPN hubs and relays

An allowlist of source addresses — a firewall rule, a service ACL, the "allowed addresses" of a
management interface — only works if the target sees the addresses on the list. VPN hubs and relays,
NAT gateways, load balancers and proxies often rewrite the source address (masquerade, SNAT): every
client behind them then arrives with the address of the device in between.

- **Before** building an allowlist, **ALWAYS** check which source address arrives **at the target** —
  in its connection table (`conntrack -L`), a packet capture or the service's access log. The
  configuration of the hub does not tell you; a single uplink rule such as `masquerade` on the
  outgoing interface also rewrites traffic into the internal network when both leave through it.
- **NEVER** repair an allowlist that does not match by adding the address of the hub, relay or
  gateway. That admits every client of the hub, the hub itself and anyone who takes it over — the
  list then checks the path, not the client.
- **ALWAYS** route instead of translating client traffic into internal networks: exempt it from
  source NAT on the hub (the exception comes **before** the masquerade rule), masquerade only traffic
  to the internet, and add a return route for the client network where the target sends its
  replies — on the target or on its gateway. Without that route the replies are lost; a target with
  reverse path filtering drops the requests outright. On a stateful gateway, check that the
  asymmetric path is not dropped as invalid.
- Where the source address cannot be kept (provider or cloud NAT, shared egress), the address no
  longer identifies a client. **ALWAYS** authenticate clients on the service itself (mutual TLS,
  personal accounts with MFA) and treat the address filter as an additional layer only
  (`security.md` Section 3.8).
- Behind HTTP reverse proxies, take the client address only from the proxy you trust
  (`api-security.md` Section 5).
- **ALWAYS** test an allowlist with sources that must be rejected — another client of the same hub
  and the hub itself — not only with the client that must get in.

```nftables
# ✅ DO — nftables on the VPN hub: traffic into the internal network keeps the client's address
define vpn_clients  = 10.99.0.0/24   # placeholders — use your own networks and interface
define internal_net = 10.10.20.0/24
define uplink       = "eth0"         # LAN and internet leave here: the interface alone cannot tell them apart

table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr $vpn_clients ip daddr $internal_net accept   # no NAT into the internal network — first
    ip saddr $vpn_clients oifname $uplink masquerade      # NAT for everything else (internet)
  }
}
# Return route on the target or its gateway:  ip route add 10.99.0.0/24 via <hub's internal address>
# iptables: insert the exception before the MASQUERADE rule (-I, not -A):
#   iptables -t nat -I POSTROUTING 1 -s 10.99.0.0/24 -d 10.10.20.0/24 -j RETURN

# ❌ DON'T — masquerade all client traffic, then allow the hub's address on the target
table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr $vpn_clients oifname $uplink masquerade      # internal targets see only the hub
  }
}
```

---

## 6. NETWORK SEGMENTATION

- **ALWAYS** segment networks into tiers: DMZ, application, database, management.
- **NEVER** place databases or internal services in the same subnet as public-facing services.
- **ALWAYS** use private subnets for application and database tiers — no public IP addresses.
- **ALWAYS** route outbound internet traffic through a NAT Gateway — never assign public IPs to app/DB instances.
- **ALWAYS** use VPC peering or Private Link for cross-account/cross-service communication — never route through the public internet.
- **NEVER** allow unrestricted lateral movement between services within the same network tier.

```hcl
# ✅ DO — Terraform: VPC with public, private app, and private DB subnets
resource "aws_vpc" "main" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.0.1.0/24"
  map_public_ip_on_launch = false  # never auto-assign public IPs
}

resource "aws_subnet" "private_app" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.2.0/24"
}

resource "aws_subnet" "private_db" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.3.0/24"
}

# NAT Gateway for outbound internet from private subnets
resource "aws_nat_gateway" "main" {
  allocation_id = aws_eip.nat.id
  subnet_id     = aws_subnet.public.id
}

# ❌ DON'T — single flat subnet for everything
resource "aws_subnet" "everything" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.0.0.0/16"
  map_public_ip_on_launch = true  # all instances get public IPs
}
```

### 6.1 File-sharing protocols (SMB/NFS)

NAS systems and file servers often hold the most sensitive data in a small network (client files,
backups) and are reached from many segments. Their defaults favour compatibility over security.

- **NEVER** enable SMB1. Set the minimum protocol to SMB2 and prefer SMB3.
- **ALWAYS** enforce SMB3 transport encryption on servers holding personal or confidential data.
  "Client defined" means unencrypted in practice: macOS and Windows do not request encryption on
  their own. On Samba the parameter is `server smb encrypt = required` (Samba 4.14+, global or per
  share — check with `testparm -s`); NAS appliances usually expose it as a transport encryption
  setting in their SMB service options.
- With enforced encryption, signing is implied (AES-GCM authenticates every message). Where
  encryption cannot be enforced, require signing at least (`server signing = mandatory`) —
  unsigned SMB allows relay and man-in-the-middle attacks.
- **Before enforcing**, inventory every client. On Samba, `smbstatus -b` lists protocol version
  and encryption per session — but only for current sessions. Clients that connect briefly
  (scanners writing to a folder, nightly backup jobs) are missing and must be tested separately.
  Device documentation often does not state SMB3 encryption support: test with a real scan or
  backup run instead of assuming.
- **Verify** per client after the change: Samba `smbstatus -b` (column `Encryption`), macOS
  `smbutil statshares -a` (`SMB_CURR_ENCRYPT_ALGORITHM`), Linux `/proc/fs/cifs/DebugData`
  (`encrypted`). The Linux CIFS client follows server-required encryption; the mount option
  `seal` enforces it from the client side.
- Restrict TCP 445 and NFS ports by firewall to the segments and hosts that need them.
  **NEVER** expose SMB or NFS to the internet — remote access goes through a VPN.
- Grant service accounts (home automation, backup software, scanners) access only to their own
  share — an account that only needs a backup folder gets "no access" on all other shares.
- After tightening a setting on a shared service (enforcing encryption, raising the minimum protocol
  version), a single connection or write test is not enough. **ALWAYS** watch the dependent clients
  for several days — scheduled jobs (backups, sync), their task logs and the client kernel log.
  Stricter settings change resource use (CPU, memory, buffer sizes) and can fail only under load or
  after long uptime. Make sure failures of those jobs raise an alert through a path that is known to
  work (`logging-security.md` Section 7).

### 6.2 Services at the boundary: time, name resolution, updates

An isolated segment still needs a few services from outside. Provide them **at the boundary** instead
of opening paths through it: one controlled host talks to the outside on behalf of all devices behind
it — a local NTP server for time, a local DNS resolver for name resolution, a proxy or package mirror
for updates. In industrial networks this is established practice: a patch server in the DMZ fetches
updates, and the control systems only ever connect to it (zones and conduits, IEC 62443-3-2:2020 ZCR 3).

A correct clock is a security requirement (IEC 62443-3-3:2013 SR 2.11 — timestamps, time
synchronisation and protection of the time source):

- Certificate validation checks validity dates: with a wrong clock a device rejects valid certificates
  (updates and connections fail) or accepts expired ones.
- Replay protection in signed or encrypted protocols relies on timestamps; one-time codes and token
  expiry depend on them as well.
- Log entries of different devices can only be correlated in an incident when their clocks agree.

Rules:

- **Before** isolating a host, device or segment from the internet, **ALWAYS** check where it gets its
  time, names and updates from, and provide each at the boundary.
- **ALWAYS** give every segment a trusted local time source (the router or another local host,
  synchronised from several upstream servers), and allow only that host to reach external NTP servers.
- Point systems to it by configuration (DHCP option, device settings). For devices with a hard-coded
  server, redirect their NTP requests to it (destination NAT on UDP 123). Devices that take their time
  only from a vendor cloud need a separate solution — document it.
- With a default-drop input policy on the router, **ALWAYS** add an explicit allow rule for the
  services it offers (NTP, DNS), scoped to the internal segments, and verify from a client that they
  answer. Otherwise clients silently fall back to external servers from DHCP or firmware defaults,
  which defeats the egress block.
- **ALWAYS** check what each device actually synchronises with, not only what is configured, and
  monitor clock drift on systems that matter.

### 6.3 Client isolation in wireless and IoT segments

Client isolation (client-to-client forwarding off, bridge horizon, private VLAN) limits lateral
movement — and also blocks local connections that devices need among themselves, such as a
controller reading a sensor over the network or a hub talking to its devices. Such failures rarely
show up on the network; the device silently falls back to a default behaviour.

- **Before** enabling isolation, **ALWAYS** list device pairs that talk to each other locally;
  afterwards, check the device apps and logs for "offline" or fallback messages.
- **ALWAYS** allow each required pair explicitly (by address, both directions, plus the broadcast or
  multicast traffic it needs for discovery) instead of disabling isolation for the whole segment.
- If such an exception matches dynamically created interfaces or addresses, **ALWAYS** make sure the
  match is updated automatically and check it after changes — a filter that no longer matches can
  silently fail open.

---

## 7. NETWORK DEVICES & MANAGEMENT INTERFACES

Routers, switches, access points and wireless controllers enforce the segmentation above. Their own
management interfaces are a common weak spot: factory defaults favour easy setup, and many devices
stay in service long after the vendor stopped updating them.

- **ALWAYS** keep an inventory of every managed network device with firmware version, latest vendor
  version and support status (asset inventory — CRA, IEC 62443-2-1:2024).
- A device that no longer receives security updates stays only on an isolated management network,
  with every management service it does not need turned off, and gets a replacement date. **ALWAYS**
  treat a device as end-of-life regardless of the vendor's status when its management interface
  offers only plain HTTP, has no user name, or sends the stored password back to the browser.
- **ALWAYS** check whether a management API sends credentials in clear text — several network
  operating systems do so on their plain API port. Use the TLS variant with a certificate on the
  device, allow only TLS 1.2+, restrict the service to the addresses of its clients (check which
  addresses actually arrive — Section 5.1), and disable the plain service once all clients have
  switched. Remove address allowances for hosts no longer in operation.
- **NEVER** leave SNMPv1/v2c enabled with default communities (`public`, `private`) — a write
  community lets anyone on the network change the configuration. Disable SNMP where nothing polls it;
  otherwise use SNMPv3 with SHA-2 authentication and AES privacy, and remove factory SNMPv3 users.
- **ALWAYS** disable TFTP, Telnet and other unauthenticated management or file services on network
  devices, and **re-check all of the above after every firmware update** — updates can change
  defaults.
- **ALWAYS** enable mutual authentication between a central controller and its managed devices (e.g.,
  wireless controller and access points): the device pins the controller's certificate, the controller
  accepts only devices with a certificate it issued. Otherwise any device on the management network can
  join and receive the configuration, including network keys.
- When introducing such a requirement, **ALWAYS** enroll every managed device first, verify each one,
  and only then enforce it — enforcing first locks out unenrolled devices. Make the change with an
  automatic rollback (safe mode or timed revert) where the device offers one.
- **ALWAYS** download firmware only from the vendor's own download host over HTTPS. Record source URL,
  size and SHA-256 at download time, and verify the vendor's checksum or signature before flashing
  where one is published — where none is, the recorded hash at least proves later which file was
  flashed. Read the upgrade notes for changed security defaults and forbidden downgrade paths before
  the maintenance window.
- Integrations and monitoring tools log in with their own least-privilege account, never with the
  device's administrator account (`home-assistant-security.md` Section 2).

---

## 8. DNS SECURITY

- **ALWAYS** enable DNSSEC on all public-facing domains.
- **NEVER** use public DNS resolvers for internal service discovery — use private DNS zones.
- **ALWAYS** implement DNS-over-HTTPS (DoH) or DNS-over-TLS (DoT) for internal resolvers.
- **ALWAYS** monitor for DNS hijacking and unauthorized zone transfers.
- **NEVER** allow zone transfers (`AXFR`) to unauthorized hosts.
- **ALWAYS** set short TTLs on records that may need rapid failover.
- **ALWAYS** monitor the expiry of every domain you own, renew automatically, and keep the registrar
  account protected with MFA and a contact address that does not depend on the domain itself. After
  expiry, someone else can register the name and receive its web traffic and e-mail — including
  password resets for every account registered with an address at that domain.
- **ALWAYS** keep a domain registered as long as anything still refers to it: e-mail addresses of
  accounts (registries, hosting, app stores, package registries), links, script sources, API
  endpoints, redirects.
- **ALWAYS** remove DNS records **before** the resource they point to is deleted. A `CNAME` to a
  released cloud or hosting name, or an `NS` delegation to a deleted zone, lets someone else claim the
  name and serve content under your domain (subdomain takeover). Put "remove DNS entry" on
  the decommissioning checklist and manage records in the same IaC as the resource, or use alias
  records that follow the resource's lifecycle where the provider offers them.
- **ALWAYS** check your zones regularly for records that point to resources that no longer exist.
  References: [OWASP WSTG-CONF-08 Test for Subdomain Takeover](https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/08-Subdomain_Takeover),
  [Microsoft: Prevent dangling DNS entries](https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover),
  [AWS: Protection from dangling delegation records](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/protection-from-dangling-dns.html).

```hcl
# ✅ DO — Terraform: AWS Route53 private hosted zone for internal services
resource "aws_route53_zone" "internal" {
  name = "internal.example.com"

  vpc {
    vpc_id = aws_vpc.main.id
  }
  # private = true by default when vpc block is present
}

resource "aws_route53_record" "db" {
  zone_id = aws_route53_zone.internal.zone_id
  name    = "db.internal.example.com"
  type    = "A"
  ttl     = 60
  records = [aws_instance.db.private_ip]
}

# ❌ DON'T — using public DNS for internal service discovery
resource "aws_route53_record" "db_public" {
  zone_id = aws_route53_zone.public.zone_id
  name    = "db.example.com"
  type    = "A"
  ttl     = 300
  records = [aws_instance.db.public_ip]  # DB exposed via public DNS
}
```

---

## 9. SECURE INFRASTRUCTURE AS CODE (IaC)

- **ALWAYS** scan IaC templates for misconfigurations before deployment — use Checkov, Trivy, or KICS.
- **NEVER** hardcode IP addresses, secrets, or credentials in IaC files — use variables and secrets managers.
- **ALWAYS** enforce least privilege in IAM roles and policies defined in IaC.
- **ALWAYS** enable versioning and state locking on Terraform state files.
- **NEVER** store Terraform state files locally or in unencrypted storage.
- **ALWAYS** use remote state with encryption (e.g., S3 + KMS + DynamoDB lock).

```hcl
# ✅ DO — Terraform: encrypted remote state with locking
terraform {
  backend "s3" {
    bucket         = "mycompany-terraform-state"
    key            = "production/network/terraform.tfstate"
    region         = "eu-central-1"
    encrypt        = true
    kms_key_id     = "arn:aws:kms:eu-central-1:123456789:key/abc-123"
    dynamodb_table = "terraform-state-lock"
  }
}

# ❌ DON'T — local state, no encryption, no locking
terraform {
  backend "local" {
    path = "terraform.tfstate"
  }
}
```

```bash
# ✅ DO — scan IaC before deployment in CI/CD
checkov -d . --framework terraform                      # severity options need a platform API key
trivy config . --severity HIGH,CRITICAL --exit-code 1   # without --exit-code, findings pass
```

---

## 10. AI-ASSISTED CODE — NETWORK SPECIFIC

- AI frequently suggests `verify=False` or `rejectUnauthorized: false` for "quick fixes" — **never** disable certificate validation.
- AI may suggest `0.0.0.0/0` ingress rules for simplicity — **always** restrict to the minimum required source.
- AI may generate flat network configurations — **always** enforce subnet segmentation per tier.
- AI may omit NetworkPolicy in Kubernetes manifests — **always** add default-deny NetworkPolicies.
- AI may suggest `ssl_protocols all` in Nginx configs — **always** restrict to TLS 1.2 and TLS 1.3 only.
- AI may suggest `PERMISSIVE` mTLS mode in Istio — **always** use `STRICT` in production.
- AI may omit HSTS headers — **always** add `Strict-Transport-Security` with preload.
- AI may suggest an egress block for an IoT or OT segment without local NTP and DNS — **always**
  provide those services at the boundary first (Section 6.2).
- AI may suggest masquerading all VPN client traffic and allowing the hub's address on the target —
  **always** exempt internal destinations from NAT and allow the client addresses (Section 5.1).
- Record AI assistance in version control, not in code comments: a `Co-Authored-By:` trailer naming
  the AI tool on commits with AI-generated changes, never stripped or blocked (`security.md` Section 4).

---

## 11. ABSOLUTE DON'TS — NETWORK SECURITY

| ❌ Never Use | Reason |
| --- | --- |
| TLS 1.0 / TLS 1.1 / SSL 3.0 / SSL 2.0 | Cryptographically broken — deprecated RFC 8996 |
| `verify=False` / `rejectUnauthorized: false` | Disables certificate validation (CWE-295) |
| Self-signed certificates in staging/production | No chain of trust — undetectable MITM |
| Wildcard firewall rules `0.0.0.0/0` on sensitive ports | Unrestricted access to internal services |
| Allowing a NAT or VPN hub's address in an allowlist meant for its clients | Every client of the hub, and the hub itself, gets access |
| Database ports exposed to the public internet | Direct database compromise |
| SSH / RDP exposed to `0.0.0.0/0` | Brute force and unauthorized access |
| Flat network — no subnet segmentation | Unrestricted lateral movement |
| No default-deny NetworkPolicy in Kubernetes | All pods can reach all pods |
| Plaintext protocols (HTTP, FTP, Telnet) | Credential and data interception (CWE-319) |
| SMB1, or SMB shares with personal data where encryption is left to the client | Data interception and relay attacks (CWE-319) |
| SMB or NFS exposed to the internet | Direct access to file servers, wormable services |
| mTLS `PERMISSIVE` mode in production | Allows unencrypted service-to-service traffic |
| Public IPs on database or application instances | Direct internet exposure of internal services |
| Unencrypted Terraform state | Secrets and infrastructure details exposed |
| Hardcoded IPs or secrets in IaC | Credential exposure in version control |
| No certificate expiry monitoring | Unexpected outages and trust failures |
| DNS zone transfers to unauthorized hosts | Full DNS zone enumeration |
| No DNSSEC on public domains | DNS spoofing and hijacking |
| Letting a domain expire that accounts or links still use | Takeover of e-mail, password resets and traffic |
| DNS records left pointing to deleted resources | Subdomain takeover |
| SNMPv1/v2c with default communities, TFTP on network devices | Anyone on the network reads or changes the configuration |
| Management APIs that send credentials in clear text | Administrator credentials intercepted (CWE-319) |
| Controllers that accept any managed device | Rogue device receives configuration and network keys |
| Enrollment secrets sent before the server certificate is verified | Secret handed to an impersonated server (CWE-295) |
| Isolating a segment without a local time source | Certificate checks, replay protection and log correlation fail |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25*
