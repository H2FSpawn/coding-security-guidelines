# Blockchain, Crypto Wallet & DeFi Data Security Rules

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25 · GDPR

---

> This file is loaded by `security.md` when code handles wallet addresses, blockchain RPC or
> indexer APIs, token, price or DeFi protocol data, crypto portfolio tracking, private keys,
> seed phrases, or transaction signing.
> Global security rules always apply — see `security.md`.
> Scope: applications that read blockchain data (portfolio trackers, dashboards, tax exports),
> applications that build or submit transactions (dApps, bots, relayers, wallets), and the custody
> of keys used by developers and operators. Smart-contract code itself is covered by
> `smart-contract-security.md`.
> These rules are technical security guidance — not financial, legal or tax advice.
> Last reviewed: 2026-12-01

---

## 1. GENERAL RULES

- **NEVER** store, log, transmit or process private keys or seed phrases in an application whose
  purpose is to read data — a tracker needs public addresses only.
- **ALWAYS** treat wallet addresses linked to a user account as **personal data** (GDPR Art. 4(1)).
- **ALWAYS** treat every value from a chain, RPC node, indexer or price API as **untrusted input** —
  token names, symbols, metadata URLs and prices can be set by an attacker.
- **ALWAYS** calculate amounts with exact arithmetic — never with binary floating point.
- **ALWAYS** keep provider API keys on the server; never ship them to the browser.
- **ALWAYS** validate addresses per chain before storing or querying them.
- **ALWAYS** separate keys by role and protect each according to the value it controls (Section 9).
- **NEVER** let an application sign anything the user has not seen and confirmed in their own wallet.

---

## 2. PRIVATE KEYS & SEED PHRASES (CWE-321, CWE-312, CWE-798)

A leaked private key or seed phrase means **immediate, irreversible loss of funds** — there is no
chargeback and no rotation that recovers stolen assets.

- **NEVER** ask users for a seed phrase or private key — no "import wallet" field in a tracker or
  dApp. The only exception is an application that *is* a wallet, and then Section 9.6 applies.
- **NEVER** store keys or seed phrases in the database, `.env`, config files, logs, backups or
  browser storage.
- **NEVER** paste a seed phrase or private key into an AI tool, a chat, an issue or a test fixture.
- **NEVER** generate wallets with an AI agent or in development code and then fund them.
- **ALWAYS** use a hardware wallet or multisig for any key that controls real funds or contract
  privileges (Section 9).
- **ALWAYS** use throwaway keys on a **testnet** for development and tests — never mainnet keys,
  not even "empty" ones.
- **ALWAYS** add secret-scanning rules for key material (hex private keys, BIP-39 word lists, keystore
  JSON) to the pre-commit hook and CI.

```python
# ❌ DON'T — a tracker endpoint that accepts key material
class WalletImport(BaseModel):
    address: str
    private_key: str          # never — read-only tracking needs the public address only
    seed_phrase: str | None   # never
```

---

## 3. WALLET ADDRESSES AS PERSONAL DATA (GDPR)

An address on its own is pseudonymous. Once it is linked to an account, the public ledger reveals
that person's **entire transaction history, balances and counterparties** — past and future.

- **ALWAYS** enforce ownership on every wallet query — a user sees only their own wallets (BOLA,
  see `api-security.md`).
- **NEVER** log full addresses together with a user identifier; log a shortened form or an internal ID.
- **ALWAYS** delete addresses, labels, snapshots and derived data when the account is deleted
  (GDPR Art. 17) — use `ON DELETE CASCADE` or an explicit deletion job.
- **ALWAYS** include addresses and derived portfolio data in data exports for access requests
  (GDPR Art. 15 / 20).
- **ALWAYS** keep labels optional and free of real names — users tend to write "Salary account Max".
- **ALWAYS** encrypt database backups that contain addresses and balances.
- **ALWAYS** mention in the privacy notice which providers receive addresses (Section 7).

```python
# ✅ DO — Python: shorten addresses before logging
def mask_address(address: str) -> str:
    """Return a shortened address for logs — enough to debug, not enough to link."""
    return f"{address[:6]}…{address[-4:]}" if len(address) > 12 else "***"

logger.info("wallet.sync.completed", wallet_id=str(wallet.id), address=mask_address(wallet.address))
```

```python
# ❌ DON'T — full address next to the user's e-mail
logger.info(f"Synced {wallet.address} for {user.email}")
```

---

## 4. ADDRESS & INPUT VALIDATION (CWE-20)

### 4.1 The address format identifies the family — not the chain

Each address family has its own encoding. Decoding (length, version byte, checksum) tells the
families apart reliably — a regular expression alone does not.

| Family | Format | Checksum |
| --- | --- | --- |
| EVM (Ethereum, Arbitrum, Base, Optimism, Polygon, BNB Chain, Avalanche C-Chain, …) | `0x` + 40 hex characters | EIP-55, only when mixed case |
| Bitcoin | `1…` P2PKH, `3…` P2SH (Base58Check); `bc1q…` SegWit (Bech32); `bc1p…` Taproot (Bech32m) | yes |
| Solana | Base58, decodes to exactly 32 bytes (usually 32–44 characters) | **none** |
| Tron | `T…`, Base58Check, 34 characters | yes |
| Cosmos SDK chains | Bech32 with a chain prefix (`cosmos1…`, `osmo1…`, …) | yes |
| Cardano | `addr1…` (Bech32) | yes |
| XRP Ledger | `r…`, Base58Check with its own alphabet | yes |
| Litecoin / Dogecoin | `L…` / `M…` / `ltc1…` resp. `D…` | yes |

Three pitfalls:

- **EVM chains cannot be told apart by address.** The same address is valid on every EVM chain.
  A smart-contract wallet (e.g., a multisig) usually exists only on the chain where it was deployed —
  funds sent to the same address on another chain can be lost.
- **Solana has no checksum.** Every 32-byte value is a valid address, so a typo produces another
  valid address. Do not reject off-curve addresses — program-derived addresses are off-curve by design.
- **Mainnet vs. testnet.** Bitcoin encodes the network in the prefix (`tb1…`, `m…`, `n…`, `2…` are
  testnet); EVM chains only differ by chain ID.

### 4.2 Rules

- **ALWAYS** let the user select the chain explicitly, and validate the address against **that
  chain's** rules — reject a mismatch (e.g., a Bitcoin address for `chain=ethereum`). Auto-detection may
  suggest a family, never decide silently.
- **ALWAYS** validate the chain against an allowlist of supported chains.
- **ALWAYS** store chain and address together, preferably as a **CAIP-10** account ID
  (`eip155:1:0xAb…`, `eip155:8453:0xAb…`), and put the uniqueness constraint on that value —
  not on the address alone.
- **ALWAYS** store addresses in one canonical form (EVM: checksummed; Bech32: lowercase).
- **ALWAYS** reject mixed-case EVM addresses whose EIP-55 checksum fails — they are typos or
  manipulated input.
- **ALWAYS** limit the input length before decoding.
- **NEVER** implement checksum algorithms yourself — EIP-55 needs Keccak-256, which is **not**
  Python's `hashlib.sha3_256`. Use a maintained library and verify it first
  (`ai-agent-security.md` Section 7).
- **ALWAYS** test every address library against the official test vectors (EIP-55, BIP173, BIP350)
  before relying on it. Two findings from testing these guidelines:
  - `eth_utils.is_address()` (6.0.0) accepts mixed-case addresses with an **invalid** checksum;
    only `is_checksum_address()` rejects them.
  - `bech32` 1.2.0 (PyPI) predates BIP350 and **rejects valid Taproot addresses** (`bc1p…`).
- In Python, `eth-utils` needs a Keccak backend (`eth-hash[pycryptodome]`); without it every
  checksum call fails at runtime.

### 4.3 Example

```python
# ✅ DO — Python: validate the address for the selected chain and return a CAIP-10 account ID
# Libraries (verify before use): base58, bitcoin-utils (BIP173 + BIP350 reference code), eth-utils
import re
from dataclasses import dataclass
from enum import StrEnum

import base58
from bitcoinutils.bech32 import decode as segwit_decode
from eth_utils import is_checksum_address, to_checksum_address
from pydantic import BaseModel, Field, model_validator


class AddressFamily(StrEnum):
    EVM = "evm"
    BITCOIN = "bitcoin"
    SOLANA = "solana"


@dataclass(frozen=True)
class ChainSpec:
    caip2: str             # CAIP-2 chain ID
    family: AddressFamily


SUPPORTED_CHAINS: dict[str, ChainSpec] = {
    "ethereum": ChainSpec("eip155:1", AddressFamily.EVM),
    "optimism": ChainSpec("eip155:10", AddressFamily.EVM),
    "polygon": ChainSpec("eip155:137", AddressFamily.EVM),
    "base": ChainSpec("eip155:8453", AddressFamily.EVM),
    "arbitrum": ChainSpec("eip155:42161", AddressFamily.EVM),
    "bitcoin": ChainSpec("bip122:000000000019d6689c085ae165831e93", AddressFamily.BITCOIN),
    "solana": ChainSpec("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", AddressFamily.SOLANA),
}

MAX_ADDRESS_LENGTH = 100
EVM_PATTERN = re.compile(r"0x[0-9a-fA-F]{40}")
BTC_MAINNET_VERSIONS = frozenset({0x00, 0x05})  # P2PKH "1…", P2SH "3…"


def normalize_evm(address: str) -> str:
    if not EVM_PATTERN.fullmatch(address):
        raise ValueError("Not an EVM address")
    hex_part = address[2:]
    if hex_part not in (hex_part.lower(), hex_part.upper()) and not is_checksum_address(address):
        raise ValueError("Invalid EIP-55 checksum")
    return to_checksum_address(address)


def normalize_bitcoin(address: str) -> str:
    if address[:3].lower() == "bc1":
        witness_version, _ = segwit_decode("bc", address)  # rejects mixed case and wrong variant
        if witness_version is None:
            raise ValueError("Invalid Bech32/Bech32m address")
        return address.lower()
    try:
        payload = base58.b58decode_check(address)
    except ValueError:
        raise ValueError("Invalid Base58Check address") from None
    if len(payload) != 21 or payload[0] not in BTC_MAINNET_VERSIONS:
        raise ValueError("Not a Bitcoin mainnet address")  # testnet, Tron, Litecoin, …
    return address


def normalize_solana(address: str) -> str:
    try:
        raw = base58.b58decode(address)
    except ValueError:
        raise ValueError("Invalid Base58") from None
    if len(raw) != 32 or base58.b58encode(raw).decode() != address:
        raise ValueError("Not a Solana address")
    return address  # no checksum exists — warn users to double-check


NORMALIZERS = {
    AddressFamily.EVM: normalize_evm,
    AddressFamily.BITCOIN: normalize_bitcoin,
    AddressFamily.SOLANA: normalize_solana,
}


class WalletCreate(BaseModel):
    """Input schema for adding a wallet — public address only, chain chosen explicitly."""

    chain: str
    address: str = Field(max_length=MAX_ADDRESS_LENGTH)
    label: str = Field(default="", max_length=100)

    @model_validator(mode="after")
    def validate_address_for_chain(self) -> "WalletCreate":
        spec = SUPPORTED_CHAINS.get(self.chain)
        if spec is None:
            raise ValueError("Unsupported chain")
        self.address = NORMALIZERS[spec.family](self.address.strip())
        return self

    @property
    def account_id(self) -> str:
        """CAIP-10 account ID — store it with a UNIQUE constraint."""
        return f"{SUPPORTED_CHAINS[self.chain].caip2}:{self.address}"
```

In TypeScript, `viem` covers the EVM family. For the other families use the same structure —
explicit chain, one normalizer per family, CAIP-10 output — with an encoding library that passes
the BIP173 / BIP350 test vectors.

```typescript
// ✅ DO — TypeScript (viem): strict validation, canonical form
import { getAddress, isAddress } from "viem";

export function normalizeEvmAddress(input: string): string {
  const value = input.trim();
  if (!isAddress(value, { strict: true })) {
    throw new Error("Invalid EVM address");
  }
  return getAddress(value); // EIP-55 checksummed
}
```

---

## 5. UNTRUSTED ON-CHAIN & API DATA (CWE-79, CWE-918, CWE-345)

Anyone can deploy a token with any name, symbol and metadata, and send it to any address
("airdrop spam"). Prices of illiquid tokens can be moved with little capital.

- **ALWAYS** output-encode token names, symbols and metadata like user input — they can contain
  HTML, scripts, look-alike Unicode or phishing URLs.
- **NEVER** render token metadata with `dangerouslySetInnerHTML`, `set:html`, `|safe` or `innerHTML`.
- **ALWAYS** allow only `https:` URLs from token metadata, and render them as plain text or with
  `rel="noopener noreferrer"` — never auto-open them.
- **NEVER** fetch URLs from token metadata on the server (SSRF) — logos and metadata only from
  allowlisted hosts.
- **ALWAYS** identify tokens by **chain + contract address**, never by symbol — "USDC" can be any contract.
- **ALWAYS** mark tokens without a verified source (allowlist / reputable token list) and exclude
  them from portfolio totals by default.
- **ALWAYS** validate API and RPC responses against a schema and reject what does not fit.
- **ALWAYS** set timeouts, limit retries and treat stale data as stale — show the data timestamp
  instead of silently presenting old values as current.
- **ALWAYS** apply sanity bounds to prices and balances (e.g., price jump > X % within one sync →
  flag, do not overwrite).

```python
# ✅ DO — Python: schema-validate a price API response and reject implausible values
from decimal import Decimal
from pydantic import BaseModel, Field, ValidationError


class PricePoint(BaseModel):
    """One price quote from an external API — untrusted until validated."""

    token_address: str = Field(pattern=r"^0x[0-9a-fA-F]{40}$")
    price_usd: Decimal = Field(ge=0, le=Decimal("10000000"))
    timestamp: int = Field(gt=0)


def parse_price(payload: dict) -> PricePoint | None:
    try:
        return PricePoint.model_validate(payload)
    except ValidationError:
        logger.warning("price.response.rejected", provider="defillama")
        return None
```

```tsx
// ✅ DO — React: token data is escaped by default, links are checked
function toSafeHttpsUrl(value?: string): string | undefined {
  if (!value) return undefined;
  try {
    const url = new URL(value);
    return url.protocol === "https:" ? url.href : undefined;
  } catch {
    return undefined; // malformed URL from token metadata
  }
}

function TokenLink({ symbol, website }: { symbol: string; website?: string }) {
  const safeUrl = toSafeHttpsUrl(website);
  return safeUrl
    ? <a href={safeUrl} target="_blank" rel="noopener noreferrer">{symbol}</a>
    : <span>{symbol}</span>;
}

// ❌ DON'T — attacker-controlled token name rendered as HTML
<span dangerouslySetInnerHTML={{ __html: token.name }} />
```

---

## 6. AMOUNTS & NUMERIC PRECISION (CWE-681, CWE-190)

Token amounts are integers in base units (e.g., wei) with up to 78 decimal digits (uint256).
`float` / JavaScript `Number` silently lose precision above 2^53.

- **NEVER** use `float` (Python) or `Number` (JavaScript) for balances, prices or calculations.
- **ALWAYS** keep raw on-chain amounts as integers (`int` in Python, `bigint` in TypeScript) and
  convert to decimal units only with exact arithmetic.
- **ALWAYS** take token decimals from a trusted source and bound-check them (0–36).
- **ALWAYS** store raw amounts as `NUMERIC(78, 0)` and decimal values as `NUMERIC` with an explicit
  scale — never as `FLOAT` / `DOUBLE`.
- **ALWAYS** serialize amounts in JSON **as strings**; convert to `Number` only for display.
- **ALWAYS** define the rounding mode explicitly for reports and tax exports.

```python
# ✅ DO — Python: exact conversion of base units
from decimal import Decimal, localcontext


def to_token_amount(raw_amount: int, decimals: int) -> Decimal:
    """Convert an on-chain integer amount to token units without precision loss."""
    if not 0 <= decimals <= 36:
        raise ValueError("Implausible token decimals")
    with localcontext() as ctx:
        ctx.prec = 80  # default precision (28) would round uint256 values
        return Decimal(raw_amount).scaleb(-decimals)
```

```python
# ❌ DON'T
balance = int(raw_hex, 16) / 10 ** 18      # float division — precision lost
amount = Column(Float)                      # rounding errors in the database
```

---

## 7. RPC, INDEXER & PRICE PROVIDERS (PRIVACY & SUPPLY CHAIN)

Every query tells the provider **which addresses belong together** and, via the server IP,
who is asking.

- **ALWAYS** keep provider API keys (RPC, indexer, price, explorer) server-side and scoped to the
  minimum (read-only, domain/IP restriction where offered).
- **NEVER** put provider keys into frontend environment variables — Vite exposes every `VITE_*`
  variable in the browser bundle; the same applies to `NEXT_PUBLIC_*` and `PUBLIC_*`.
- **ALWAYS** list every provider that receives addresses in the privacy notice and check whether a
  data processing agreement (GDPR Art. 28) is needed.
- **ALWAYS** query only the addresses and chains that are needed; avoid sending all of a user's
  addresses in one request when the provider does not need them together.
- **ALWAYS** use HTTPS endpoints with certificate validation (see `network-security.md`).
- **ALWAYS** plan for provider failure: cache last known values, show their age, and do not
  silently switch to an unverified fallback provider.
- Consider an own node or a privacy-preserving endpoint when address linkage is a concern.

```bash
# ❌ DON'T — the key ends up in the public JavaScript bundle
VITE_ANKR_API_KEY=abc123

# ✅ DO — key only in the backend environment; the frontend calls your own API
ANKR_API_KEY=            # backend .env, injected at runtime
```

---

## 8. NOTIFICATIONS & BOTS (e.g., Telegram)

- **ALWAYS** treat the bot token as a secret (see `secrets-security.md`) and rotate it on exposure.
- **ALWAYS** restrict a bot to an allowlist of chat IDs — anyone can message a public bot.
- **ALWAYS** verify incoming webhooks (Telegram: compare the `X-Telegram-Bot-Api-Secret-Token`
  header with constant-time comparison) **before** parsing the body.
- **ALWAYS** compare secrets as bytes — `hmac.compare_digest()` raises `TypeError` on non-ASCII
  strings, which turns a forged header into a server error instead of a rejection.
- **ALWAYS** validate the update against a schema — a body that is not the expected JSON object must
  return 400, not crash the handler.
- **ALWAYS** keep notification content minimal — no full addresses, no full portfolio values in
  group chats or on lock screens.

```python
# ✅ DO — FastAPI: verify Telegram webhook secret and chat allowlist
import hmac
from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, ValidationError


class TelegramChat(BaseModel):
    model_config = ConfigDict(strict=True)
    id: int


class TelegramMessage(BaseModel):
    chat: TelegramChat


class TelegramUpdate(BaseModel):
    """Only the fields this bot relies on; Telegram's other fields are ignored."""

    update_id: int
    message: TelegramMessage | None = None


async def verify_telegram_update(request: Request) -> TelegramUpdate:
    received = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "").encode()
    expected = settings.telegram_webhook_secret.encode()
    if not hmac.compare_digest(received, expected):   # bytes: safe for any header value
        raise HTTPException(status_code=403)
    try:
        update = TelegramUpdate.model_validate_json(await request.body())
    except ValidationError:
        raise HTTPException(status_code=400) from None
    if update.message is None or update.message.chat.id not in settings.telegram_allowed_chat_ids:
        raise HTTPException(status_code=403)
    return update
```

---

## 9. KEY CUSTODY & SIGNING

A read-only application must not gain signing capability "on the side". Any feature that signs or
sends transactions is a new security-critical component: threat model (STRIDE), second review.

### 9.1 Separate keys by role

Every key gets exactly one role. The protection follows the value and the privileges the key controls —
not convenience.

| Role | Typical use | Required custody |
| --- | --- | --- |
| Development / test | Local development, CI, automated tests | Testnet only, throwaway, never funded on mainnet |
| Operational hot wallet | Bots, relayers, keepers, gas payment | Dedicated key per service, minimal float, spending limits, monitoring (Section 9.5) |
| Deployer | Deploying contracts | Hardware wallet; transfer ownership and privileges right after deployment |
| Admin / owner / upgrade | Pausing, upgrades, parameter changes, minting | Multisig with independent signers on hardware wallets, plus timelock (`smart-contract-security.md`) |
| Treasury / long-term holdings | Reserves, personal savings | Cold storage: hardware wallet or multisig, offline seed backup |

- **NEVER** reuse a key across roles, environments (test / production) or projects.
- **NEVER** keep more on a hot wallet than the operational float it needs for a short period.
- **ALWAYS** document which address holds which role, who controls it, and how to rotate it.

### 9.2 Hardware wallets & seed backups

- **ALWAYS** buy hardware wallets directly from the manufacturer or an authorized reseller — tampered
  or pre-initialized devices are a known attack.
- **ALWAYS** generate the seed **on the device**; reject any device that ships with a seed or a
  recovery card already filled in.
- **NEVER** type a seed phrase into a computer, phone, website, password manager or AI tool —
  recovery happens on the hardware device itself.
- **ALWAYS** back up the seed offline (paper or metal), in at least two separate secure locations.
- **NEVER** photograph a seed, store it in cloud storage, e-mail, chat or a synced password manager.
- **ALWAYS** protect the device with a PIN; consider an additional BIP-39 passphrase stored
  separately from the seed.
- **ALWAYS** test the recovery once with a small amount before storing significant value.
- **ALWAYS** update firmware only through the manufacturer's official tool, which verifies the
  firmware signature.

### 9.3 Signing safely — no blind signing

Most losses do not come from stolen keys but from users signing something they did not understand.

- **NEVER** blind-sign — if the device cannot display what is being signed in readable form, do not sign.
- **ALWAYS** verify on the **device display** (not only in the browser): chain, target contract,
  function, amounts, recipient.
- **ALWAYS** treat typed-data signatures (EIP-712) as transactions: `permit`, `Permit2`, orders and
  `setApprovalForAll` can hand over the full balance without an on-chain transaction from you.
- **ALWAYS** check the EIP-712 domain (name, chain ID, verifying contract) against the expected values.
- **NEVER** sign messages on sites reached via ads, direct messages, airdrop announcements or AI answers.
- **ALWAYS** open dApps from bookmarks or a verified list of URLs — never from search results (ads
  imitate official sites), e-mail or social-media links.
- **ALWAYS** use a dedicated browser profile for signing, with no extensions other than the wallet —
  extensions can read and alter page content and transaction requests.
- **ALWAYS** use a separate wallet with limited funds for interacting with new or unaudited contracts.
- **NEVER** grant an unlimited token approval when a dApp requests one — edit the amount to what the
  transaction needs, or reject. A signature on a hardware wallet does not limit what an approval allows.
- **ALWAYS** review and revoke outdated token approvals regularly — via the token-approval checker of
  the chain's block explorer or a widely used revocation tool, reached through a verified URL. Fake
  revocation sites are a common lure; a revocation is itself a transaction, verify it on the device.
- **ALWAYS** send a small test transfer first when sending to an address for the first time, and
  confirm its arrival before sending the rest.
- **NEVER** interact with tokens or NFTs you did not request (airdrop spam) — do not sell, approve or
  transfer them, and do not open the links in their names or metadata; hide them in the wallet instead.

### 9.4 Applications that build transactions

- **ALWAYS** let the user sign in **their own wallet** through the standard provider interface
  (EIP-1193); the application only prepares the transaction.
- **NEVER** request unlimited token approvals — approve the exact amount needed.
- **ALWAYS** show the decoded transaction (contract, function, amounts, chain) before requesting a signature.
- **ALWAYS** check the connected chain ID before every signature request and refuse on mismatch.
- **ALWAYS** set slippage limits and deadlines for swaps; consider protected transaction submission
  against front-running where value justifies it.
- **ALWAYS** simulate transactions before submitting where tooling allows.
- **ALWAYS** take contract addresses from a reviewed, versioned configuration — verified against the
  protocol's official documentation and a block explorer, never from a search result, chat or AI answer.

```typescript
// ✅ DO — TypeScript (viem): exact approval on the expected chain only
import { erc20Abi, type WalletClient } from "viem";

export async function approveExact(
  wallet: WalletClient,
  token: `0x${string}`,
  spender: `0x${string}`,
  amount: bigint,
  expectedChainId: number,
): Promise<`0x${string}`> {
  const chainId = await wallet.getChainId();
  if (chainId !== expectedChainId) {
    throw new Error("Wrong network — refusing to request a signature");
  }
  if (amount <= 0n) {
    throw new Error("Approval amount must be positive");
  }
  const [account] = await wallet.getAddresses();
  return wallet.writeContract({
    account,
    chain: wallet.chain,
    address: token,
    abi: erc20Abi,
    functionName: "approve",
    args: [spender, amount],
  });
}
```

```typescript
// ❌ DON'T — unlimited approval, no chain check
import { maxUint256 } from "viem";

const [account] = await wallet.getAddresses();
await wallet.writeContract({
  account,
  chain: wallet.chain,          // whatever network the wallet happens to be on
  address: token,
  abi: erc20Abi,
  functionName: "approve",
  args: [spender, maxUint256],  // the spender can move the entire balance, forever
});
```

### 9.5 Server-side keys (bots, relayers, keepers)

- **ONLY** hold keys on a server when automation is unavoidable — and never for a treasury or admin role.
- **ALWAYS** keep server keys in a KMS or HSM with non-exportable keys where the platform supports
  the curve (e.g., secp256k1); otherwise in a secrets manager, never in a committed file.
- **ALWAYS** enforce limits outside the key: maximum value per transaction and per day, allowlisted
  target contracts and functions, rate limits.
- **ALWAYS** monitor the address and alert on unexpected transactions, balance drops or nonce gaps.
- **ALWAYS** have a tested procedure to revoke the key's privileges and move remaining funds.

### 9.6 Building a wallet

A wallet is the highest-risk category in this file — get an independent security review before release.

- **ALWAYS** generate seeds with a CSPRNG through a maintained, audited library — never custom code.
- **ALWAYS** store key material only in the platform's secure storage (secure enclave, OS keystore),
  encrypted and bound to the device.
- **NEVER** transmit, log or include key material in analytics, crash reports or automatic cloud backups.
- **ALWAYS** clear the clipboard after copying a seed or address, and block screenshots on seed screens.
- **ALWAYS** show the full recipient address and require explicit confirmation for every transaction.

---

## 10. AI-ASSISTED CODE — BLOCKCHAIN SPECIFIC

- AI models invent **contract addresses, ABIs, chain IDs and API endpoints** that look valid —
  verify every one against official documentation and a block explorer.
- Web3 libraries are a **preferred slopsquatting and typosquatting target** — fake packages that
  steal keys have been published under names close to `ethers`, `web3` and wallet SDKs. Apply the
  checklist in `ai-agent-security.md` Section 7 without exception.
- **NEVER** give an AI agent access to a machine or browser profile with a funded wallet.
- **NEVER** let AI-generated code use `float` for amounts or `Number()` on raw balances — check
  every arithmetic path.
- **ALWAYS** check that AI-generated validation uses a real checksum function, not only a regex.
- **NEVER** ask an AI to "check", derive from or recover a seed phrase or private key — it is then disclosed.
- **NEVER** let an AI agent sign, submit or approve transactions on mainnet.

---

## 11. REGULATORY & LIABILITY NOTE

- These rules are technical security guidance. They are **not** financial, legal or tax advice and
  do not replace an audit.
- A self-hosted tracker or a non-custodial tool for personal use is generally **not** a
  crypto-asset service under MiCA, and DAC8 reporting obligations address crypto-asset service providers.
- This changes when an application is offered to other people and holds or transfers assets on
  their behalf, executes trades, or gives investment advice — obtain legal advice before launch.
- GDPR applies as soon as addresses of other people are processed (Section 3).

---

## 12. ABSOLUTE DON'TS — BLOCKCHAIN & CRYPTO

| ❌ Never | Reason |
| --- | --- |
| Private keys or seed phrases in code, DB, `.env`, logs or prompts | Irreversible loss of funds (CWE-312, CWE-798) |
| "Import wallet via seed phrase" in a read-only app | Unnecessary key exposure |
| Mainnet keys in development or tests | Funds at risk through test tooling |
| `float` / `Number` for balances and prices | Precision loss (CWE-681) |
| Token names or metadata rendered as HTML | XSS via attacker-controlled tokens (CWE-79) |
| Identifying tokens by symbol | Spoofed tokens with familiar symbols |
| Server-side fetch of URLs from token metadata | SSRF (CWE-918) |
| Provider API keys in `VITE_*` / `NEXT_PUBLIC_*` variables | Key exposed in the browser bundle |
| Full addresses with user identifiers in logs | GDPR violation, deanonymization |
| Hand-written EIP-55 checksum with `hashlib.sha3_256` | Wrong algorithm — SHA3 is not Keccak-256 |
| Generic "is address" check treated as checksum validation | Typos and manipulated addresses accepted |
| Validating an address without the explicitly selected chain | Cross-chain mix-ups, lost funds |
| Uniqueness constraint on the address alone | Same EVM address on several chains collides |
| Unlimited token approvals | Full balance at risk if the contract is compromised |
| Contract addresses taken from AI output unverified | Funds sent to attacker-controlled contracts |
| Blind signing or signing without checking the device display | Drainer signatures, approval phishing |
| Admin, owner or upgrade rights on a single key | Single point of failure for the whole protocol |
| Seed phrase typed into a computer, photographed or stored in the cloud | Remote theft of all funds |
| Hot wallet holding more than its operational float | Avoidable loss on compromise |
| One key reused across roles, projects or environments | Blast radius expansion |
| AI agent allowed to sign or submit mainnet transactions | Irreversible actions by an injectable actor |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Top 10 · CWE Top 25 · GDPR*
