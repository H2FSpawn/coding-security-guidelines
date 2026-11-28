# Smart Contract Security Rules (Solidity / EVM)

Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Smart Contract Top 10 · CWE Top 25

---

> This file is loaded by `security.md` when Solidity (`.sol`) files, smart-contract deployment
> scripts, or contract test suites (Foundry, Hardhat) are in scope.
> Global security rules always apply — see `security.md`. Off-chain code, key custody and signing
> are covered by `blockchain-security.md`.
> These rules are technical security guidance — not financial, legal or tax advice, and no
> substitute for an independent audit.
> Last reviewed: 2026-11-28

---

## 1. GENERAL RULES

- A deployed contract is **public, permanent and adversarial**: anyone can read the code, call every
  external function in any order, and attack it with borrowed capital (flash loans).
- **ALWAYS** assume every external caller and every external contract is hostile.
- **ALWAYS** keep contracts small and simple — complexity is the main source of exploitable bugs.
- **ALWAYS** reuse maintained, audited libraries (e.g., OpenZeppelin Contracts) instead of writing
  access control, token standards, signature checks or math helpers yourself.
- **NEVER** deploy to mainnet with real value without tests, static analysis and an independent review
  (Section 11).
- **ALWAYS** plan the response to an incident **before** deployment: who can pause, who can upgrade,
  how users are informed (Section 12).

---

## 2. TOOLCHAIN & COMPILER

- **ALWAYS** pin the exact compiler version — no floating pragma (`^0.8.0`) in deployable contracts.
- **ALWAYS** use a current 0.8.x release (checked arithmetic) and read the compiler's known-bugs list
  for the chosen version.
- **ALWAYS** pin library versions in the lock file / remappings and record them in the SBOM.
- **ALWAYS** enable the optimizer settings you tested with — deploy exactly the configuration you audited.
- **ALWAYS** verify the source code on the block explorer after deployment.
- **ALWAYS** add a security contact via NatSpec (`@custom:security-contact`).

```solidity
// ✅ DO — exact compiler version (example version — use the current audited release)
pragma solidity 0.8.28;

// ❌ DON'T — floating pragma: the deployed bytecode depends on whichever compiler was installed
pragma solidity ^0.8.0;
```

---

## 3. ACCESS CONTROL (CWE-284, CWE-862)

- **ALWAYS** protect every state-changing privileged function with an explicit role check.
- **ALWAYS** use two-step ownership transfer (`Ownable2Step`) or role-based access (`AccessControl`).
- **ALWAYS** hand admin, owner and upgrade roles to a **multisig with a timelock** after deployment —
  never leave them on the deployer key (`blockchain-security.md` Section 9.1).
- **NEVER** use `tx.origin` for authorization — it is the original sender, not the caller (phishing via
  intermediate contracts).
- **NEVER** leave `initialize` functions callable by anyone; protect them and disable initializers in
  implementation contracts (Section 9).
- **NEVER** expose unprotected `delegatecall`, `selfdestruct`-like behaviour, or arbitrary external calls
  with user-supplied targets and data.
- **ALWAYS** emit events for every privileged action so monitoring can detect misuse.

```solidity
// ✅ DO — explicit role, two-step ownership
import {Ownable, Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";

contract FeeConfig is Ownable2Step {
    uint256 public feeBps;
    uint256 public constant MAX_FEE_BPS = 500;

    event FeeUpdated(uint256 oldFeeBps, uint256 newFeeBps);
    error FeeTooHigh();

    constructor(address initialOwner) Ownable(initialOwner) {}

    function setFee(uint256 newFeeBps) external onlyOwner {
        if (newFeeBps > MAX_FEE_BPS) revert FeeTooHigh();
        emit FeeUpdated(feeBps, newFeeBps);
        feeBps = newFeeBps;
    }
}
```

```solidity
// ❌ DON'T
function setFee(uint256 newFeeBps) external {        // anyone can call it
    require(tx.origin == owner, "not owner");          // tx.origin — phishable
    feeBps = newFeeBps;                                 // no bounds, no event
}
```

---

## 4. REENTRANCY (CWE-841)

- **ALWAYS** follow **checks → effects → interactions**: validate, update state, then call out.
- **ALWAYS** add a reentrancy guard to functions that transfer value or call untrusted contracts.
- **ALWAYS** consider **cross-function** and **read-only reentrancy** — view functions read by other
  protocols can return inconsistent state during a callback.
- **ALWAYS** treat token transfers as external calls — token hooks (ERC-777, ERC-721/1155 receivers)
  call back into your contract.

```solidity
// ✅ DO — checks, effects, interactions + guard
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

contract Vault is ReentrancyGuard {
    mapping(address => uint256) private balances;

    error InsufficientBalance();
    error TransferFailed();

    function withdraw(uint256 amount) external nonReentrant {
        if (balances[msg.sender] < amount) revert InsufficientBalance();  // checks
        balances[msg.sender] -= amount;                                   // effects
        (bool ok, ) = payable(msg.sender).call{value: amount}("");        // interactions
        if (!ok) revert TransferFailed();
    }
}
```

```solidity
// ❌ DON'T — external call before the state update: the receiver re-enters and withdraws again
function withdraw(uint256 amount) external {
    require(balances[msg.sender] >= amount);
    (bool ok, ) = msg.sender.call{value: amount}("");
    require(ok);
    balances[msg.sender] -= amount;
}
```

---

## 5. EXTERNAL CALLS & TOKEN INTEGRATION (CWE-252, CWE-400)

- **ALWAYS** use `SafeERC20` — some tokens return no value, others return `false` instead of reverting.
- **ALWAYS** measure received amounts (balance before / after) when supporting arbitrary tokens —
  fee-on-transfer and rebasing tokens deliver less than requested.
- **ALWAYS** check the return value of low-level calls.
- **ALWAYS** prefer **pull over push** payments — let users withdraw instead of looping over transfers.
- **NEVER** loop over unbounded, user-growable arrays — gas limits turn them into a permanent DoS.
- **NEVER** use `transfer()` / `send()` for ETH — the fixed 2300 gas stipend breaks with smart-contract
  wallets; use `call` with reentrancy protection.
- **ALWAYS** keep an allowlist of supported tokens when the protocol logic depends on token behaviour.

---

## 6. ARITHMETIC & PRECISION (CWE-190, CWE-682)

- **ALWAYS** rely on 0.8.x checked arithmetic; use `unchecked` only with a documented proof that the
  operation cannot overflow.
- **ALWAYS** multiply before dividing, and define the rounding direction explicitly — round **in
  favour of the protocol** (down on payouts, up on amounts owed).
- **ALWAYS** normalize tokens with different decimals before comparing or combining amounts.
- **ALWAYS** guard against first-depositor / share-inflation attacks in vaults (virtual shares,
  minimum initial deposit).
- **NEVER** cast between signed and unsigned or narrower types without bounds checks (`SafeCast`).

---

## 7. ORACLES & PRICE MANIPULATION (CWE-345)

- **NEVER** use spot prices from a single AMM pool (reserves, `slot0`) for valuation — flash loans move
  them within one transaction.
- **ALWAYS** use a robust price source: a decentralized oracle network or a sufficiently long TWAP.
- **ALWAYS** check freshness, sign and bounds of every oracle answer and revert on stale data.
- **ALWAYS** check sequencer uptime before trusting prices on L2 networks that provide such a feed.
- **ALWAYS** define behaviour for oracle failure (pause, fallback with tighter limits) — never silently
  continue with the last value.

```solidity
// ✅ DO — validate a push-based price feed
interface IPriceFeed {
    function latestRoundData()
        external view returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
}

contract PriceConsumer {
    IPriceFeed public immutable feed;
    uint256 public constant MAX_PRICE_AGE = 1 hours;

    error InvalidPrice();
    error StalePrice();

    constructor(IPriceFeed priceFeed) {
        feed = priceFeed;
    }

    function currentPrice() public view returns (uint256) {
        (, int256 answer, , uint256 updatedAt, ) = feed.latestRoundData();
        if (answer <= 0) revert InvalidPrice();
        if (block.timestamp - updatedAt > MAX_PRICE_AGE) revert StalePrice();
        return uint256(answer);
    }
}
```

---

## 8. SIGNATURES & REPLAY PROTECTION (CWE-294, CWE-347)

- **ALWAYS** use EIP-712 typed data with a domain that includes **chain ID and verifying contract**.
- **ALWAYS** include a **nonce** and a **deadline** in every signed message and consume the nonce on use.
- **ALWAYS** recover signers with a maintained library (`ECDSA`, `SignatureChecker` for contract
  wallets) — raw `ecrecover` returns `address(0)` on failure and accepts malleable signatures.
- **NEVER** accept the same signature on another chain, another contract or a second time.
- **ALWAYS** handle `permit` front-running: a failed `permit` must not block the operation if the
  allowance already exists.

---

## 9. UPGRADEABILITY & PROXIES

- **ALWAYS** decide deliberately: an immutable contract removes the admin-key risk, an upgradeable one
  keeps a way to fix bugs — document why.
- **ALWAYS** call `_disableInitializers()` in the constructor of implementation contracts.
- **ALWAYS** protect `initialize` with the `initializer` modifier and call it in the same transaction
  as the proxy deployment.
- **NEVER** change the order or type of existing storage variables between versions; append only, or
  use namespaced storage (ERC-7201).
- **ALWAYS** authorize upgrades (`_authorizeUpgrade` in UUPS) with the multisig behind a timelock.
- **ALWAYS** run storage-layout checks in CI before every upgrade.

```solidity
// ✅ DO — implementation cannot be initialized by an attacker
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";

contract TreasuryV1 is Initializable {
    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address admin) external initializer {
        // set up roles for `admin`
    }
}
```

---

## 10. FRONT-RUNNING, MEV & RANDOMNESS

- **ALWAYS** let users set slippage limits and deadlines for price-dependent operations.
- **ALWAYS** use commit–reveal or batch mechanisms where transaction ordering would leak value.
- **NEVER** derive randomness from `block.timestamp`, `blockhash`, `block.prevrandao` or other
  validator-influenced values for anything of value — use a verifiable randomness service.
- **NEVER** rely on `block.timestamp` for precision below a few seconds.

---

## 11. TESTING, ANALYSIS & AUDITS

- **ALWAYS** write unit tests for every external function, including **negative tests** for every
  revert condition and access check.
- **ALWAYS** add **fuzz tests** and **invariant tests** (e.g., "total shares always match total assets").
- **ALWAYS** run **fork tests** against real mainnet state for integrations with external protocols.
- **ALWAYS** run static analysis (e.g., Slither) in CI and treat findings as review items.
- **ALWAYS** measure coverage — and remember coverage does not prove the absence of logic errors.
- **ALWAYS** deploy to a testnet first and exercise the full lifecycle, including pause and upgrade.
- **ALWAYS** get an independent audit before significant value is at stake, and consider a bug bounty.
- **NEVER** deploy changes made after the audit without re-review.

---

## 12. DEPLOYMENT & OPERATIONS

- **ALWAYS** deploy with reviewed, versioned deployment scripts — no manual console deployments.
- **ALWAYS** deploy from a hardware wallet and transfer privileges to the multisig in the same run
  (`blockchain-security.md` Section 9.1).
- **ALWAYS** publish deployed addresses in one versioned, reviewed place (repository, documentation).
- **ALWAYS** monitor contracts for unusual calls, large transfers and privileged actions.
- **ALWAYS** implement and test a **pause** (circuit breaker) controlled by the multisig for contracts
  that hold value.
- **ALWAYS** document the incident procedure: pausing, informing users, coordinating with security
  researchers, post-mortem (CRA / NIS2 incident handling, IEC 62443-4-1 practice DM).

---

## 13. AI-ASSISTED CODE — SMART CONTRACT SPECIFIC

- AI models reproduce **outdated patterns**: `SafeMath` on 0.8.x, `transfer()` for ETH, floating
  pragmas, `tx.origin` checks, pre-v5 OpenZeppelin import paths — check every one.
- AI models invent **library functions, interface IDs and contract addresses** — verify against the
  library source and the block explorer.
- **NEVER** deploy AI-generated contract code without the full test and review process in Section 11.
- **ALWAYS** ask for and review the reasoning behind every external call, state change order and
  rounding direction in AI-generated code.
- **NEVER** let an AI agent hold a deployer or admin key, or submit mainnet transactions.

---

## 14. ABSOLUTE DON'TS — SMART CONTRACTS

| ❌ Never | Reason |
| --- | --- |
| Floating pragma in deployable contracts | Unreviewed compiler versions |
| `tx.origin` for authorization | Phishing via intermediate contracts (CWE-284) |
| External call before state update | Reentrancy (CWE-841) |
| Unprotected `initialize` or missing `_disableInitializers()` | Contract takeover |
| Admin / upgrade rights on a single key without timelock | Single point of failure |
| Spot AMM price as oracle | Flash-loan price manipulation |
| Oracle answer without freshness and bounds checks | Stale or manipulated prices |
| Raw `ecrecover` without nonce, deadline and chain ID | Signature replay and malleability (CWE-294) |
| `transfer()` / `send()` for ETH | Breaks with smart-contract wallets |
| Unbounded loops over user-growable arrays | Permanent denial of service (CWE-400) |
| Randomness from block values | Validator-manipulable outcomes |
| Changing storage layout of an upgradeable contract | Storage corruption |
| Mainnet deployment without tests, analysis and review | Irreversible loss of funds |

---

*Maintained by: H2FSpawn*
*Aligned with: IEC 62443-4-1 · IEC 62443-4-2 · OWASP Smart Contract Top 10 · CWE Top 25*
