# Security Policy

## Supported Versions

Only the current **Mainnet v2** release line (`CON2` / Protocol `70017`) receives security updates:

| Version | Network | Supported |
| --- | --- | --- |
| `0.8.x` | Mainnet v2 (`CON2`) | Yes |
| `< 0.8.0` | Legacy / Earlier Releases | No |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities** affecting consensus, cryptography, wallet vaults, P2P networking, or transaction signing.

Instead, report privately using GitHub Private Vulnerability Reporting:

1. Open a private report under the **Security → Advisories** tab on `Orstkhoy/the-coin`: https://github.com/Orstkhoy/the-coin/security/advisories/new

### What to Include

- Affected component (Core Node / Consensus, Explorer / RPC, Desktop Miner, Studio Wallet, Native Android App, or Mobile Wallet)
- Exact version or commit hash
- Clear reproduction steps or minimal proof of concept
- Estimated severity and potential impact

### Scope

High-priority areas include:
- Consensus bugs (chain split, inflation, invalid PoW/difficulty/24h-ceiling bypass, double-spend, Script/SegWit/Taproot validation flaws)
- Cryptographic or wallet-vault flaws (BIP-39/32/84/143 derivation or signing bugs, AES-256-GCM / PBKDF2 key-handling leaks)
- P2P denial-of-service or remote crash vectors against public seed nodes
- Block explorer XSS, injection, or unauthorized RPC exposure

### Non-Custodial Notice

All official wallets in this repository are **100% non-custodial** and generate/sign keys locally on-device. Never share your recovery phrase (mnemonic), raw private key, or encrypted vault password when reporting a bug.
