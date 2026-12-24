# The Coin (`COIN`) — Documentation Hub

Welcome to the **`the-coin`** technical documentation hub. Every specification, architecture diagram, monetary policy schedule, and security policy has a single authoritative home.

## 1. Core Overview, Architecture & Monetary Policy

| Document | Purpose |
| :--- | :--- |
| [**`../README.md`**](../README.md) | Storefront overview, live Mainnet v2 endpoints, downloads, latest release summary, application highlights, and build quickstart |
| [**`ARCHITECTURE.md`**](ARCHITECTURE.md) | System diagram, Rust UTXO consensus core (`CON2` / Protocol `70017`), embedded `redb` MVCC storage, desktop binaries, native Android, and Expo/Rust FFI mobile layout |
| [**`RELAY_BENCHMARK.md`**](RELAY_BENCHMARK.md) | Reproducible private loopback before/after transport and valid-transaction relay benchmarks, queue accounting and memory limits |
| [**`RELEASE_READINESS.md`**](RELEASE_READINESS.md) | Explicit reviewed-tag staging, prior-upgrade verification, protected exact-byte publication and QA gates |
| [**`MONETARY_POLICY.md`**](MONETARY_POLICY.md) | Exact Mainnet v2 consensus parameters, integer subsidy schedule (42,000 COIN nominal cap; smaller rounded scheduled sum) and illustrative emission under the dynamic 24-hour difficulty threshold |
| [**`../CHANGELOG.md`**](../CHANGELOG.md) | Complete release-by-release changelog from `v0.3.0` through the latest shipped tag |

## 2. Contributor, Community & Security

| Document | Purpose |
| :--- | :--- |
| [**`../CONTRIBUTING.md`**](../CONTRIBUTING.md) | Local verification commands (`cargo test`, `cargo clippy`, `mobile/core`, Gradle tests), consensus-safety rules, and pull request workflow |
| [**`../SECURITY.md`**](../SECURITY.md) | Supported Mainnet v2 release line, high-priority vulnerability scope, non-custodial notice, and private GitHub Security Advisory reporting |
| [**`../CODE_OF_CONDUCT.md`**](../CODE_OF_CONDUCT.md) | Community standards and conduct expectations |

## 3. Security Audits & Historical Reports

| Document | Purpose |
| :--- | :--- |
| [**`protocol-audit-v0.7.3.md`**](protocol-audit-v0.7.3.md) | Comprehensive protocol, consensus, cryptography, P2P, and wallet security audit baseline from `v0.7.3` |
