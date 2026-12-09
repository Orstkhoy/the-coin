//! Official LedgerHQ Bitcoin & Wallet Policy stack integrated into The Coin (COIN).
//!
//! Combines upstream Apache-2.0 modules from:
//! - `LedgerHQ/app-bitcoin` (`bitcoin_client_rs` / `ledger_bitcoin_client`):
//!   `WalletPolicy` (BIP-388), `WalletPubKey`, `PsbtV2Maps`, `ClientCommandInterpreter`,
//!   `BitcoinClient`, `bip327` MuSig2, `sortedmulti_a`, `paranoid_client` address checks.
//! - `LedgerHQ/vanadium` (`apps/bitcoin`):
//!   BIP-370 `PsbtV2`, `fastpsbt` zero-copy reader + BIP-143/Legacy sighash, BIP-341 Taproot signing.
//! - `LedgerHQ/wallet-btc` & `LedgerHQ/ledger-live` (`coin-bitcoin`):
//!   Branch-and-Bound `CoinSelect`, `DeepFirst`, `Merge` picking strategies & network specifications.

pub mod coin_select;
pub mod fastpsbt;
pub mod networks;
pub mod psbt_signer;
pub mod psbt_v2;
pub mod transport;

pub use ledger_bitcoin_client as client;
