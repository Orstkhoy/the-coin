## Summary

<!-- Briefly describe what this pull request changes and why. -->

## Component(s) Touched

- [ ] Core Node / Consensus (`src/`)
- [ ] Desktop Miner / Studio (`src/bin/`)
- [ ] Native Android App (`android/`)
- [ ] Cross-Platform Mobile Wallet (`mobile/`)
- [ ] Documentation / GitHub Config (`docs/`, `.github/`)

## Verification

- [ ] `cargo test` passes (if Rust code was changed)
- [ ] `cargo test --manifest-path mobile/core/Cargo.toml` passes (if `mobile/core` was changed)
- [ ] `./gradlew testDebugUnitTest` passes (if `android/` was changed)
- [ ] No unintended Mainnet v2 (`CON2`) consensus changes
- [ ] No private keys, mnemonics, or secrets included
