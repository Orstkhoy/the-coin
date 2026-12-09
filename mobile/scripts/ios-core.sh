#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
targets=(aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios)
rustup target add "${targets[@]}"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
for target in "${targets[@]}"; do
  cargo build --manifest-path core/Cargo.toml --release --locked --target "$target" --target-dir "$out/target"
done
lipo -create "$out/target/aarch64-apple-ios-sim/release/libcoin_mobile.a" "$out/target/x86_64-apple-ios/release/libcoin_mobile.a" -output "$out/libcoin_mobile.a"
xcodebuild -create-xcframework -library "$out/target/aarch64-apple-ios/release/libcoin_mobile.a" -headers modules/coin-engine/include -library "$out/libcoin_mobile.a" -headers modules/coin-engine/include -output "$out/CoinCore.xcframework"
dest="modules/coin-engine/ios/CoinCore.xcframework"
rm -rf "$dest"
mv "$out/CoinCore.xcframework" "$dest"

