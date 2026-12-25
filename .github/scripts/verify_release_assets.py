#!/usr/bin/env python3
"""Check the exact complete release asset set and every checksum before publishing."""
import argparse
import hashlib
import pathlib
import re

GROUPS = {
    "SHA256SUMS-linux-x86_64.txt": ["the-coin-linux-x86_64", "the-coin-wallet-linux-x86_64", "the-coin-miner-linux-x86_64"],
    "SHA256SUMS-windows-x86_64.txt": ["the-coin-windows-x86_64.exe", "the-coin-wallet-windows-x86_64.exe", "the-coin-miner-windows-x86_64.exe"],
    "SHA256SUMS-macos-arm64.txt": ["the-coin-macos-arm64", "the-coin-wallet-macos-arm64", "the-coin-miner-macos-arm64"],
    "SHA256SUMS-android.txt": ["the-coin-android.apk"],
    "SHA256SUMS-mobile-android.txt": ["the-coin-mobile-ledger-android-unsigned.apk"],
}


def verify(directory: pathlib.Path, group: str | None = None) -> None:
    groups = {group: GROUPS[group]} if group is not None else GROUPS
    expected = set(groups) | {name for assets in groups.values() for name in assets}
    actual = {p.name for p in directory.iterdir()}
    if actual != expected:
        raise ValueError(f"missing: {sorted(expected - actual)}; unexpected: {sorted(actual - expected)}")
    for name in expected:
        p = directory / name
        if p.is_symlink() or not p.is_file() or p.stat().st_size == 0:
            raise ValueError(f"not a regular, nonempty release asset: {name}")
    for checksum, names in groups.items():
        expected_names = set(names)
        seen = set()
        for line in (directory / checksum).read_text(encoding="ascii").splitlines():
            match = re.fullmatch(r"([0-9a-fA-F]{64}) [ *](.+)", line)
            if not match:
                raise ValueError(f"invalid checksum line in {checksum}")
            digest, name = match.groups()
            if name not in expected_names or name in seen:
                raise ValueError(f"unexpected or duplicate checksum file entry in {checksum}: {name}")
            seen.add(name)
            with (directory / name).open("rb") as asset:
                actual_digest = hashlib.file_digest(asset, "sha256").hexdigest()
            if actual_digest != digest.lower():
                raise ValueError(f"SHA-256 mismatch: {name}")
        if seen != expected_names:
            raise ValueError(f"incomplete checksums in {checksum}: {sorted(expected_names - seen)}")
    print(f"Verified all {len(expected)} release assets ({len(expected) - len(groups)} payloads, {len(groups)} checksum manifests)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=pathlib.Path)
    parser.add_argument("--group", choices=sorted(GROUPS), help="verify exactly one prior-published artifact group")
    args = parser.parse_args()
    try:
        verify(args.directory, args.group)
    except (OSError, UnicodeError, ValueError) as error:
        parser.exit(1, f"release asset verification failed: {error}\n")
