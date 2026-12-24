#!/usr/bin/env python3
"""Fail closed if a prospective release's source versions or APK identities diverge."""
import argparse
import json
import pathlib
import re
import tomllib
import zipfile

PRODUCTION_CERT = "beb0b9e463b8f16383991d475a6763f02ec4cdc5f24eaa5ef052c3e5a7393d66"
SEMVER = re.compile(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def one(pattern, text, label, flags=0):
    matches = re.findall(pattern, text, flags)
    require(len(matches) == 1, f"missing or ambiguous {label}")
    return matches[0]


def version_tuple(version):
    require(SEMVER.fullmatch(version), f"unsupported release version: {version}")
    return tuple(map(int, version.split(".")))


def source_identity(root: pathlib.Path):
    def load_json(path):
        return json.loads((root / path).read_text(encoding="utf-8"))

    def load_toml(path):
        return tomllib.loads((root / path).read_text(encoding="utf-8"))

    version = load_toml("Cargo.toml")["package"]["version"]
    version_tuple(version)
    mobile_lock = load_json("mobile/package-lock.json")
    cargo_lock = load_toml("Cargo.lock")
    podspec = (root / "mobile/modules/coin-engine/ios/CoinEngine.podspec").read_text(encoding="utf-8")
    gradle = (root / "android/app/build.gradle.kts").read_text(encoding="utf-8")
    expo = (root / "mobile/app.config.js").read_text(encoding="utf-8")
    versions = {
        "mobile Rust crate": load_toml("mobile/core/Cargo.toml")["package"]["version"],
        "mobile package": load_json("mobile/package.json")["version"],
        "mobile lock version": mobile_lock["version"],
        "mobile lock root package": mobile_lock["packages"][""]["version"],
        "iOS podspec": one(r'^\s*s\.version\s*=\s*[\'\"]([^\'\"]+)[\'\"]', podspec, "iOS pod version", re.M),
        "native Android versionName": one(r'^\s*versionName\s*=\s*"([^"]+)"', gradle, "native Android versionName", re.M),
    }
    for name in ("the-coin", "coin-mobile"):
        values = [p["version"] for p in cargo_lock["package"] if p["name"] == name and "source" not in p]
        require(len(values) == 1, f"Cargo.lock missing/ambiguous {name}")
        versions[f"Cargo.lock {name}"] = values[0]
    for name, value in versions.items():
        require(value == version, f"{name} version {value} differs from root {version}")
    require(re.search(r'version:\s*require\(["\']\./package\.json["\']\)\.version', expo), "Expo version must derive from package.json")
    native_code = int(one(r'^\s*versionCode\s*=\s*(\d+)\s*$', gradle, "native versionCode", re.M))
    expo_code = int(one(r'\bversionCode\s*:\s*(\d+)\b', expo, "explicit Expo versionCode"))
    ios_build = one(r'\bbuildNumber\s*:\s*[\'\"](\d+)[\'\"]', expo, "explicit iOS buildNumber")
    require(0 < native_code <= 2_100_000_000, "invalid Android versionCode")
    require(native_code == expo_code == int(ios_build), "native, Expo and iOS build codes must match")
    require(re.search(r'^\s*applicationId\s*=\s*"com\.thecoin\.wallet"', gradle, re.M), "native Android package changed")
    require(re.search(r'\bpackage:\s*["\']org\.thecoin\.wallet["\']', expo), "Expo Android package changed")
    require(re.search(r'\bbundleIdentifier:\s*["\']org\.thecoin\.wallet["\']', expo), "iOS bundle identifier changed")
    return {"version": version, "version_code": native_code, "native_package": "com.thecoin.wallet", "expo_package": "org.thecoin.wallet"}


def tag_identity(root, tag, previous_tag=None):
    identity = source_identity(root)
    require(tag == f"v{identity['version']}", f"tag {tag} does not match source v{identity['version']}")
    if previous_tag is not None:
        require(previous_tag.startswith("v"), "previous tag must begin with v")
        require(version_tuple(identity["version"]) > version_tuple(previous_tag[1:]), "new release version must be newer than the latest published release")
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    blocks = re.split(r'^##\s+', changelog, flags=re.M)[1:]
    found = []
    for block in blocks:
        title, _, body = block.partition("\n")
        if title.strip() == "[Unreleased]":
            require(not body.strip(), "Unreleased changes remain; move their reviewed notes into the new release section first")
            continue
        match = re.fullmatch(r'\[(\d+\.\d+\.\d+)\](?:\s+-\s+\d{4}-\d{2}-\d{2})?', title.strip())
        if match:
            found.append((match.group(1), body.strip()))
    require(found and found[0][0] == identity["version"] and bool(found[0][1]), "latest changelog entry must have exact release version and nonempty notes")
    return identity


def parse_badging(text):
    package_line = one(r'^package:\s+([^\n]+)$', text, "APK package badging", re.M)
    result = {
        "package": one(r"(?:^|\s)name='([^']+)'", package_line, "APK package ID"),
        "version": one(r"(?:^|\s)versionName='([^']+)'", package_line, "APK versionName"),
        "version_code": int(one(r"(?:^|\s)versionCode='(\d+)'", package_line, "APK versionCode")),
        "min_sdk": int(one(r"^sdkVersion:'(\d+)'\s*$", text, "APK minSdk", re.M)),
        "target_sdk": int(one(r"^targetSdkVersion:'(\d+)'\s*$", text, "APK targetSdk", re.M)),
    }
    return result


def verify_cert(text):
    count = int(one(r"^Number of signers:\s*(\d+)\s*$", text, "APK signer count", re.M))
    require(count == 1, "production native APK must have exactly one signer")
    digest = one(r"^Signer #1 certificate SHA-256 digest:\s*([0-9A-Fa-f]{64})\s*$", text, "APK signer SHA-256", re.M)
    require(digest.lower() == PRODUCTION_CERT, "native Android signer does not match authorized published certificate")


def verify_unsigned_archive(path):
    """Reject visible APK v1 and v2/v3 signing structures; apksigner also checks the APK."""
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        require(len(names) == len(set(names)), "duplicate APK ZIP entries")
        require(archive.testzip() is None, "corrupt APK ZIP entries")
        for name in names:
            require(not re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC|SF)", name, re.I), "unsigned APK contains a JAR signature entry")
        offset = archive.start_dir
        if offset >= 16:
            with path.open("rb") as file:
                file.seek(offset - 16)
                require(file.read(16) != b"APK Sig Block 42", "unsigned APK contains an APK signing block")


def verify_apk(identity, kind, current, previous=None, previous_tag=None, cert=None, previous_cert=None):
    data = parse_badging(current)
    expected_package = identity["native_package"] if kind == "native" else identity["expo_package"]
    expected_min = 26 if kind == "native" else 30
    require(data == {"package": expected_package, "version": identity["version"], "version_code": identity["version_code"], "min_sdk": expected_min, "target_sdk": 36}, f"wrong {kind} APK identity: {data}")
    if kind == "native":
        require(cert is not None, "native APK requires verified signer details")
        verify_cert(cert)
    if previous is not None:
        require(previous_tag is not None and previous_tag.startswith("v"), "prior release tag required")
        old = parse_badging(previous)
        require(old["package"] == expected_package and old["version"] == previous_tag[1:], "wrong previous release APK identity")
        require(version_tuple(data["version"]) > version_tuple(old["version"]), "release versionName must increase")
        require(data["version_code"] > old["version_code"], "release versionCode must increase compared with published APK")
        if kind == "native":
            require(previous_cert is not None, "previous production APK signer details required")
            verify_cert(previous_cert)
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path.cwd())
    parser.add_argument("--tag")
    parser.add_argument("--previous-tag")
    parser.add_argument("--apk-kind", choices=["native", "expo"])
    parser.add_argument("--badging", type=pathlib.Path)
    parser.add_argument("--prior-badging", type=pathlib.Path)
    parser.add_argument("--cert", type=pathlib.Path)
    parser.add_argument("--prior-cert", type=pathlib.Path)
    parser.add_argument("--unsigned-apk", type=pathlib.Path)
    args = parser.parse_args()
    try:
        identity = tag_identity(args.root, args.tag, args.previous_tag) if args.tag else source_identity(args.root)
        if args.apk_kind:
            require(args.badging is not None, "APK badging required")
            require((args.previous_tag is None) == (args.prior_badging is None), "prior tag and APK must be supplied together")
            verify_apk(identity, args.apk_kind, args.badging.read_text(), args.prior_badging.read_text() if args.prior_badging else None, args.previous_tag, args.cert.read_text() if args.cert else None, args.prior_cert.read_text() if args.prior_cert else None)
        if args.unsigned_apk:
            require(args.apk_kind == "expo", "unsigned APK check is only for the Expo artifact")
            verify_unsigned_archive(args.unsigned_apk)
        print(json.dumps(identity, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as error:
        parser.exit(1, f"release identity verification failed: {error}\n")


if __name__ == "__main__":
    main()
