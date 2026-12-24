#!/usr/bin/env python3
"""Bind every staged asset to its exact reviewed commit, tag and CI run/attempt."""
import argparse
import hashlib
import json
import pathlib
import re
from verify_release_assets import verify
from verify_release_identity import source_identity, tag_identity, require


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def build_manifest(root, assets, commit, ref, run_id, attempt, previous_tag=None, upgrade_report=None):
    require(re.fullmatch(r"[a-f0-9]{40}", commit), "invalid pinned source commit")
    require(re.fullmatch(r"[1-9]\d*", run_id), "invalid CI run id")
    require(re.fullmatch(r"[1-9]\d*", attempt), "invalid CI run attempt")
    if ref.startswith("refs/tags/"):
        require(previous_tag is not None, "tagged staging requires the previously published tag")
        identity = tag_identity(root, ref.removeprefix("refs/tags/"), previous_tag)
        require(upgrade_report is not None and upgrade_report.is_file() and not upgrade_report.is_symlink(), "exact native Android upgrade evidence required for tagged release")
        evidence = {"native_android_upgrade_sha256": digest(upgrade_report)}
    else:
        require(ref.startswith("refs/heads/"), "not an authorized tag or branch staging ref")
        require(previous_tag is None, "branch staging is not promotable")
        identity = source_identity(root)
        require(upgrade_report is None, "branch staging cannot claim production upgrade evidence")
        evidence = {}
    verify(assets)
    payload = {path.name: {"sha256": digest(path), "size": path.stat().st_size} for path in sorted(assets.iterdir())}
    return {"format": "the-coin-release-candidate-v2", "source_commit": commit, "ref": ref, "run_id": run_id, "run_attempt": attempt, "previous_tag": previous_tag, "identity": identity, "assets": payload, "evidence": evidence}


def write_manifest(manifest, path):
    data = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    with path.open("xb") as file:
        file.write(data)
    return digest(path)


def verify_promotion_manifest(root, assets, path, expected_hash, commit, tag, run_id, attempt, previous_tag, upgrade_report=None):
    require(re.fullmatch(r"[a-f0-9]{64}", expected_hash), "invalid reviewed manifest SHA-256")
    require(path.is_file() and not path.is_symlink() and digest(path) == expected_hash, "reviewed manifest SHA-256 mismatch")
    observed = json.loads(path.read_text(encoding="utf-8"))
    require(observed == build_manifest(root, assets, commit, "refs/tags/" + tag, run_id, attempt, previous_tag, upgrade_report), "staged manifest/asset identity does not match reviewed tag, commit, run, attempt, or bytes")
    print("Verified exact reviewed tagged artifact set", expected_hash)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["stage", "promote"])
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path.cwd())
    parser.add_argument("--assets", type=pathlib.Path, required=True)
    parser.add_argument("--manifest", type=pathlib.Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--ref", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--attempt", required=True)
    parser.add_argument("--previous-tag")
    parser.add_argument("--expected-sha256")
    parser.add_argument("--upgrade-report", type=pathlib.Path)
    args = parser.parse_args()
    try:
        if args.action == "stage":
            value = build_manifest(args.root, args.assets, args.commit, args.ref, args.run_id, args.attempt, args.previous_tag or None, args.upgrade_report)
            print("Reviewed manifest SHA-256:", write_manifest(value, args.manifest))
        else:
            require(args.ref.startswith("refs/tags/"), "only a successfully staged tagged release is promotable")
            require(args.expected_sha256 is not None, "reviewed manifest SHA-256 required")
            require(args.previous_tag is not None and args.previous_tag != "", "latest published tag required")
            verify_promotion_manifest(args.root, args.assets, args.manifest, args.expected_sha256, args.commit, args.ref.removeprefix("refs/tags/"), args.run_id, args.attempt, args.previous_tag, args.upgrade_report)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"release manifest verification failed: {error}\n")


if __name__ == "__main__":
    main()
