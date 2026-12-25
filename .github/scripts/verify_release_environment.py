#!/usr/bin/env python3
"""Require existing independent-review and allowed-ref protection before staging/promotion."""
import argparse
import fnmatch
import json
import pathlib
from verify_release_identity import require


def verify_protection(environment, policies, name, ref):
    require(environment.get("name") == name, f"release environment {name} is missing or does not match")
    rules = environment.get("protection_rules") or []
    require(any(rule.get("type") == "required_reviewers" and rule.get("prevent_self_review") is True and isinstance(rule.get("reviewers"), list) and rule["reviewers"] for rule in rules), f"{name} requires at least one independent reviewer and disabled self-review")
    policy = environment.get("deployment_branch_policy") or {}
    require(policy.get("custom_branch_policies") is True, f"{name} requires an explicit custom ref allowlist")
    allowed = policies.get("branch_policies") or []
    if name == "release-publication":
        require(ref == "refs/heads/main", "release promotion must run from main")
        require(any(rule.get("type") == "branch" and rule.get("name") == "main" for rule in allowed), "publication environment must explicitly allow main")
    elif name == "android-production-signing":
        require(ref.startswith("refs/tags/v"), "native production staging requires a reviewed version tag")
        tag = ref.removeprefix("refs/tags/")
        require(any(rule.get("type") == "tag" and isinstance(rule.get("name"), str) and fnmatch.fnmatchcase(tag, rule["name"]) for rule in allowed), "signing environment does not explicitly allow this tag")
    else:
        raise ValueError(f"unknown release environment: {name}")
    print(f"Verified existing independent-review and ref allowlist protection: {name}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--environment", type=pathlib.Path, required=True)
    p.add_argument("--policies", type=pathlib.Path, required=True)
    p.add_argument("--name", required=True, choices=["android-production-signing", "release-publication"])
    p.add_argument("--ref", required=True)
    args = p.parse_args()
    try:
        verify_protection(json.loads(args.environment.read_text()), json.loads(args.policies.read_text()), args.name, args.ref)
    except (OSError, ValueError, TypeError, KeyError) as error:
        p.exit(1, f"release environment verification failed: {error}\n")


if __name__ == "__main__":
    main()
