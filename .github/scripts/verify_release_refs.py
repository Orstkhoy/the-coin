#!/usr/bin/env python3
"""Verify the reviewed tag's remote peeled target and current main commit."""
import argparse
import pathlib
import re
from verify_release_identity import require


def verify_refs(text, tag, commit):
    require(re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", tag),
            "invalid stable version tag")
    require(re.fullmatch(r"[a-f0-9]{40}", commit), "invalid reviewed commit")
    tag_ref = f"refs/tags/{tag}"
    main_ref = "refs/heads/main"
    allowed = {tag_ref, tag_ref + "^{}", main_ref}
    refs = {}
    for line in text.splitlines():
        sha, sep, ref = line.partition("\t")
        require(sep and re.fullmatch(r"[a-f0-9]{40}", sha) and ref in allowed,
                "unexpected git ls-remote reference")
        require(ref not in refs, "duplicate remote reference")
        refs[ref] = sha
    require(tag_ref in refs and main_ref in refs, "remote reviewed tag or main missing")
    tag_target = refs.get(tag_ref + "^{}", refs[tag_ref])
    require(tag_target == commit, "remote tag target differs from reviewed commit")
    require(refs[main_ref] == commit, "remote main differs from reviewed commit")
    print("Verified exact remote tag and main commit", commit)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refs", type=pathlib.Path, required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--commit", required=True)
    args = parser.parse_args()
    try:
        verify_refs(args.refs.read_text(encoding="utf-8"), args.tag, args.commit)
    except (OSError, ValueError, TypeError) as error:
        parser.exit(1, f"release ref verification failed: {error}\n")


if __name__ == "__main__":
    main()
