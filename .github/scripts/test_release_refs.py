"""Pure fixtures for lightweight, annotated, moved, missing and stale refs."""
import unittest
from verify_release_refs import verify_refs

TAG = "v0.8.6"
COMMIT = "a" * 40
OTHER = "b" * 40
OBJECT = "c" * 40
T = f"refs/tags/{TAG}"
M = "refs/heads/main"


def refs(*rows):
    return "".join(f"{sha}\t{name}\n" for sha, name in rows)


class ReleaseRefTests(unittest.TestCase):
    def test_exact_lightweight_and_annotated(self):
        verify_refs(refs((COMMIT, T), (COMMIT, M)), TAG, COMMIT)
        verify_refs(refs((COMMIT, M), (OBJECT, T), (COMMIT, T + "^{}")), TAG, COMMIT)

    def test_wrong_tag_or_main(self):
        for text in (
            refs((OTHER, T), (COMMIT, M)),
            refs((OBJECT, T), (OTHER, T + "^{}"), (COMMIT, M)),
            refs((COMMIT, T), (OTHER, M)),
        ):
            with self.assertRaises(ValueError):
                verify_refs(text, TAG, COMMIT)

    def test_missing_ambiguous_or_unexpected_ref(self):
        for text in (
            refs((COMMIT, M)),
            refs((COMMIT, T)),
            refs((COMMIT, T + "^{}"), (COMMIT, M)),
            refs((COMMIT, T), (COMMIT, T), (COMMIT, M)),
            refs((COMMIT, "refs/heads/unreviewed"), (COMMIT, T), (COMMIT, M)),
        ):
            with self.assertRaises(ValueError):
                verify_refs(text, TAG, COMMIT)

    def test_invalid_claims(self):
        with self.assertRaises(ValueError):
            verify_refs(refs((COMMIT, T), (COMMIT, M)), "latest", COMMIT)
        with self.assertRaises(ValueError):
            verify_refs(refs((COMMIT, T), (COMMIT, M)), TAG, "not-a-commit")


if __name__ == "__main__":
    unittest.main()
