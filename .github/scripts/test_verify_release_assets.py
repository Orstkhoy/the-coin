"""Exercise release gate using complete and broken synthetic artifacts only."""
import hashlib
import pathlib
import tempfile
import unittest
from verify_release_assets import GROUPS, verify


class ReleaseGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        for checksum, names in GROUPS.items():
            lines = []
            for name in names:
                data = name.encode()
                (self.root / name).write_bytes(data)
                lines.append(f"{hashlib.sha256(data).hexdigest()}  {name}")
            (self.root / checksum).write_text("\n".join(lines) + "\n", encoding="ascii")

    def test_complete(self):
        verify(self.root)

    def test_missing(self):
        (self.root / "the-coin-android.apk").unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            verify(self.root)

    def test_corrupt_payload(self):
        (self.root / "the-coin-linux-x86_64").write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, "mismatch"):
            verify(self.root)

    def test_duplicate_checksum(self):
        checksum = self.root / "SHA256SUMS-android.txt"
        checksum.write_text(checksum.read_text() * 2)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            verify(self.root)

    def test_extra_asset(self):
        (self.root / "extra.apk").write_bytes(b"extra")
        with self.assertRaisesRegex(ValueError, "unexpected"):
            verify(self.root)

    def test_incomplete_checksums(self):
        checksum = self.root / "SHA256SUMS-linux-x86_64.txt"
        checksum.write_text(checksum.read_text().splitlines()[0] + "\n")
        with self.assertRaisesRegex(ValueError, "incomplete"):
            verify(self.root)

    def test_unexpected_path_checksum(self):
        checksum = self.root / "SHA256SUMS-android.txt"
        line = checksum.read_text().replace("the-coin-android.apk", "../the-coin-android.apk")
        checksum.write_text(line)
        with self.assertRaisesRegex(ValueError, "unexpected"):
            verify(self.root)

    def test_symlink(self):
        asset = self.root / "the-coin-android.apk"
        asset.unlink()
        asset.symlink_to(self.root / "the-coin-linux-x86_64")
        with self.assertRaisesRegex(ValueError, "not a regular"):
            verify(self.root)


if __name__ == "__main__":
    unittest.main()
