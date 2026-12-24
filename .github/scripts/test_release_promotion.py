"""Synthetic release identity, prior-upgrade and exact-artifact promotion regressions."""
import hashlib
import json
import pathlib
import tempfile
import zipfile
import unittest
from verify_release_identity import PRODUCTION_CERT, source_identity, tag_identity, verify_apk, verify_cert, verify_unsigned_archive
from verify_release_assets import GROUPS, verify
from verify_release_environment import verify_protection
from release_manifest import build_manifest, write_manifest, verify_promotion_manifest

COMMIT = "a" * 40
TAG = "v0.8.6"
PREVIOUS = "v0.8.5"
CERT = f"Number of signers: 1\nSigner #1 certificate SHA-256 digest: {PRODUCTION_CERT}\n"


def apk(kind="native", version="0.8.6", code=86, target=36, package=None):
    package = package or ("com.thecoin.wallet" if kind == "native" else "org.thecoin.wallet")
    return f"package: name='{package}' versionCode='{code}' versionName='{version}'\nsdkVersion:'{26 if kind == 'native' else 30}'\ntargetSdkVersion:'{target}'\n"


class ReleasePromotionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = pathlib.Path(temp.name)
        files = {
            "Cargo.toml": '[package]\nversion="0.8.6"\n',
            "mobile/core/Cargo.toml": '[package]\nversion="0.8.6"\n',
            "Cargo.lock": '[[package]]\nname="the-coin"\nversion="0.8.6"\n[[package]]\nname="coin-mobile"\nversion="0.8.6"\n',
            "mobile/package.json": json.dumps({"version": "0.8.6"}),
            "mobile/package-lock.json": json.dumps({"version": "0.8.6", "packages": {"": {"version": "0.8.6"}}}),
            "mobile/modules/coin-engine/ios/CoinEngine.podspec": "s.version = '0.8.6'\n",
            "android/app/build.gradle.kts": 'applicationId = "com.thecoin.wallet"\nversionName = "0.8.6"\nversionCode = 86\n',
            "mobile/app.config.js": 'module.exports = { version: require("./package.json").version, ios:{bundleIdentifier:"org.thecoin.wallet",buildNumber:"86"},android:{package:"org.thecoin.wallet",versionCode:86}};',
            "CHANGELOG.md": "# Changelog\n\n## [Unreleased]\n\n## [0.8.6] - 2026-12-24\nA reviewed fix.\n\n## [0.8.5] - 2026-12-21\nPrevious version.\n",
        }
        for name, content in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        self.assets = self.root / "assets"
        self.assets.mkdir()
        for checksum, names in GROUPS.items():
            manifest = []
            for name in names:
                data = name.encode("ascii")
                (self.assets / name).write_bytes(data)
                manifest.append(f"{hashlib.sha256(data).hexdigest()}  {name}")
            (self.assets / checksum).write_text("\n".join(manifest) + "\n")
        # The independent native report validator tests its full field semantics.
        # These fixtures test exact report bytes bound into the promotion manifest.
        self.upgrade_report = self.root / "native-android-upgrade.json"
        self.upgrade_report.write_text('{"fixture": "reviewed native Android upgrade evidence"}\n')

    def stage(self, **overrides):
        opts = dict(root=self.root, assets=self.assets, commit=COMMIT, ref=f"refs/tags/{TAG}", run_id="123", attempt="1", previous_tag=PREVIOUS, upgrade_report=self.upgrade_report)
        opts.update(overrides)
        manifest = self.root / "manifest.json"
        content = build_manifest(**opts)
        return manifest, write_manifest(content, manifest)

    def promote(self, manifest, sha, **overrides):
        opts = dict(root=self.root, assets=self.assets, path=manifest, expected_hash=sha, commit=COMMIT, tag=TAG, run_id="123", attempt="1", previous_tag=PREVIOUS, upgrade_report=self.upgrade_report)
        opts.update(overrides)
        verify_promotion_manifest(**opts)

    def test_exact_promotion(self):
        manifest, sha = self.stage()
        self.promote(manifest, sha)

    def test_native_upgrade_evidence_is_required_and_byte_bound(self):
        with self.assertRaisesRegex(ValueError, "upgrade evidence required"):
            self.stage(upgrade_report=None)
        manifest, sha = self.stage()
        proof = json.loads(manifest.read_text())["evidence"]["native_android_upgrade_sha256"]
        self.assertEqual(proof, hashlib.sha256(self.upgrade_report.read_bytes()).hexdigest())
        self.upgrade_report.write_bytes(self.upgrade_report.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "manifest/asset identity"):
            self.promote(manifest, sha)

    def test_unrelated_tag_and_previous_version(self):
        for tag, prev in [("v0.8.7", PREVIOUS), (TAG, TAG), (TAG, "v0.9.0")]:
            with self.subTest(tag=tag, prev=prev), self.assertRaises(ValueError):
                tag_identity(self.root, tag, prev)

    def test_unreleased_notes_block_publication(self):
        p = self.root / "CHANGELOG.md"
        p.write_text(p.read_text().replace("## [Unreleased]\n\n", "## [Unreleased]\nUntested work.\n\n"))
        with self.assertRaisesRegex(ValueError, "Unreleased changes"):
            tag_identity(self.root, TAG, PREVIOUS)

    def test_lockfile_and_versions_must_match(self):
        p = self.root / "mobile/package-lock.json"
        value = json.loads(p.read_text());value["packages"][""]["version"] = "0.8.5";p.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "version"):
            source_identity(self.root)

    def test_explicit_aligned_build_codes(self):
        p = self.root / "mobile/app.config.js";p.write_text(p.read_text().replace("versionCode:86", "versionCode:1"))
        with self.assertRaisesRegex(ValueError, "build codes"):
            source_identity(self.root)

    def test_native_signed_upgrade_identity(self):
        identity = tag_identity(self.root, TAG, PREVIOUS)
        verify_apk(identity, "native", apk(), apk(version="0.8.5", code=85), PREVIOUS, CERT, CERT)
        with self.assertRaisesRegex(ValueError, "versionCode"):
            verify_apk(identity, "native", apk(), apk(version="0.8.5", code=86), PREVIOUS, CERT, CERT)
        with self.assertRaisesRegex(ValueError, "signer"):
            verify_apk(identity, "native", apk(), cert=CERT.replace("signers: 1", "signers: 2"))

    def test_apk_version_target_or_package_mismatch(self):
        identity = source_identity(self.root)
        for bad in [apk(version="0.8.5"), apk(code=85), apk(target=35), apk(package="wrong.package")]:
            with self.subTest(apk=bad), self.assertRaisesRegex(ValueError, "APK identity"):
                verify_apk(identity, "native", bad, cert=CERT)
        verify_apk(identity, "expo", apk("expo"), apk("expo", "0.8.5", 1), PREVIOUS)
        with self.assertRaisesRegex(ValueError, "APK identity"):
            verify_apk(identity, "expo", apk("expo", code=1))

    def test_wrong_signer(self):
        with self.assertRaisesRegex(ValueError, "signer"):
            verify_cert(CERT.replace(PRODUCTION_CERT, "b" * 64))

    def test_mismatched_reviewed_sha_or_source_run(self):
        manifest, sha = self.stage()
        for bad in [dict(expected_hash="b" * 64), dict(commit="b" * 40), dict(run_id="124"), dict(attempt="2"), dict(tag="v0.8.7")]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.promote(manifest, sha, **bad)

    def test_payload_and_own_checksum_cannot_change_after_review(self):
        manifest, sha = self.stage()
        name = "the-coin-android.apk";replacement = b"different bytes"
        (self.assets/name).write_bytes(replacement)
        (self.assets/"SHA256SUMS-android.txt").write_text(f"{hashlib.sha256(replacement).hexdigest()}  {name}\n")
        with self.assertRaisesRegex(ValueError, "manifest/asset identity"):
            self.promote(manifest, sha)

    def test_branch_staging_cannot_be_promoted(self):
        manifest, sha = self.stage(ref="refs/heads/main", previous_tag=None, upgrade_report=None)
        with self.assertRaisesRegex(ValueError, "manifest/asset identity"):
            self.promote(manifest, sha)

    def test_unsigned_archive_does_not_accept_signature_artifacts(self):
        path = self.root / "unsigned.apk"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("AndroidManifest.xml", b"fixture")
        verify_unsigned_archive(path)
        with zipfile.ZipFile(path, "a") as z:
            z.writestr("META-INF/CERT.RSA", b"fixture")
        with self.assertRaisesRegex(ValueError, "signature entry"):
            verify_unsigned_archive(path)
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as z:
            z.writestr("fixture", b"APK Sig Block 42")
        with self.assertRaisesRegex(ValueError, "signing block"):
            verify_unsigned_archive(path)

    def test_prior_asset_group_only(self):
        group = self.root / "previous";group.mkdir()
        for name in ["the-coin-android.apk", "SHA256SUMS-android.txt"]:
            (group / name).write_bytes((self.assets / name).read_bytes())
        verify(group, "SHA256SUMS-android.txt")
        (group / "unexpected.apk").write_bytes(b"not reviewed")
        with self.assertRaisesRegex(ValueError, "unexpected"):
            verify(group, "SHA256SUMS-android.txt")

    def test_prior_release_changed_after_staging(self):
        manifest, sha = self.stage()
        with self.assertRaisesRegex(ValueError, "manifest/asset identity"):
            self.promote(manifest, sha, previous_tag="v0.8.4")

    def test_protected_publication_environment_required(self):
        env = {"name":"release-publication", "protection_rules":[{"type":"required_reviewers", "prevent_self_review":True, "reviewers":[{"type":"User"}]}], "deployment_branch_policy":{"custom_branch_policies":True}}
        policies = {"branch_policies":[{"type":"branch", "name":"main"}]}
        verify_protection(env, policies, "release-publication", "refs/heads/main")
        for bad in [{}, dict(env, protection_rules=[]), dict(env, protection_rules=[{"type":"required_reviewers","prevent_self_review":False,"reviewers":[{}]}]), dict(env, deployment_branch_policy=None)]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                verify_protection(bad, policies, "release-publication", "refs/heads/main")
        with self.assertRaises(ValueError):
            verify_protection(env, {"branch_policies":[]}, "release-publication", "refs/heads/main")
        with self.assertRaises(ValueError):
            verify_protection(env, policies, "release-publication", "refs/heads/topic")

    def test_protected_signer_tag_allowlist(self):
        name = "android-production-signing"
        env = {"name":name,"protection_rules":[{"type":"required_reviewers","prevent_self_review":True,"reviewers":[{}]}],"deployment_branch_policy":{"custom_branch_policies":True}}
        policies = {"branch_policies":[{"type":"branch","name":"main"},{"type":"tag","name":"v*"}]}
        verify_protection(env, policies, name, "refs/tags/v0.8.6")
        with self.assertRaises(ValueError):
            verify_protection(env, policies, name, "refs/heads/main")
        with self.assertRaises(ValueError):
            verify_protection(env, {"branch_policies":[{"type":"tag","name":"v0.8.5"}]}, name, "refs/tags/v0.8.6")

    def test_manifest_no_overwrite(self):
        path, _ = self.stage()
        with self.assertRaises(FileExistsError):
            write_manifest({}, path)


if __name__ == "__main__":
    unittest.main()
