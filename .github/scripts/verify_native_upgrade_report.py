#!/usr/bin/env python3
"""Bind a completed, same-signer offline emulator upgrade to the exact staged APK."""
import argparse
import hashlib
import json
import pathlib
from verify_release_identity import PRODUCTION_CERT, tag_identity, require


def verify(report, candidate, predecessor, identity, commit, run_id, attempt):
    require(predecessor['certificate_sha256'] == PRODUCTION_CERT, 'wrong reviewed predecessor signer')
    with candidate.open('rb') as asset:
        candidate_hash = hashlib.file_digest(asset, 'sha256').hexdigest()
    require(report.get('format') == 'the-coin-native-android-upgrade-v1' and report.get('result') == 'passed', 'native Android upgrade did not pass')
    require(report.get('package') == identity['native_package'] and report.get('android_api') == 30 and report.get('offline_firewall') is True, 'wrong native upgrade device/package/offline state')
    require(report.get('certificate_sha256') == PRODUCTION_CERT and report.get('source_commit') == commit and report.get('run_id') == run_id and report.get('run_attempt') == attempt, 'upgrade certificate/source/run identity differs')
    require(report.get('old') == {'sha256': predecessor['apk_sha256'], 'version': predecessor['version'], 'version_code': predecessor['version_code']}, 'wrong reviewed predecessor APK')
    require(report.get('new') == {'sha256': candidate_hash, 'version': identity['version'], 'version_code': identity['version_code']}, 'upgrade was not performed on the exact staged APK')
    cases = report.get('cases')
    require(isinstance(cases, list) and len(cases) == 2, 'missing both Android vault upgrade fixtures')
    require([case.get('mode') for case in cases] == ['keystore', 'passphrase'], 'wrong Android vault fixture kinds')
    for case in cases:
        require(all(case.get(key) is True for key in ('uid_preserved', 'wallet_addresses_preserved', 'independent_label_preserved', 'vault_file_bytes_preserved', 'seed_reveal_succeeds')), 'Android upgrade fixture did not preserve data and access')
        require(type(case.get('wallet_count')) is int and case['wallet_count'] == 2, 'wrong synthetic wallet count')
        require(case.get('seed_phrase_comparison') in ('identical', 'accessibility-unavailable'), 'seed comparison invalid')
        require(case.get('background_lock_conceal') is (case['mode'] == 'passphrase'), 'missing password-vault lock concealment proof')
    print('Verified same-production-signer native Android upgrade proof for exact current-run staged APK')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=pathlib.Path,default=pathlib.Path.cwd())
    p.add_argument('--report',type=pathlib.Path,required=True)
    p.add_argument('--apk',type=pathlib.Path,required=True)
    p.add_argument('--tag',required=True)
    p.add_argument('--previous-tag',required=True)
    p.add_argument('--source-commit',required=True)
    p.add_argument('--run-id',required=True)
    p.add_argument('--run-attempt',required=True)
    a=p.parse_args()
    try:
        identity=tag_identity(a.root,a.tag,a.previous_tag)
        predecessor=json.loads((a.root/'.github/scripts/native_android_predecessor.json').read_text(encoding='utf-8'))
        require(predecessor['tag']==a.previous_tag and predecessor['version']==a.previous_tag.removeprefix('v'), 'reviewed Android predecessor tag differs from latest release')
        require(a.report.is_file() and not a.report.is_symlink() and a.apk.is_file() and not a.apk.is_symlink(), 'upgrade evidence or staged APK missing')
        verify(json.loads(a.report.read_text(encoding='utf-8')),a.apk,predecessor,identity,a.source_commit,a.run_id,a.run_attempt)
    except (OSError,ValueError,TypeError,KeyError,AttributeError) as error:
        p.exit(1,f'native Android upgrade verification failed: {error}\n')

if __name__=='__main__': main()
