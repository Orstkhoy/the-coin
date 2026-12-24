#!/usr/bin/env python3
"""Negative fixtures for the staged native Android upgrade evidence gate."""
import copy
import hashlib
import pathlib
import tempfile
import unittest
from verify_native_upgrade_report import verify
from verify_release_identity import PRODUCTION_CERT


class UpgradeReportTest(unittest.TestCase):
    def test_exact_native_apk_and_both_offline_vault_cases_required(self):
        with tempfile.TemporaryDirectory() as d:
            apk=pathlib.Path(d)/'the-coin-android.apk'
            apk.write_bytes(b'synthetic APK identity fixture')
            previous={'tag':'v0.8.5','version':'0.8.5','version_code':85,'apk_sha256':'a'*64,'certificate_sha256':PRODUCTION_CERT}
            identity={'native_package':'com.thecoin.wallet','version':'0.8.6','version_code':86}
            case={'uid_preserved':True,'wallet_addresses_preserved':True,'wallet_count':2,'independent_label_preserved':True,'vault_file_bytes_preserved':True,'seed_reveal_succeeds':True,'seed_phrase_comparison':'identical'}
            report={'format':'the-coin-native-android-upgrade-v1','result':'passed','package':'com.thecoin.wallet','android_api':30,'offline_firewall':True,'certificate_sha256':PRODUCTION_CERT,'source_commit':'b'*40,'run_id':'123','run_attempt':'1','old':{'sha256':'a'*64,'version':'0.8.5','version_code':85},'new':{'sha256':hashlib.sha256(apk.read_bytes()).hexdigest(),'version':'0.8.6','version_code':86},'cases':[dict(case,mode='keystore',background_lock_conceal=False),dict(case,mode='passphrase',background_lock_conceal=True)]}
            verify(report,apk,previous,identity,'b'*40,'123','1')
            tampered=[]
            for key,value in [('certificate_sha256','c'*64),('run_attempt','2'),('offline_firewall',False),('result','skipped')]:
                item=copy.deepcopy(report); item[key]=value; tampered.append(item)
            item=copy.deepcopy(report); item['new']['sha256']='d'*64; tampered.append(item)
            item=copy.deepcopy(report); item['old']['sha256']='e'*64; tampered.append(item)
            item=copy.deepcopy(report); item['cases'][1]['background_lock_conceal']=False; tampered.append(item)
            item=copy.deepcopy(report); item['cases'][0]['wallet_addresses_preserved']=False; tampered.append(item)
            item=copy.deepcopy(report); item['cases'].pop(); tampered.append(item)
            for item in tampered:
                with self.assertRaises(ValueError): verify(item,apk,previous,identity,'b'*40,'123','1')

if __name__=='__main__': unittest.main()
