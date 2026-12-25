#!/usr/bin/env python3
"""Synthetic Android upgrade QA. Never prints recovery phrases/private keys or raw UI dumps."""
import argparse,hashlib,json,pathlib,re,secrets,subprocess,time,xml.etree.ElementTree as ET
PKG='com.thecoin.wallet'
ACT=PKG+'/.MainActivity'
PASS='FixtureVaultPassphraseOnly2026'
ADB=[]
OLD=NEW=None
WORDIDX={}
ARGS=None
owns_fixture=False
ADDR=re.compile(r'\b(?:coin1[023456789acdefghjklmnpqrstuvwxyz]{38,62}|C[1-9A-HJ-NP-Za-km-z]{25,34})\b')
class QAError(Exception): pass
def say(message): print(message,flush=True)
def adb(*args,timeout=90,check=True):
    p=subprocess.run(ADB+list(map(str,args)),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if check and p.returncode: raise QAError(f'ADB {args[0]} failed ({p.returncode})')
    return p.stdout.decode('utf-8','replace')
def shell(*args,timeout=90,check=True): return adb('shell',*args,timeout=timeout,check=check)
def idle(seconds=2): time.sleep(seconds)
def safe_xml():
    for _ in range(5):
        try:
            shell('rm','-f','/sdcard/coin-fixture-ui.xml',check=False)
            shell('uiautomator','dump','/sdcard/coin-fixture-ui.xml',timeout=40)
            raw=adb('exec-out','cat','/sdcard/coin-fixture-ui.xml',timeout=30)
            return list(ET.fromstring(raw).iter('node'))
        except (QAError,subprocess.TimeoutExpired,ET.ParseError): idle(2)
        finally:
            shell('rm','-f','/sdcard/coin-fixture-ui.xml',check=False)
    raise QAError('Unable to obtain Android accessibility hierarchy (emulator idle timeout)')
def labels(nodes): return [v for n in nodes for v in (n.attrib.get('text',''),n.attrib.get('content-desc','')) if v]
def bounds(n):
    xy=list(map(int,re.findall(r'\d+',n.attrib.get('bounds',''))))
    if len(xy)==4 and xy[2]>xy[0] and xy[3]>xy[1]: return xy
    return None
def tap_node(n):
    b=bounds(n)
    if not b: raise QAError('UI node had no visible bounds')
    shell('input','tap',(b[0]+b[2])//2,(b[1]+b[3])//2); idle(1.5)
def swipe(up=True):
    shell('input','swipe',360,1030 if up else 250,360,260 if up else 1030,550); idle(1)
def find_text(name,contains=False,timeout=100,scroll=False):
    end=time.monotonic()+timeout
    scans=0
    while time.monotonic()<end:
        nodes=safe_xml()
        for n in nodes:
            values=[n.attrib.get('text','').strip(),n.attrib.get('content-desc','').strip()]
            matched=any(name in x if contains else name==x for x in values)
            if matched and bounds(n): return n,nodes
        scans+=1
        if scroll and scans%2==0: swipe(True)
        else: idle(1)
    raise QAError(f'Expected visible UI control not found: {name}')
def tap(name,contains=False,timeout=100,scroll=False):
    n,_=find_text(name,contains,timeout,scroll); tap_node(n)
def edit_fields(values):
    nodes=safe_xml()
    fields=[n for n in nodes if n.attrib.get('class')=='android.widget.EditText' and bounds(n)]
    if len(fields)<len(values): raise QAError(f'Expected {len(values)} editable controls, found {len(fields)}')
    for i,value in enumerate(values):
        fields=[n for n in safe_xml() if n.attrib.get('class')=='android.widget.EditText' and bounds(n)]
        if len(fields)<=i: raise QAError('Editable control disappeared')
        tap_node(fields[i]); shell('input','text',value.replace(' ','%s')); idle(1)
    # Physical keyboard AVD generally hides IME, but dismiss only if actually shown.
    if 'mInputShown=true' in shell('dumpsys','input_method',check=False): shell('input','keyevent','KEYCODE_BACK'); idle(1)
def phrase_digest(nodes):
    candidates=[]
    for value in labels(nodes):
        words=value.strip().lower().split()
        if len(words) in [12,15,18,21,24] and all(w in WORDIDX for w in words):
            bits=''.join(f'{WORDIDX[w]:011b}' for w in words); entropy_len=len(bits)*32//33; cs=len(bits)-entropy_len
            entropy=int(bits[:entropy_len],2).to_bytes(entropy_len//8,'big'); checksum=f'{hashlib.sha256(entropy).digest()[0]:08b}'[:cs]
            if bits[entropy_len:]==checksum: candidates.append(hashlib.sha256(' '.join(words).encode()).hexdigest())
    return candidates[0] if candidates and len(set(candidates))==1 else None
def uid_version():
    dump=shell('dumpsys','package',PKG)
    version=re.search(r'\bversionCode=(\d+)',dump); uid=re.search(r'\buserId=(\d+)',dump)
    name=re.search(r'(?m)^\s*versionName=([^\s]+)',dump)
    if not version or not uid or not name: raise QAError('PackageManager identity unavailable')
    return int(uid.group(1)),int(version.group(1)),name.group(1)
def launch():
    require_offline()
    out=shell('am','start','-W','-n',ACT,timeout=120)
    if 'Error:' in out or 'Exception' in out: raise QAError('Package launch failed')
    idle(4)
def vault_meta():
    command=ADB+['exec-out','cat',f'/data/user/0/{PKG}/files/wallet_vault.json']
    process=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
    if process.returncode: raise QAError('Encrypted vault file not readable on disposable rooted emulator')
    raw=process.stdout; data=json.loads(raw); cipher=data.get('ciphertextHex')
    if not cipher or data.get('plain') is not None: raise QAError('Expected encrypted synthetic vault file')
    return (hashlib.sha256(raw).hexdigest(),bool(data.get('encrypted')),bool(data.get('keystoreEncrypted')))
def wallet_home():
    # If already on Wallet, tapping its persistent bottom navigation is harmless.
    tap('Wallet',timeout=100)
    for _ in range(3): swipe(False)
def wallet_addresses():
    wallet_home(); seen=set(); independent=False
    for _ in range(7):
        all_text=labels(safe_xml()); seen.update(ADDR.findall(' '.join(all_text)))
        independent=independent or any('QA Independent Key' in x for x in all_text)
        if len(seen)>=2 and independent: break
        swipe(True)
    if len(seen)!=2 or not independent: raise QAError(f'Expected exactly two synthetic wallet addresses and independent label; found {len(seen)}')
    return seen
def install(apk,upgrade=False):
    global owns_fixture
    require_offline()
    args=['install']+(['-r'] if upgrade else [])+[str(apk)]
    out=adb(*args,timeout=180)
    if 'Success' not in out: raise QAError('PackageManager did not acknowledge APK installation')
    owns_fixture=True

def wipe_fixture():
    global owns_fixture
    if not owns_fixture: return
    if 'Success' not in adb('uninstall',PKG,timeout=180): raise QAError('Failed to remove disposable wallet package')
    owns_fixture=False
def create_fixture():
    launch(); tap('Create Wallet',timeout=120)
    _,nodes=find_text('Recovery Phrase',contains=True,timeout=180)
    old_phrase=phrase_digest(nodes)
    tap('Done',timeout=90)
    wallet_home(); tap('Import Key',scroll=True,timeout=120)
    tap('Private Key',timeout=90)
    edit_fields([secrets.token_hex(32),'QA Independent Key'])
    tap('Legacy',timeout=80); tap('Import Key',timeout=120)
    addresses=wallet_addresses()
    return addresses,old_phrase
def compare_case(case,baseline,phrase,state_before):
    uid0,ver0,name0=uid_version()
    if (ver0,name0)!=(ARGS.old_code,ARGS.old_version): raise QAError('Installed baseline version identity differs from reviewed predecessor')
    shell('input','keyevent','KEYCODE_HOME'); idle(3)
    pre=state_before
    if vault_meta()!=pre: raise QAError('Wallet vault changed unexpectedly before upgrade')
    install(NEW,upgrade=True)
    uid1,ver1,name1=uid_version()
    if uid1!=uid0 or (ver1,name1)!=(ARGS.new_code,ARGS.new_version): raise QAError('PackageManager did not preserve UID and install reviewed newer version')
    if vault_meta()!=pre: raise QAError('Encrypted vault file was not preserved byte-for-byte during package upgrade')
    launch()
    if case=='passphrase':
        find_text('Unlock Vault',timeout=120)
        tap('Unlock Vault'); edit_fields([PASS]); tap('Unlock Vault',timeout=100)
        # PBKDF2 may take time in software CPU emulation; wait for unlock dialog to close.
        idle(8)
    post=wallet_addresses()
    if post!=baseline: raise QAError('Wallet address set changed across upgrade')
    if vault_meta()!=pre: raise QAError('Encrypted vault post-upgrade changed unexpectedly')
    wallet_home(); tap('Backup Seed',scroll=True,timeout=120)
    if case=='passphrase':
        find_text('Confirm Vault Passphrase',timeout=90); edit_fields([PASS]); tap('Verify & Reveal',timeout=90)
    _,nodes=find_text('BIP39 HD Recovery Phrase',timeout=150)
    after_phrase=phrase_digest(nodes)
    if phrase is not None and after_phrase is not None and phrase!=after_phrase: raise QAError('Recovered seed changed across upgrade')
    phrase_comparison='identical' if phrase is not None and after_phrase is not None else 'accessibility-unavailable'
    say(f'{case}: UID preserved; versionCode {ver0}→{ver1}; two wallet addresses and label preserved; encrypted vault bytes identical; seed reveal succeeds; phrase comparison {phrase_comparison}')
    if case=='passphrase':
        # Keep the seed modal OPEN; background and return must lock and hide it.
        shell('input','keyevent','KEYCODE_HOME'); idle(4); launch()
        _,locked=find_text('Unlock Vault',timeout=120)
        if any('BIP39 HD Recovery Phrase' in x for x in labels(locked)) or phrase_digest(locked) is not None:
            raise QAError('Secret remained visible after passphrase vault background lock')
        say('passphrase: open seed modal concealed and vault locked on background/return')
    else:
        tap('Done',timeout=90)
    return {'mode':case,'uid_preserved':True,'wallet_addresses_preserved':True,'wallet_count':len(post),
            'independent_label_preserved':True,'vault_file_bytes_preserved':True,'seed_reveal_succeeds':True,
            'seed_phrase_comparison':phrase_comparison,'background_lock_conceal':case=='passphrase'}

def sha256(path):
    with path.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def confirm_apk(path,expected_hash,expected_version,expected_code):
    if not path.is_file() or path.is_symlink() or sha256(path)!=expected_hash:
        raise QAError('Upgrade APK differs from reviewed SHA-256')
    cert_run=subprocess.run([ARGS.java,'-jar',str(ARGS.apksigner_jar),'verify','--verbose','--print-certs',str(path)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
    text=cert_run.stdout.decode('utf-8','replace')
    digests=re.findall(r'(?m)^Signer #1 certificate SHA-256 digest:\s*([0-9a-fA-F]{64})\s*$',text)
    if cert_run.returncode or not re.search(r'(?m)^Number of signers:\s*1\s*$',text) or len(digests)!=1 or digests[0].lower()!=ARGS.expected_cert:
        raise QAError('Upgrade APK signature does not match the reviewed signer')
    return {'sha256':expected_hash,'version':expected_version,'version_code':expected_code}

def require_offline():
    if not re.fullmatch(r'emulator-\d+',ARGS.serial) or shell('getprop','ro.kernel.qemu').strip()!='1':
        raise QAError('Not the dedicated synthetic emulator')
    if shell('getprop','ro.build.version.sdk').strip()!='30' or shell('id','-u').strip()!='0':
        raise QAError('Expected rooted Android 11 AOSP disposable emulator')
    if shell('settings','get','global','airplane_mode_on').strip()!='1':
        raise QAError('Guest airplane mode missing')
    for tool in ('iptables','ip6tables'):
        rules=shell(tool,'-S','OUTPUT')
        if '-A OUTPUT ! -o lo -j DROP' not in rules:
            raise QAError('IPv4/IPv6 guest offline firewall missing')

def main():
    old=confirm_apk(OLD,ARGS.old_sha256,ARGS.old_version,ARGS.old_code)
    new=confirm_apk(NEW,ARGS.new_sha256,ARGS.new_version,ARGS.new_code)
    if ARGS.new_code<=ARGS.old_code or ARGS.new_version==ARGS.old_version:
        raise QAError('Expected a newer APK version')
    require_offline()
    if shell('pm','path',PKG,check=False).strip(): raise QAError('Synthetic emulator unexpectedly already contains wallet package')
    say('OFFLINE synthetic emulator confirmed; package absent; no peer/funds requests')
    cases=[]
    try:
        install(OLD); base,phrase=create_fixture(); before=vault_meta()
        if before[1:]!=(False,True): raise QAError('Keystore-at-rest fixture was not active')
        cases.append(compare_case('keystore',base,phrase,before))
        # Uninstall only the package installed by this driver, from this disposable emulator.
        wipe_fixture()
        require_offline()
        install(OLD); base,phrase=create_fixture(); wallet_home(); tap('Encrypt Vault',scroll=True,timeout=120)
        find_text('Encrypt Wallet Vault',timeout=100); edit_fields([PASS,PASS]); tap('Encrypt Vault',timeout=100); idle(8)
        before=vault_meta()
        if before[1:]!=(True,False): raise QAError('Passphrase-at-rest fixture was not active')
        cases.append(compare_case('passphrase',base,phrase,before))
        require_offline()
    finally:
        wipe_fixture()
    report={'format':'the-coin-native-android-upgrade-v1','result':'passed','package':PKG,
            'android_api':30,'offline_firewall':True,'certificate_sha256':ARGS.expected_cert,
            'source_commit':ARGS.source_commit,'run_id':ARGS.run_id,'run_attempt':ARGS.run_attempt,
            'old':old,'new':new,'cases':cases}
    with ARGS.report.open('x',encoding='utf-8') as file: json.dump(report,file,sort_keys=True,indent=2); file.write('\n')
    say('PASS: both offline synthetic in-place upgrade cases completed; fixture data removed')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--adb',required=True)
    parser.add_argument('--adb-port',type=int,default=5039)
    parser.add_argument('--serial',required=True)
    parser.add_argument('--java',default='java')
    parser.add_argument('--apksigner-jar',type=pathlib.Path,required=True)
    parser.add_argument('--old-apk',type=pathlib.Path,required=True)
    parser.add_argument('--new-apk',type=pathlib.Path,required=True)
    parser.add_argument('--old-sha256',required=True)
    parser.add_argument('--new-sha256',required=True)
    parser.add_argument('--expected-cert',required=True)
    parser.add_argument('--old-version',required=True)
    parser.add_argument('--new-version',required=True)
    parser.add_argument('--old-code',type=int,required=True)
    parser.add_argument('--new-code',type=int,required=True)
    parser.add_argument('--source-commit',required=True)
    parser.add_argument('--run-id',required=True)
    parser.add_argument('--run-attempt',required=True)
    parser.add_argument('--words',type=pathlib.Path,default=pathlib.Path(__file__).resolve().parents[1]/'android/app/src/main/resources/bip39_english.txt')
    parser.add_argument('--report',type=pathlib.Path,required=True)
    ARGS=parser.parse_args()
    if not all(re.fullmatch(r'[0-9a-f]{64}',x) for x in (ARGS.old_sha256,ARGS.new_sha256,ARGS.expected_cert)):
        parser.error('Expected three exact lowercase SHA-256 digests')
    if not re.fullmatch(r'[0-9a-f]{40}',ARGS.source_commit) or not re.fullmatch(r'[1-9]\d*',ARGS.run_id) or not re.fullmatch(r'[1-9]\d*',ARGS.run_attempt):
        parser.error('Expected exact source commit and numeric run/attempt identity')
    ADB=[ARGS.adb,'-P',str(ARGS.adb_port),'-s',ARGS.serial]
    OLD,NEW=ARGS.old_apk,ARGS.new_apk
    WORDIDX={w:i for i,w in enumerate(ARGS.words.read_text(encoding='utf-8').splitlines())}
    if len(WORDIDX)!=2048: parser.error('Missing BIP39 English word list')
    try: main()
    except (QAError,subprocess.TimeoutExpired,ValueError,KeyError,ET.ParseError,OSError) as e:
        say('QA NOT COMPLETE: '+(str(e) if isinstance(e,QAError) else type(e).__name__))
        raise SystemExit(1)
