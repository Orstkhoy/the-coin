import React, { useEffect, useRef, useState } from 'react';
import { Account, engine, Kind, Network, Profile, Scheme, Secret } from './engine';
import { Button, Card, Choices, Field, Page, Run, ScanButton, Txt } from './ui';
import { pair, scan } from './ledger';

const methods = ['Create', 'Restore', 'Watch-only', 'Ledger', 'WIF', 'Policy'] as const;

type Props = {
  network: Network;
  run: Run;
  finish: (p: Profile, s: Secret) => Promise<void>;
  switchNetwork: (n: Network) => void;
};

export function Onboarding({ network, run, finish, switchNetwork }: Props) {
  const [mode, setMode] = useState<(typeof methods)[number]>('Create');
  const [scheme, schemeSet] = useState<Scheme>('segwit');
  const [input, setInput] = useState('');
  const [pass, setPass] = useState('');
  const [confirmPass, setConfirmPass] = useState('');
  const [words, setWords] = useState('12');
  const [phrase, setPhrase] = useState('');
  const [confirmation, confirm] = useState('');
  const [ix, setIx] = useState('0');
  const [keys, setKeys] = useState('');
  const [devices, setDevices] = useState<Record<string, string>>({});
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState('');
  const [backupStep, setBackupStep] = useState(false);

  const sub = useRef<{ unsubscribe: () => void } | null>(null);
  const alive = useRef(true);

  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
      sub.current?.unsubscribe();
    };
  }, []);

  const stop = () => {
    sub.current?.unsubscribe();
    sub.current = null;
    setScanning(false);
  };

  const save = async (deviceId?: string) => {
    const kind: Kind = ({
      Create: 'seed',
      Restore: 'seed',
      'Watch-only': 'watch',
      Ledger: 'ledger',
      WIF: 'wif',
      Policy: 'policy',
    } as const)[mode];

    if (!/^\d+$/.test(ix) || Number(ix) >= 2 ** 31) {
      throw new Error('Invalid account index.');
    }

    if (
      mode === 'Create' &&
      confirmation.trim().toLowerCase().replace(/\s+/g, ' ') !== phrase.toLowerCase()
    ) {
      throw new Error('Re-enter the recovery words in order.');
    }
    if (mode === 'Create' && pass.length > 0 && pass !== confirmPass) {
      throw new Error('Re-enter the exact BIP39 passphrase or leave both fields empty.');
    }

    const secret: Secret =
      kind === 'seed'
        ? { phrase: mode === 'Create' ? phrase : input.trim(), passphrase: pass }
        : kind === 'wif'
          ? { wif: input.trim() }
          : {};

    const a =
      kind === 'ledger'
        ? await pair(deviceId!, scheme, network, Number(ix))
        : await engine<Account>('account', {
            kind,
            network,
            scheme,
            index: Number(ix),
            ...secret,
            xpub: input.trim(),
            template: input.trim(),
            keys: keys.split(/\s+/).filter(Boolean),
          });

    if (alive.current) {
      await finish({ account: a, kind, scheme, deviceId }, secret);
    }
  };

  return (
    <Page>
      <Txt tone="title">Your wallet</Txt>
      <Txt tone="muted">
        Create a recovery phrase, restore an account, or connect a signer.
      </Txt>
      <Choices items={['mainnet', 'testnet', 'regtest']} value={network} set={switchNetwork} />
      <Card>
        <Choices
          items={methods}
          value={mode}
          set={(m) => {
            stop();
            setMode(m);
            setInput('');
            setPass('');
            setConfirmPass('');
            setPhrase('');
            setBackupStep(false);
            confirm('');
          }}
        />
        {mode !== 'Policy' && (
          <>
            <Txt tone="label">ADDRESS FORMAT</Txt>
            <Choices
              items={['segwit', 'taproot', 'nested', 'legacy']}
              value={scheme}
              set={schemeSet}
            />
          </>
        )}
        {mode === 'Ledger' && (
          <Txt tone="muted">
            {scheme === 'legacy'
              ? 'Stock Ledger Bitcoin firmware checks Bitcoin parent IDs for legacy inputs. Choose a SegWit format to receive spendable COIN.'
              : scheme === 'taproot'
                ? 'Taproot commits to all input amounts and scripts.'
                : 'The device shows its SegWit v0 input-amount warning. COIN parent IDs differ from Bitcoin parent IDs.'}
          </Txt>
        )}
        {['Create', 'Restore', 'Ledger'].includes(mode) && (
          <Field
            label="Account index"
            value={ix}
            set={setIx}
            keyboardType="number-pad"
          />
        )}
        {mode === 'Create' && (
          <>
            <Txt tone="label">RECOVERY WORDS</Txt>
            <Choices
              items={['12', '24']}
              value={words}
              set={(w) => {
                setWords(w);
                setPhrase('');
                setBackupStep(false);
                confirm('');
              }}
            />
            {!phrase ? (
              <Button
                title="Generate recovery phrase"
                onPress={() =>
                  run(async () => {
                    setPhrase(
                      await engine<string>('mnemonic', { words: Number(words) }),
                    );
                  })
                }
              />
            ) : !backupStep ? (
              <>
                <Txt tone="muted">
                  Write down each word in order. Anyone with these words and your
                  passphrase can spend your COIN.
                </Txt>
                <Txt tone="mono">{phrase}</Txt>
                <Button
                  title="I wrote down the words"
                  onPress={() => setBackupStep(true)}
                />
              </>
            ) : (
              <Field
                label="Confirm your recovery words in order"
                secret
                value={confirmation}
                set={confirm}
              />
            )}
          </>
        )}
        {mode === 'Restore' && (
          <Field label="Recovery words" value={input} set={setInput} secret />
        )}
        {(mode === 'Create' || mode === 'Restore') && (
          <>
            <Field label="BIP39 passphrase (optional)" secret value={pass} set={setPass} />
            <Txt tone="muted">This is not your wallet PIN. Restore requires the exact same BIP39 passphrase, recovery words, address format, account index and network. A different passphrase creates a different wallet. Keep backups securely; the passphrase cannot be reset.</Txt>
            {mode === 'Create' && pass.length > 0 && (
              <Field label="Confirm BIP39 passphrase" secret value={confirmPass} set={setConfirmPass} />
            )}
          </>
        )}
        {mode === 'Watch-only' && (
          <>
            <Field
              label="Account xpub / tpub, optionally with [fingerprint/path]"
              value={input}
              set={setInput}
              multi
            />
            <ScanButton title="Scan xpub" onData={(d) => setInput(d.trim())} />
          </>
        )}
        {mode === 'WIF' && (
          <>
            <Field
              label="Private key in WIF format"
              value={input}
              set={setInput}
              secret
            />
            <ScanButton title="Scan WIF key" onData={(d) => setInput(d.trim())} />
          </>
        )}
        {mode === 'Policy' && (
          <>
            <Field
              label="Public descriptor or BIP388 template"
              placeholder="wsh(sortedmulti(2,@0/**,@1/**))"
              value={input}
              set={setInput}
              multi
            />
            <ScanButton title="Scan policy" onData={(d) => setInput(d.trim())} />
            <Field
              label="Policy xpubs with origins, one per line"
              value={keys}
              set={setKeys}
              multi
            />
            <ScanButton
              title="Scan policy xpub"
              onData={(d) =>
                setKeys((prev) => (prev.trim() ? `${prev.trim()}\n${d.trim()}` : d.trim()))
              }
            />
          </>
        )}
        {mode === 'Ledger' ? (
          <>
            <Txt tone="muted">
              Unlock your Ledger and open Bitcoin or Bitcoin Test. The device
              displays Bitcoin-formatted addresses for the same scripts.
            </Txt>
            <Button
              title={scanning ? 'Stop scanning' : 'Scan nearby Ledgers'}
              onPress={() =>
                scanning
                  ? stop()
                  : run(async () => {
                      setDevices({});
                      setScanError('');
                      const s = await scan(
                        (id, name) => setDevices((d) => ({ ...d, [id]: name })),
                        (e) => {
                          setScanError(e.message);
                          stop();
                        },
                      );
                      if (!alive.current) {
                        s.unsubscribe();
                        return;
                      }
                      sub.current = s;
                      setScanning(true);
                    })
              }
            />
            {!!scanError && <Txt>{scanError}</Txt>}
            {Object.entries(devices).map(([id, name]) => (
              <Button
                key={id}
                title={`${name} · ${id.slice(-6)}`}
                onPress={() =>
                  run(async () => {
                    stop();
                    await save(id);
                  })
                }
              />
            ))}
          </>
        ) : (
          <Button
            title={mode === 'Create' ? 'Create wallet' : 'Open wallet'}
            primary
            disabled={mode === 'Create' ? !backupStep : !input.trim()}
            onPress={() => run(() => save())}
          />
        )}
      </Card>
    </Page>
  );
}
