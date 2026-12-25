import React, { useEffect, useRef, useState } from 'react';
import { Alert, Pressable, Share, View } from 'react-native';
import {
  ArrowDownLeft,
  ArrowUpRight,
  History,
  LayoutGrid,
  Settings2,
  Workflow,
} from 'lucide-react-native';
import {
  Account,
  Address,
  addresses,
  coins,
  engine,
  Network,
  Profile,
  Review,
  Secret,
  Signed,
} from './engine';
import {
  broadcast,
  connect,
  discover,
  endpoint,
  inspectTx,
  isDeterministicRejection,
  Snapshot,
  Submission,
} from './explorer';
import { ledger } from './ledger';
import {
  Button,
  Card,
  Choices,
  Code,
  Field,
  Page,
  Row,
  Run,
  ScanButton,
  Toggle,
  Txt,
  useColors,
} from './ui';
import {
  addressSyncKey,
  canSyncAddresses,
  Config,
  keyFor,
  read,
  Receipt,
  write,
} from './vault';
import packageInfo from '../package.json';

type Journal = { receive: number; change: number; receipts: Receipt[] };
const initial: Journal = { receive: 0, change: 0, receipts: [] };

type Tab = 'Wallet' | 'Activity' | 'Workbench' | 'Settings';
type Screen = Tab | 'Receive' | 'Send';
type Draft = { review: Review; changeIndex?: number; prior?: string };

type Props = {
  profile: Profile;
  config: Config;
  run: Run;
  alive: () => boolean;
  authorize: () => Promise<Secret>;
  configure: (c: Config) => Promise<void>;
  switchNetwork: (n: Network) => void;
  protect: (biometric: boolean) => Promise<void>;
  onResetWallet: () => Promise<void>;
};

const VALID_AMOUNT_RE = /^\d+(\.\d{1,8})?$/;

function parseCoinUri(raw: string): { address: string; amount?: string } {
  const trimmed = raw.trim().replace(/^coin:/i, '');
  const qIndex = trimmed.indexOf('?');
  if (qIndex === -1) {
    return { address: trimmed.trim() };
  }
  const address = trimmed.slice(0, qIndex).trim();
  const query = trimmed.slice(qIndex + 1);
  let amount: string | undefined;
  for (const part of query.split('&')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    let key = '';
    let val = '';
    try {
      key = decodeURIComponent(part.slice(0, eq)).toLowerCase();
      val = decodeURIComponent(part.slice(eq + 1)).trim();
    } catch {
      continue;
    }
    if (key === 'amount' && VALID_AMOUNT_RE.test(val)) {
      amount = val;
    }
  }
  return { address, amount };
}

export function Wallet({
  profile,
  config,
  run,
  alive,
  authorize,
  configure,
  switchNetwork,
  protect,
  onResetWallet,
}: Props) {
  const c = useColors();
  const [screen, go] = useState<Screen>('Wallet');
  const [book, setBook] = useState<Journal>(initial);
  const journal = useRef(initial);
  const ready = useRef(false);
  const sendRateEdited = useRef(false);

  const [snap, setSnap] = useState<Snapshot>();
  const [stale, setStale] = useState(false);
  const [reservedOps, setReservedOps] = useState<Set<string>>(new Set());
  const [addr, setAddr] = useState<Address>();
  const [verified, verify] = useState('');
  const [detail, setDetail] = useState<Awaited<ReturnType<typeof inspectTx>>>();

  const [to, setTo] = useState('');
  const [amount, setAmount] = useState('');
  const [sweep, setSweep] = useState(false);
  const [sendRate, setSendRate] = useState('2');
  const [bumpRate, setBumpRate] = useState('2');
  const [memo, setMemo] = useState('');
  const [strategy, pick] = useState('CoinSelect');
  const [rbf, setRbf] = useState(true);

  const [draft, setDraft] = useState<Draft>();
  const [signed, setSigned] = useState<Signed>();
  const [blob, setBlob] = useState('');
  const [other, setOther] = useState('');
  const [version, setVersion] = useState('v2');
  const [qr, setQr] = useState(false);

  const [explorer, setExplorer] = useState(config.explorer);
  const [rpc, setRpc] = useState(config.rpc);
  const [rpcAuth, setRpcAuth] = useState(config.rpcAuth ?? '');
  const [backup, setBackup] = useState<{ label: string; value: string }>();
  const [exportIndex, setExportIndex] = useState('0');
  const [change, setChange] = useState(false);

  const [newId, setNewId] = useState('');
  const [submission, setSubmission] = useState<Submission>();
  const [lookup, setLookup] = useState('');

  const net = config.network;
  const fixed =
    profile.kind === 'wif' ||
    (!profile.account.policy_keys.length &&
      !profile.account.policy_template.includes('*'));
  const storageKey = keyFor(profile);

  const acct = (): Account => ({
    ...profile.account,
    next_receive_index: journal.current.receive,
    next_change_index: journal.current.change,
  });

  const save = async (next: Journal) => {
    await write(storageKey, next);
    journal.current = next;
    if (alive()) {
      setBook(next);
    }
  };

  const guard = () => {
    if (!alive()) {
      throw new Error('Wallet locked.');
    }
  };

  const computeReserved = async (
    receipts: Receipt[],
    activityList: Snapshot['activity'] = [],
  ) => {
    const reserved = new Set<string>();
    for (const entry of receipts) {
      const onChain = activityList.find((t) => t.txid === entry.txid);
      if (!onChain?.confirmed) {
        try {
          const tx = await engine<{ spent: string[] }>('transaction', {
            hex: entry.hex,
          });
          tx.spent.forEach((op) => reserved.add(op));
        } catch {
          // Ignore unreadable cached receipt hex.
        }
      }
    }
    return reserved;
  };

  const loadSnapshot = async (cfg: Config): Promise<Snapshot> => {
    guard();
    if (!canSyncAddresses(cfg, profile)) {
      throw new Error('Allow address sync with your configured explorer before using online wallet features.');
    }
    // Keep an earlier successful snapshot labeled stale until every local
    // persistence/derivation step has also completed successfully.
    setStale(true);
    try {
      const snapshot = await discover(cfg, acct(), fixed, alive);
      guard();
      return snapshot;
    } catch (error) {
      if (alive()) setStale(true);
      throw error;
    }
  };

  const refresh = async (cfg = config) => {
    const snapshot = await loadSnapshot(cfg);

    const old = journal.current;
    const liveOutpoints = new Set(
      snapshot.utxos.map((u) => `${u.txid}:${u.vout}`),
    );
    const keptReceipts: Receipt[] = [];
    const nextReserved = new Set<string>();

    for (const entry of old.receipts) {
      const onChain = snapshot.activity.find((t) => t.txid === entry.txid);
      if (onChain?.confirmed) continue;
      try {
        const tx = await engine<{ spent: string[] }>('transaction', {
          hex: entry.hex,
        });
        if (tx.spent.length > 0 && tx.spent.some((op) => !liveOutpoints.has(op))) {
          continue;
        }
        tx.spent.forEach((op) => nextReserved.add(op));
      } catch {
        // Keep entry if local decode fails temporarily.
      }
      keptReceipts.push(entry);
    }

    const next = {
      ...old,
      receive: Math.max(old.receive, snapshot.receive),
      change: Math.max(old.change, snapshot.change),
      receipts: keptReceipts,
    };
    const nextAddress = (await addresses(acct(), false, next.receive))[0];
    guard();
    await save(next);
    guard();

    setReservedOps(nextReserved);
    setAddr(nextAddress);
    setSnap(snapshot);
    setStale(false);
    if (!sendRateEdited.current) {
      setSendRate(String(snapshot.rate));
    }
    setBumpRate((prev) => (prev === '2' ? String(Math.max(snapshot.rate, 2)) : prev));

  };

  useEffect(() => {
    run(async () => {
      const saved = await read<Journal>(storageKey);
      guard();
      journal.current = saved || initial;
      setBook(journal.current);
      ready.current = true;
      const res = await computeReserved(journal.current.receipts);
      guard();
      setReservedOps(res);
      setAddr((await addresses(acct(), false, journal.current.receive))[0]);
      if (canSyncAddresses(config, profile)) {
        await refresh();
      }
    });
  }, []);

  const navigate = (s: Screen) => {
    go(s);
    setBackup(undefined);
    verify('');
    setQr(false);
  };

  const moveAddress = async () => {
    if (!ready.current) {
      throw new Error('Wallet is opening.');
    }
    const n = journal.current.receive + 1;
    // The highest used index is found from address history, including fully spent outputs.
    if (!snap || stale || !canSyncAddresses(config, profile)) {
      throw new Error('Refresh the account before reserving another receive address.');
    }
    if (n >= snap.usedReceive + 20) {
      throw new Error(
        'Gap limit reached. Use a reserved address and refresh before rotating.',
      );
    }
    const next = (await addresses(acct(), false, n))[0];
    guard();
    await save({ ...journal.current, receive: n });
    setAddr(next);
    verify('');
  };

  const makeDraft = (d: Draft) => {
    setDraft(d);
    setSigned(undefined);
    setQr(false);
    setNewId('');
    setSubmission(undefined);
    go('Workbench');
  };

  const approveAddressSync = async () => {
    if (!config.explorer) throw new Error('Configure an HTTPS explorer first.');
    const next = { ...config, addressSyncApproved: addressSyncKey(config, profile) };
    await configure(next);
    guard();
    await refresh(next);
  };

  const pauseAddressSync = async () => {
    await configure({ ...config, addressSyncApproved: undefined });
    guard();
  };

  const build = async () => {
    const r = Number(sendRate);
    if (!Number.isInteger(r) || r < 1) {
      throw new Error(
        'Fee rate must be a whole number of at least 1 unit/vB.',
      );
    }
    const s = await loadSnapshot(config);

    const a = acct();
    a.next_change_index = Math.max(a.next_change_index, s.change);

    const reserved = new Set<string>();
    for (const entry of journal.current.receipts) {
      const onChain = s.activity.find((t) => t.txid === entry.txid);
      if (!onChain?.confirmed) {
        const tx = await engine<{ spent: string[] }>('transaction', {
          hex: entry.hex,
        });
        tx.spent.forEach((op) => reserved.add(op));
      }
    }

    if (sweep && s.utxos.some(u => !u.availability_known)) {
      throw new Error('Cannot verify all spendable outputs for Send Max. Update the explorer or wait for pending spends to confirm and sync again.');
    }
    const utxos = s.utxos.filter(
      (u) => u.availability_known && u.spendable && !reserved.has(`${u.txid}:${u.vout}`),
    );
    const review = await engine<Review>('build', {
      account: a,
      utxos,
      network: net,
      recipient: to.trim(),
      amount: sweep ? '' : amount.trim(),
      rate: r,
      rbf,
      memo,
      strategy,
      sweep,
    });
    // The engine appends change after the recipient and optional (untrimmed) memo.
    const hasChange = !sweep && review.outputs.length > (memo.length ? 2 : 1);
    if (hasChange && !fixed && a.next_change_index >= s.usedChange + 20) {
      throw new Error(
        'Pending change reservations reached the gap limit. Wait for address activity or choose a payment without change.',
      );
    }
    guard();

    const next = {
      ...journal.current,
      receive: Math.max(journal.current.receive, s.receive),
      // Local-only unsigned reviews do not expose an address. Do not consume
      // the recovery gap until the PSBT leaves this wallet (or is broadcast).
      change: a.next_change_index,
    };
    const nextAddress = (await addresses(acct(), false, next.receive))[0];
    guard();
    await save(next);
    guard();
    setAddr(nextAddress);
    verify('');
    setReservedOps(reserved);
    setSnap(s);
    setStale(false);
    makeDraft({
      review,
      changeIndex: hasChange ? a.next_change_index : undefined,
    });
  };

  const exposedChange = (d: Draft): number =>
    !fixed && d.changeIndex !== undefined && d.changeIndex >= 0
      ? Math.max(journal.current.change, d.changeIndex + 1)
      : journal.current.change;

  const reserveExposedChange = async (d: Draft) => {
    const next = exposedChange(d);
    if (next !== journal.current.change) {
      await save({ ...journal.current, change: next });
    }
    guard();
  };

  const sign = async () => {
    if (!draft) return;
    const psbt = draft.review.psbt_v0_base64;
    let review: Review;
    if (profile.kind === 'ledger') {
      await reserveExposedChange(draft);
      review = await ledger<Review>(profile.deviceId!, 'sign', {
        account: acct(),
        psbt,
      });
    } else {
      const secret = await authorize();
      guard();
      review = await engine<Review>('sign', { ...secret, network: net, psbt });
    }
    guard();
    setDraft({ ...draft, review });
    setSigned(undefined);
  };

  const send = async () => {
    if (!draft || !signed) return;
    const previousReceipts = journal.current.receipts;
    const receipt: Receipt = {
      ...signed,
      psbt: draft.review.psbt_v0_base64,
      changeIndex: draft.changeIndex ?? -1,
    };
    const recorded = previousReceipts.filter((r) => r.txid !== signed.txid);
    const nextReceipts = [receipt, ...recorded];

    // Persist before the request. A timeout may happen after a node has accepted the payment.
    await save({
      ...journal.current,
      change: exposedChange(draft),
      receipts: nextReceipts,
    });
    guard();
    const res = await computeReserved(nextReceipts, snap?.activity);
    guard();
    setReservedOps(res);

    let accepted: Submission;
    try {
      accepted = await broadcast(config, signed);
    } catch (err) {
      // Remove unaccepted receipt on deterministic node rejections so UTXOs aren't stranded locked.
      if (isDeterministicRejection(err)) {
        await save({ ...journal.current, receipts: previousReceipts });
        const restoredReserved = await computeReserved(
          previousReceipts,
          snap?.activity,
        );
        if (alive()) {
          setReservedOps(restoredReserved);
        }
      }
      throw err;
    }

    guard();
    setNewId(signed.txid);
    setSubmission(accepted);
    setSigned(undefined);
    setDraft(undefined);
    setSweep(false);
    go('Activity');
    if (canSyncAddresses(config, profile)) await refresh();
  };

  const dismissReceipt = async (txid: string) => {
    const nextReceipts = journal.current.receipts.filter((r) => r.txid !== txid);
    await save({ ...journal.current, receipts: nextReceipts });
    guard();
    const res = await computeReserved(nextReceipts, snap?.activity);
    guard();
    setReservedOps(res);
  };

  const confirmDismissReceipt = (txid: string) => {
    Alert.alert(
      'Dismiss Pending Submission?',
      'Only dismiss if you are sure this transaction was not accepted by the network. Dismissing releases reserved UTXOs locally.',
      [
        { text: 'Cancel', style: 'cancel' },
        {
          text: 'Dismiss',
          style: 'destructive',
          onPress: () => run(() => dismissReceipt(txid)),
        },
      ],
    );
  };

  const replace = async (r: Receipt) => {
    const feeRate = Number(bumpRate);
    if (!Number.isInteger(feeRate) || feeRate < 1) {
      throw new Error(
        'Replacement fee rate must be a whole number of at least 1 unit/vB.',
      );
    }
    const tx = await inspectTx(config, r.txid);
    if (tx.confirmations !== 0) {
      throw new Error('Only pending transactions can be replaced.');
    }
    const review = await engine<Review>('bump', {
      account: acct(),
      network: net,
      psbt: r.psbt,
      previousHex: r.hex,
      changeIndex: r.changeIndex,
      rate: feeRate,
    });
    makeDraft({ review, changeIndex: r.changeIndex, prior: r.txid });
  };

  const confirmReset = () =>
    Alert.alert(
      'Reset / Switch Wallet',
      `Remove the stored wallet on ${net} from this device so you can create or import a different wallet? Make sure your recovery phrase or key is backed up first.`,
      [
        { text: 'Cancel', style: 'cancel' },
        {
          text: 'Reset Wallet',
          style: 'destructive',
          onPress: () => run(onResetWallet),
        },
      ],
    );

  const inspect = (txid: string) =>
    run(async () => {
      const d = await inspectTx(config, txid);
      guard();
      setDetail(d);
    });

  const activity = snap?.activity || [];
  const spendable = snap
    ? snap.utxos
        .filter((u) => u.availability_known && u.spendable && !reservedOps.has(`${u.txid}:${u.vout}`))
        .reduce((s, u) => s + u.value, 0)
    : 0;

  const availabilityIncomplete = snap?.utxos.some(u => !u.availability_known) ?? false;

  const row = (t: (typeof activity)[number]) => (
    <Pressable
      accessibilityRole="button"
      key={t.txid}
      onPress={() => inspect(t.txid)}
      style={{
        paddingVertical: 12,
        borderTopWidth: 1,
        borderColor: c.line,
        gap: 5,
      }}
    >
      <Row>
        {t.net_units >= 0 ? (
          <ArrowDownLeft color={c.muted} size={16} />
        ) : (
          <ArrowUpRight color={c.muted} size={16} />
        )}
        <Txt tone="mono">{coins(t.net_units)} COIN</Txt>
      </Row>
      <Txt tone="muted">
        {t.confirmed ? 'Confirmed (reported)' : 'Pending (reported)'} · {t.txid.slice(0, 14)}…
      </Txt>
    </Pressable>
  );

  const primaryTab = screen === 'Send' || screen === 'Receive' ? 'Wallet' : screen;

  return (
    <>
      <Page key={screen}>
        <Txt tone="title">
          {screen === 'Wallet'
            ? 'Portfolio'
            : screen === 'Workbench'
              ? 'PSBT workbench'
              : screen}
        </Txt>

        {screen === 'Wallet' && (
          <>
            <Card>
              <Txt tone="label">EXPLORER SPENDABLE BALANCE</Txt>
              <Txt tone="big">{snap && !availabilityIncomplete ? coins(spendable) : '—'}</Txt>
              {availabilityIncomplete && (
                <Txt tone="muted">
                  Explorer cannot identify all pending-spend reservations. Known spendable:
                  {' '}{coins(spendable)} COIN. Update the explorer or wait for confirmation.
                </Txt>
              )}
              {snap && (stale || !canSyncAddresses(config, profile)) && (
                <Txt tone="muted">
                  {canSyncAddresses(config, profile)
                    ? 'Last synced balance · not refreshed'
                    : 'Last synced balance · address sync paused'}
                </Txt>
              )}
              <Txt tone="muted">
                COIN ·{' '}
                {profile.kind === 'seed'
                  ? 'Recovery phrase'
                  : profile.kind === 'ledger'
                    ? 'Ledger'
                    : profile.kind === 'wif'
                      ? 'Imported key'
                      : 'Watch-only'}
              </Txt>
              <Row>
                <Button primary title="↗  Send" onPress={() => navigate('Send')} />
                <Button title="↙  Receive" onPress={() => navigate('Receive')} />
              </Row>
            </Card>

            <Card>
              <Txt tone="label">NETWORK</Txt>
              <Row>
                <Txt>{snap ? `Block ${snap.height}` : 'Awaiting sync'}</Txt>
                {snap && <Txt tone="mono">{snap.rate} units/vB</Txt>}
              </Row>
              {canSyncAddresses(config, profile) ? (
                <Row>
                  <Button title="Refresh account" onPress={() => run(refresh)} />
                  <Button title="Pause address sync" onPress={() => run(pauseAddressSync)} />
                </Row>
              ) : (
                <>
                  <Txt tone="muted">
                    Your configured explorer receives your public wallet addresses and can
                    associate them with one another and your connection. If configured,
                    the RPC server also receives transaction IDs. No private keys are sent.
                    Use trusted or self-hosted endpoints for more privacy.
                  </Txt>
                  <Txt tone="mono">{config.explorer || 'No explorer configured'}</Txt>
                  {!!config.rpc && <Txt tone="mono">{config.rpc}</Txt>}
                  <Button
                    title="Allow address sync"
                    disabled={!config.explorer}
                    onPress={() => run(approveAddressSync)}
                  />
                </>
              )}
            </Card>

            <Card>
              <Txt>Recent activity</Txt>
              {activity.length ? (
                activity.slice(0, 3).map(row)
              ) : (
                <Txt tone="muted">
                  {snap
                    ? 'No transactions found.'
                    : 'Sync to load transactions.'}
                </Txt>
              )}
            </Card>
          </>
        )}

        {screen === 'Receive' && (
          <Card>
            <Txt tone="label">
              {fixed ? 'IMPORTED ADDRESS' : `RECEIVE ADDRESS · ${book.receive}`}
            </Txt>
            {addr && (
              <>
                <Code value={addr.address} />
                <Txt tone="mono" selectable>
                  {addr.address}
                </Txt>
                <Txt tone="muted">{addr.path}</Txt>
              </>
            )}
            {!fixed && (
              <Button
                title="Reserve next address"
                onPress={() => run(moveAddress)}
              />
            )}
            {profile.kind === 'ledger' && (
              <Button
                title="Verify on Ledger"
                onPress={() =>
                  run(async () => {
                    const r = await ledger<{ device: string; coin: string }>(
                      profile.deviceId!,
                      'address',
                      { account: acct(), index: book.receive, change: false },
                    );
                    if (r.coin !== addr?.address) {
                      throw new Error('Device address differs.');
                    }
                    verify(`Verified device address ${r.device}`);
                  })
                }
              />
            )}
            {!!verified && <Txt tone="mono">{verified}</Txt>}
          </Card>
        )}

        {screen === 'Send' && (
          <Card>
            <Field label="Recipient address" value={to} set={setTo} />
            <ScanButton
              onData={(raw) => {
                const parsed = parseCoinUri(raw);
                setTo(parsed.address);
                if (parsed.amount !== undefined) {
                  setSweep(false);
                  setAmount(parsed.amount);
                }
              }}
            />
            <View
              style={{ flexDirection: 'row', alignItems: 'flex-end', gap: 10 }}
            >
              <View style={{ flex: 1 }}>
                <Field
                  label="Amount in COIN"
                  value={sweep && snap ? coins(spendable) : amount}
                  set={(v) => {
                    setSweep(false);
                    setAmount(v);
                  }}
                  keyboardType="decimal-pad"
                  placeholder="0.00000000"
                />
              </View>
              <Button
                title="Max"
                primary={sweep}
                disabled={availabilityIncomplete && !sweep}
                onPress={() => {
                  const next = !sweep;
                  setSweep(next);
                  if (next && snap) {
                    setAmount(coins(spendable));
                  }
                }}
              />
            </View>
            {sweep && (
              <Txt tone="muted">
                Max send (sweep): sends all spendable UTXOs
                {snap ? ` (${coins(spendable)} COIN)` : ''} minus exact network
                fee with no change output.
              </Txt>
            )}
            <Field
              label="Fee rate · base units per vbyte"
              value={sendRate}
              set={(v) => {
                sendRateEdited.current = true;
                setSendRate(v);
              }}
              keyboardType="number-pad"
            />
            {!sweep && (
              <>
                <Txt tone="label">COIN SELECTION</Txt>
                <Choices
                  items={['CoinSelect', 'DeepFirst', 'Merge']}
                  value={strategy}
                  set={pick}
                />
              </>
            )}
            <Toggle title="Allow fee replacement" on={rbf} set={setRbf} />
            <Field
              label="Public memo (optional, 80 bytes)"
              value={memo}
              set={setMemo}
            />
            {!canSyncAddresses(config, profile) && (
              <Txt tone="muted">Allow address sync on the Wallet tab before building a payment.</Txt>
            )}
            <Button
              primary
              title="Review payment"
              disabled={!canSyncAddresses(config, profile) || !to.trim() || (!sweep && !amount.trim())}
              onPress={() => run(build)}
            />
          </Card>
        )}

        {screen === 'Activity' && (
          <>
            {!!newId && (
              <Card>
                <Txt>Accepted by node · awaiting confirmation</Txt>
                <Txt tone="muted">
                  {submission?.relayQueued === true
                    ? 'Peer relay queued'
                    : submission?.relayQueued === false
                      ? 'Locally accepted; peer relay not queued'
                      : 'Peer relay not verified'}
                </Txt>
                <Txt tone="mono" selectable>
                  {newId}
                </Txt>
              </Card>
            )}
            <Card>
              <Field
                label="Inspect transaction ID"
                value={lookup}
                set={setLookup}
              />
              <Row>
                <Button title="Inspect" onPress={() => inspect(lookup.trim())} />
                <Button title="Refresh" disabled={!canSyncAddresses(config, profile)} onPress={() => run(refresh)} />
              </Row>
              {detail && (
                <>
                  <Txt tone="mono" selectable>
                    {detail.txid}
                  </Txt>
                  <Txt>
                    {detail.proof === true ? detail.status : 'Explorer reports ' + detail.status} · {detail.confirmations} {detail.proof === true ? '' : 'reported '}confirmations
                  </Txt>
                  {!detail.hexVerified && (
                    <Txt tone="muted">
                      Note: raw transaction hex could not be verified locally.
                    </Txt>
                  )}
                  {detail.block && <Txt tone="mono">{detail.block}</Txt>}
                  <Txt>{detail.proofMessage}</Txt>
                  {detail.memos.map((m, i) => (
                    <Txt key={i}>{m}</Txt>
                  ))}
                </>
              )}
            </Card>
            <Card>
              <Txt>Transactions</Txt>
              {activity.length ? (
                activity.map(row)
              ) : (
                <Txt tone="muted">No synced transactions.</Txt>
              )}
            </Card>
            {!!book.receipts.length && (
              <Card>
                <Txt>Local submissions</Txt>
                <Field
                  label="Replacement fee rate · units/vB"
                  value={bumpRate}
                  set={setBumpRate}
                  keyboardType="number-pad"
                />
                {book.receipts.map((r) => (
                  <View key={r.txid} style={{ gap: 8 }}>
                    <Txt tone="mono" selectable>
                      {r.txid}
                    </Txt>
                    <Row>
                      <Button
                        title="Retry broadcast"
                        onPress={() =>
                          run(async () => {
                            const accepted = await broadcast(config, r);
                            guard();
                            setNewId(r.txid);
                            setSubmission(accepted);
                            if (canSyncAddresses(config, profile)) await refresh();
                          })
                        }
                      />
                      {r.changeIndex >= 0 && (
                        <Button
                          title="Review fee bump"
                          onPress={() => run(() => replace(r))}
                        />
                      )}
                      <Button
                        title="Dismiss"
                        onPress={() => confirmDismissReceipt(r.txid)}
                      />
                    </Row>
                  </View>
                ))}
              </Card>
            )}
          </>
        )}

        {screen === 'Workbench' && (
          <>
            <Card>
              <Field
                label="PSBT · base64 or hex"
                value={blob}
                set={setBlob}
                multi
              />
              <Row>
                <ScanButton psbt onData={setBlob} />
                <Button
                  title="Inspect PSBT"
                  onPress={() =>
                    run(async () =>
                      makeDraft({
                        review: await engine<Review>('inspect', {
                          psbt: blob.trim(),
                          network: net,
                        }),
                      }),
                    )
                  }
                />
              </Row>
            </Card>
            {draft && (
              <>
                <Card>
                  <Txt tone="label">
                    {draft.prior ? 'REPLACEMENT OUTPUTS' : 'TRANSACTION OUTPUTS'}
                  </Txt>
                  {draft.review.outputs.map((o, i) => (
                    <View key={i} style={{ gap: 4 }}>
                      <Txt tone="mono">{coins(o.value)} COIN</Txt>
                      <Txt tone="mono" selectable>
                        {o.address === 'OP_RETURN'
                          ? `${o.address} · ${o.script}`
                          : o.address}
                      </Txt>
                    </View>
                  ))}
                  <Txt tone="label">NETWORK FEE</Txt>
                  <Txt tone="mono">
                    {draft.review.fee === null
                      ? 'Unknown'
                      : `${coins(draft.review.fee)} COIN`}
                  </Txt>
                  <Txt tone="muted">
                    {draft.review.inputs.length} input(s) ·{' '}
                    {draft.review.outputs.length} output(s)
                  </Txt>
                  {['seed', 'wif', 'ledger'].includes(profile.kind) && (
                    <Button
                      primary
                      title={
                        profile.kind === 'ledger'
                          ? 'Review and sign on Ledger'
                          : 'Authorize signature'
                      }
                      onPress={() => run(sign)}
                    />
                  )}
                  <Button
                    title="Finalize and verify signatures"
                    onPress={() =>
                      run(async () =>
                        setSigned(
                          await engine<Signed>('finalize', {
                            psbt: draft.review.psbt_v0_base64,
                            network: net,
                          }),
                        ),
                      )
                    }
                  />
                  {signed && (
                    <>
                      <Txt tone="mono">{signed.txid}</Txt>
                      <Button
                        primary
                        title="Broadcast signed transaction"
                        onPress={() => run(send)}
                      />
                    </>
                  )}
                </Card>
                <Card>
                  <Txt>Air-gapped transfer</Txt>
                  <Choices
                    items={['v0', 'v2']}
                    value={version}
                    set={setVersion}
                  />
                  <Button
                    title={qr ? 'Hide transfer' : 'Show transfer QR'}
                    onPress={() => {
                      if (qr) return setQr(false);
                      run(async () => {
                        // Persist before the QR or Share control exposes the PSBT.
                        await reserveExposedChange(draft);
                        setQr(true);
                      });
                    }}
                  />
                  {qr && (
                    <Code
                      psbt
                      value={
                        version === 'v0'
                          ? draft.review.psbt_v0_base64
                          : draft.review.psbt_v2_base64
                      }
                    />
                  )}
                  <Field
                    label="Cosigner PSBT"
                    multi
                    value={other}
                    set={setOther}
                  />
                  <ScanButton psbt onData={setOther} />
                  <Button
                    title="Combine signatures"
                    onPress={() =>
                      run(async () => {
                        const review = await engine<Review>('combine', {
                          psbt: draft.review.psbt_v0_base64,
                          other: other.trim(),
                          network: net,
                        });
                        setDraft({ ...draft, review });
                        setSigned(undefined);
                        setOther('');
                      })
                    }
                  />
                </Card>
              </>
            )}
          </>
        )}

        {screen === 'Settings' && (
          <>
            <Card>
              <Txt tone="label">NETWORK</Txt>
              <Choices
                items={['mainnet', 'testnet', 'regtest']}
                value={net}
                set={switchNetwork}
              />
              <Field
                label="HTTPS explorer URL"
                value={explorer}
                set={setExplorer}
              />
              <Field
                label="HTTPS JSON-RPC URL (optional)"
                value={rpc}
                set={(value) => {
                  if (value !== rpc) {
                    setRpc(value);
                    setRpcAuth('');
                  }
                }}
              />
              <Field
                label="RPC Basic Auth (user:pass)"
                value={rpcAuth}
                set={setRpcAuth}
                secret
                placeholder="__cookie__:secret"
              />
              <Txt tone="muted">
                Credentials are specific to this RPC URL. If upgrading from a version that
                stored unbound credentials, enter them again.
              </Txt>
              <Button
                title="Verify and save endpoints"
                onPress={() =>
                  run(async () => {
                    const next: Config = {
                      ...config,
                      explorer: endpoint(explorer),
                      rpc: rpc.trim() ? endpoint(rpc) : '',
                      rpcAuth: rpcAuth.trim(),
                    };
                    if (addressSyncKey(next, profile) !== addressSyncKey(config, profile)) {
                      next.addressSyncApproved = undefined;
                    }
                    await connect(next);
                    await configure(next);
                    setSnap(undefined);
                    setStale(false);
                  })
                }
              />
            </Card>
            <Card>
              <Txt>Device security</Txt>
              <Toggle
                title="Allow biometric unlock"
                on={config.biometric}
                set={(b) => run(() => protect(b))}
              />
              <Txt tone="muted">
                Device passcode fallback is available. The wallet locks when
                backgrounded.
              </Txt>
            </Card>
            <Card>
              <Txt>Backup and export</Txt>
              {profile.kind === 'seed' && (
                <Txt tone="muted">
                  Restore requires the same recovery words, exact BIP39 passphrase
                  (if used), address format ({profile.scheme}), account path
                  ({profile.account.derivation_path ?? 'unknown'}) and network ({net}).
                  Keep these details securely and separately from public descriptors.
                </Txt>
              )}
              <Button
                title="Share public descriptor"
                onPress={() =>
                  run(async () => {
                    const message = await engine<string>('descriptor', {
                      account: acct(),
                    });
                    await Share.share({ message });
                  })
                }
              />
              {profile.kind === 'seed' && (
                <Button
                  title="Reveal recovery words"
                  onPress={() =>
                    run(async () => {
                      const s = await authorize();
                      guard();
                      if (!('phrase' in s)) throw new Error('No recovery words stored.');
                      setBackup({ label: 'Recovery words', value: s.phrase });
                    })
                  }
                />
              )}
              {profile.kind === 'seed' && (
                <>
                  <Button
                    title="Reveal BIP39 passphrase"
                    onPress={() =>
                      run(async () => {
                        const s = await authorize();
                        guard();
                        if (!('phrase' in s)) throw new Error('No seed stored.');
                        setBackup({
                          label: 'BIP39 passphrase (exact characters between brackets)',
                          value: s.passphrase ? '[' + s.passphrase + ']' : 'No passphrase configured.',
                        });
                      })
                    }
                  />
                  <Field
                    label="Child index for WIF export"
                    value={exportIndex}
                    set={setExportIndex}
                    keyboardType="number-pad"
                  />
                  <Toggle
                    title="Export from change chain"
                    on={change}
                    set={setChange}
                  />
                </>
              )}
              {['seed', 'wif'].includes(profile.kind) && (
                <Button
                  title="Reveal private WIF"
                  onPress={() =>
                    run(async () => {
                      if (
                        profile.kind === 'seed' &&
                        (!/^\d+$/.test(exportIndex) ||
                          Number(exportIndex) >= 2 ** 31)
                      ) {
                        throw new Error('Invalid child index.');
                      }
                      const s = await authorize();
                      guard();
                      const key = await engine<string>('exportWif', {
                        account: acct(),
                        ...s,
                        index: Number(exportIndex || 0),
                        change,
                      });
                      guard();
                      setBackup({ label: 'Private WIF key', value: key });
                    })
                  }
                />
              )}
              {!!backup && (
                <>
                  <Txt tone="label">{backup.label}</Txt>
                  <Txt tone="mono">{backup.value}</Txt>
                  <Button title="Hide backup" onPress={() => setBackup(undefined)} />
                </>
              )}
            </Card>
            <Card>
              <Txt>Wallet vault</Txt>
              <Txt tone="muted">
                Remove the stored wallet on {net} from this device to switch or
                onboard a different wallet.
              </Txt>
              <Button title="Reset / Switch Wallet" onPress={confirmReset} />
              <Txt tone="muted">The Coin LedgerHQ Mobile · v{packageInfo.version}</Txt>
            </Card>
          </>
        )}
      </Page>

      <View
        style={{
          flexDirection: 'row',
          borderTopWidth: 1,
          borderColor: c.line,
          backgroundColor: c.card,
          paddingVertical: 6,
        }}
      >
        {(
          [
            ['Wallet', LayoutGrid],
            ['Activity', History],
            ['Workbench', Workflow],
            ['Settings', Settings2],
          ] as const
        ).map(([name, Icon]) => (
          <Pressable
            key={name}
            accessibilityRole="tab"
            accessibilityState={{ selected: primaryTab === name }}
            onPress={() => navigate(name)}
            style={{
              flex: 1,
              minHeight: 50,
              alignItems: 'center',
              justifyContent: 'center',
              gap: 4,
            }}
          >
            <Icon color={primaryTab === name ? c.text : c.muted} size={20} />
            <Txt tone="label" color={primaryTab === name ? c.text : c.muted}>
              {name}
            </Txt>
          </Pressable>
        ))}
      </View>
    </>
  );
}
