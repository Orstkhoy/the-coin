// Offline component and transport regressions. Real source is transpiled, with
// only platform modules / the ledger and network replaced by deterministic fakes.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');
const ts = require('typescript');
const root = path.join(__dirname, '..');
const packageInfo = require('../package.json');

function source(file, modules, globals = {}) {
  const { outputText } = ts.transpileModule(fs.readFileSync(path.join(root, file), 'utf8'), {
    fileName: file,
    compilerOptions: { module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.React,
      target: ts.ScriptTarget.ES2022, esModuleInterop: true }
  });
  const result = { exports: {} };
  vm.runInThisContext('(function(require,module,exports,fetch) {' + outputText + '\n})', {
    filename: file,
  })((name) => {
    assert.ok(Object.hasOwn(modules, name), 'Unexpected platform dependency: ' + name);
    return modules[name];
  }, result, result.exports, globals.fetch);
  return result.exports;
}

function hookRenderer() {
  const slots = [];
  let i = 0, pendingEffects = [];
  const React = {
    createElement: (type, props, ...children) => ({ type, props: props || {}, children }),
    useState: initial => {
      const n = i++;
      if (!(n in slots)) slots[n] = typeof initial === 'function' ? initial() : initial;
      return [slots[n], value => { slots[n] = typeof value === 'function' ? value(slots[n]) : value; }];
    },
    useRef: initial => {
      const n = i++;
      if (!(n in slots)) slots[n] = { current: initial };
      return slots[n];
    },
    useEffect: fn => {
      const n = i++;
      if (!(n in slots)) {
        slots[n] = true;
        pendingEffects.push(fn);
      }
    },
    useCallback: fn => { i++; return fn; },
    Fragment: 'Fragment',
  };
  return {
    React,
    render: (fn, props) => {
      i = 0;
      const tree = fn(props);
      const effects = pendingEffects;
      pendingEffects = [];
      effects.forEach(effect => effect());
      return tree;
    },
  };
}

function find(tree, pred) {
  if (!tree || typeof tree !== 'object') return;
  if (Array.isArray(tree)) {
    for (const child of tree) {
      const x = find(child, pred);
      if (x) return x;
    }
  } else {
    if (pred(tree)) return tree;
    return find(tree.children, pred);
  }
}
function button(tree, title) {
  const found = find(tree, t => t.type === 'Button' && t.props.title === title);
  assert.ok(found, 'Missing button: ' + title);
  assert.notEqual(found.props.disabled, true, 'Disabled button: ' + title);
  return found.props.onPress;
}
function field(tree, label) {
  const found = find(tree, t => t.type === 'Field' && t.props.label === label);
  assert.ok(found, 'Missing field: ' + label);
  return found.props.set;
}
const ui = Object.fromEntries([
  'Button', 'Card', 'Choices', 'Code', 'Field', 'Page', 'Row', 'ScanButton',
  'Toggle', 'Txt', 'Header', 'Notice',
].map(x => [x, x]));
ui.Busy = { Provider: 'Busy.Provider' };
ui.useColors = () => ({});
const account = {
  network: 'regtest', name: 'fixture', policy_template: 'wpkh(@0/**)',
  policy_keys: ['synthetic'], next_receive_index: 0, next_change_index: 0,
};
const profile = { account, kind: 'seed', scheme: 'segwit' };
const addr = { address: 'fixture-address', script: '0014', index: 0, change: false };
const fakeConfig = { explorer: 'https://fixture.invalid', rpc: '', network: 'regtest', biometric: true };
const vault = source('src/vault.ts', {
  'react-native-keychain': {}, '@react-native-async-storage/async-storage': {},
});
const approved = { ...fakeConfig, addressSyncApproved: vault.addressSyncKey(fakeConfig, profile) };
const snapshot = {
  utxos: [], activity: [], rate: 2, height: 5, receive: 0, change: 0, usedReceive: 0, usedChange: 0,
};
const review = (hasChange, memo = '') => ({
  inputs: [], outputs: [
    { address: 'recipient', value: 10, script: '01' },
    ...(memo ? [{ address: 'OP_RETURN', value: 0, script: '02' }] : []),
    ...(hasChange ? [{ address: 'wallet-change', value: 2, script: '03' }] : []),
  ], fee: 1, total_in: 13, psbt_v0_base64: 'fixture-v0', psbt_v2_base64: 'fixture-v2',
});
function walletFixture({ config = approved, cursor = 0, hasChange = true, kind = 'seed' } = {}) {
  const hooks = hookRenderer();
  let journal = { receive: 0, change: cursor, receipts: [] };
  let task = Promise.resolve(), calls = [], failWrite = false, failScan = false;
  let currentSnapshot = snapshot;
  const { Wallet } = source('src/Wallet.tsx', {
    react: hooks.React, 'react-native': { Alert: {}, Pressable: 'Pressable', Share: {}, View: 'View' },
    'lucide-react-native': {},
    './engine': {
      addresses: async (_account, change, index) => [{ ...addr, address: 'fixture-address-' + index, change, index }], coins: n => String(n),
      engine: async (op, args) => {
        if (op === 'build') return review(hasChange && !args.sweep, args.memo);
        if (op === 'sign') return review(hasChange);
        if (op === 'finalize') return { txid: 'fixture-txid', hex: '00' };
        if (op === 'transaction') return { spent: [] };
        throw new Error('Unexpected mocked engine operation: ' + op);
      },
    },
    './explorer': {
      discover: async () => {
        calls.push('discover');
        if (failScan) throw new Error('Synthetic sync failure');
        return currentSnapshot;
      },
      broadcast: async () => { calls.push('broadcast'); return { relayQueued: false }; },
      isDeterministicRejection: () => false,
      endpoint: value => value.trim(),
      connect: async c => { calls.push({ endpoint: c.rpc, auth: c.rpcAuth }); },
    },
    './ledger': { ledger: async () => { calls.push('ledger'); return review(hasChange); } },
    './ui': ui, '../package.json': packageInfo,
    './vault': {
      ...vault, keyFor: () => 'fixture-only',
      read: async () => journal,
      write: async (_, next) => {
        calls.push('persist:' + next.change);
        if (failWrite) throw new Error('Synthetic persistence failure');
        journal = structuredClone(next);
      },
    },
  });
  const props = {
    config, profile: { ...profile, kind, deviceId: 'fixture' }, alive: () => true, run: work => { task = work(); },
    authorize: async () => ({ phrase: 'not-a-real-seed', passphrase: '' }),
    configure: async next => { props.config = next; },
  };
  const render = () => hooks.render(Wallet, props);
  async function press(title) {
    task = Promise.resolve();
    button(render(), title)();
    await task;
  }
  async function payment(memo = '') {
    await press('↗  Send');
    field(render(), 'Recipient address')('recipient');
    field(render(), 'Amount in COIN')('0.01');
    field(render(), 'Public memo (optional, 80 bytes)')(memo);
    await press('Review payment');
  }
  function tab(name) {
    const tab = find(render(), t => t.props.accessibilityRole === 'tab' &&
      find(t, x => x.type === 'Txt' && x.children.includes(name)));
    assert.ok(tab);
    tab.props.onPress();
  }
  return {
    render, press, payment, tab, walletTab: () => tab('Wallet'), props, wait: () => task,
    nextReceive: n => { currentSnapshot = { ...snapshot, receive: n, usedReceive: n }; },
    nextUtxos: utxos => { currentSnapshot = { ...snapshot, utxos }; },
    get journal() { return journal; },
    get calls() { return calls; },
    failWrites: () => { failWrite = true; },
    failScans: () => { failScan = true; },
  };
}

test('wallet unlock does not disclose addresses until the configured endpoints are approved', async () => {
  const f = walletFixture({ config: fakeConfig });
  f.render();
  await f.wait();
  assert.ok(!f.calls.includes('discover'));
  await f.press('Allow address sync');
  assert.equal(vault.canSyncAddresses(f.props.config, profile), true);
  assert.equal(f.calls.filter(x => x === 'discover').length, 1);
  assert.equal(vault.canSyncAddresses({ ...f.props.config, explorer: 'https://new.invalid' }, profile), false);
  assert.equal(vault.canSyncAddresses({ ...f.props.config, rpc: 'https://rpc.invalid' }, profile), false);
  assert.equal(vault.canSyncAddresses({ ...f.props.config, network: 'testnet' }, profile), false);
  assert.equal(vault.canSyncAddresses(f.props.config, {
    ...profile, account: { ...account, policy_keys: ['different-public-account'] }
  }), false);
  await f.press('Pause address sync');
  assert.equal(vault.canSyncAddresses(f.props.config, profile), false);
  assert.equal(f.calls.filter(x => x === 'discover').length, 1);
});
test('25 abandoned local drafts do not exhaust the change gap; QR/share reserves exactly once', async () => {
  const f = walletFixture();
  f.render();
  await f.wait();
  for (let i = 0; i < 25; i++) {
    await f.payment();
    f.walletTab();
  }
  assert.equal(f.journal.change, 0);
  assert.equal(f.journal.receipts.length, 0);
  await f.payment();
  await f.press('Show transfer QR');
  assert.equal(f.journal.change, 1);
  assert.ok(find(f.render(), t => t.type === 'Code' && t.props.psbt));
  await f.press('Hide transfer');
  await f.press('Show transfer QR');
  assert.equal(f.journal.change, 1);
  await f.press('Hide transfer');
  f.walletTab();
  await f.payment();
  assert.equal(f.journal.change, 1);
  await f.press('Show transfer QR');
  assert.equal(f.journal.change, 2);
});
test('a change-bearing draft at the full gap is rejected but exact no-change and whitespace memo remain usable', async () => {
  const f = walletFixture({ cursor: 20 });
  f.render();
  await f.wait();
  await assert.rejects(() => f.payment(), /gap limit/);
  assert.equal(f.journal.change, 20);
  const exact = walletFixture({ cursor: 20, hasChange: false });
  exact.render();
  await exact.wait();
  await exact.payment(' ');
  await exact.press('Show transfer QR');
  assert.equal(exact.journal.change, 20);
  const sweep = walletFixture({ cursor: 20 });
  sweep.render();
  await sweep.wait();
  await sweep.press('↗  Send');
  field(sweep.render(), 'Recipient address')('recipient');
  await sweep.press('Max');
  await sweep.press('Review payment');
  await sweep.press('Show transfer QR');
  assert.equal(sweep.journal.change, 20);
});
test('a failed durable reservation never exposes a QR/Share', async () => {
  const f = walletFixture();
  f.render();
  await f.wait();
  await f.payment();
  f.failWrites();
  await assert.rejects(() => f.press('Show transfer QR'), /persistence failure/);
  assert.equal(f.journal.change, 0);
  assert.ok(!find(f.render(), t => t.type === 'Code' && t.props.psbt));
});
test('Ledger sign reserves the exposed change before calling the external device', async () => {
  const f = walletFixture({ kind: 'ledger' });
  f.render();
  await f.wait();
  await f.payment();
  await f.press('Review and sign on Ledger');
  assert.equal(f.journal.change, 1);
  const i = f.calls.indexOf('ledger');
  assert.ok(i >= 1);
  assert.ok(f.calls.slice(0, i).includes('persist:1'));
});
test('broadcast persists both receipt and exposed change before the request', async () => {
  const f = walletFixture();
  f.render();
  await f.wait();
  await f.payment();
  await f.press('Authorize signature');
  assert.equal(f.journal.change, 0);
  await f.press('Finalize and verify signatures');
  await f.press('Broadcast signed transaction');
  const i = f.calls.indexOf('broadcast');
  assert.ok(i >= 1);
  assert.ok(f.calls.slice(0, i).includes('persist:1'));
  assert.equal(f.journal.change, 1);
  assert.equal(f.journal.receipts.length, 1);
  assert.ok(find(f.render(), t => t.type === 'Txt' && t.children.includes('Locally accepted; peer relay not queued')));
});
test('refresh failure retains the old snapshot and labels it stale', async () => {
  const f = walletFixture();
  f.render();
  await f.wait();
  f.failScans();
  await assert.rejects(() => f.press('Refresh account'), /sync failure/);
  assert.ok(find(f.render(), t => t.type === 'Txt' && t.children.includes('Last synced balance · not refreshed')));
});

test('pending raw fetch error invalidates the entire balance snapshot (503 and 404)', async () => {
  const parent = 'a'.repeat(64), spend = 'b'.repeat(64);
  const script = '0014';
  async function fixture(status) {
    const json = (v, code = 200) => ({ ok: code < 400, status: code, text: async () => JSON.stringify(v) });
    const text = (v, code = 200) => ({ ok: code < 400, status: code, text: async () => v });
    const explorer = source('src/explorer.ts', {
      buffer: require('node:buffer'),
      './engine': {
        addresses: async () => [{ address: 'fixture', script, index: 0, change: false }],
        engine: async (op, { hex }) => {
          if (op === 'network') return { currency: { magic_hex: 'feed', bech32_hrp: 'rc' }, coinbase_maturity: 100, max_supply: 4_200_000_000_000 };
          if (op === 'transaction' && hex === '00') return {
            txid: parent, spent: [], outputs: [{ value: 100, script }], is_coinbase: false,
          };
          if (op === 'transaction') return { txid: spend, spent: [parent + ':0'], outputs: [], is_coinbase: false };
          throw new Error('Unexpected operation ' + op);
        },
      },
    }, {
      fetch: async url => {
        const p = new URL(url).pathname;
        if (p === '/api/status') return json({ height: 1, network: 'regtest', best_hash: 'c'.repeat(64) });
        if (p === '/api/network-params') return json({ currency: { network: 'regtest', magic_hex: 'feed', bech32_hrp: 'rc' } });
        if (p === '/api/fee-estimates') return json({ 3: 2 });
        if (p.endsWith('/utxo')) return json([{ txid: parent, vout: 0, value: 100, scriptpubkey: script,
          status: { confirmed: true, block_height: 1 }, spendable: true, is_coinbase: false }]);
        if (p.endsWith('/txs')) return json([{ txid: spend, net_units: -100, confirmed: false }]);
        if (p === '/api/balance/fixture') return json({
          address: 'fixture', utxo_count: 1, total_units: 100, spendable_units: 100, immature_units: 0,
          available_units: 0, pending_out_units: 100,
          utxos: [{ txid: parent, vout: 0, value_units: 100, height: 1, mature: true, is_coinbase: false }],
        });
        if (p.includes(parent) && p.endsWith('/hex')) return text('00');
        if (p.includes(spend) && p.endsWith('/hex')) return text('bb', status);
        throw new Error('Unexpected endpoint ' + url);
      },
    });
    return explorer.discover(fakeConfig, account, true, () => true);
  }
  assert.equal((await fixture(200)).utxos[0].spendable, false);
  await assert.rejects(() => fixture(503), /Pending transaction could not be verified/);
  await assert.rejects(() => fixture(404), /Pending transaction could not be verified/);
});

function shellFixture(interrupt) {
  const hooks = hookRenderer();
  let stored = false, listener, cfg = fakeConfig;
  const appState = { currentState: 'active', addEventListener: (_, fn) => { listener = fn; return { remove() {} }; } };
  const { default: App } = source('App.tsx', {
    react: hooks.React, 'react-native': { AppState: appState, Platform: { OS: 'android' }, StatusBar: 'StatusBar' },
    'react-native-safe-area-context': { SafeAreaProvider: 'SafeAreaProvider', SafeAreaView: 'SafeAreaView' },
    'expo-screen-capture': { usePreventScreenCapture() {} },
    'lucide-react-native': { LockKeyhole: 'LockKeyhole' },
    './src/Onboarding': { Onboarding: 'Onboarding' },
    './src/Wallet': { Wallet: 'Wallet' },
    './src/vault': {
      defaults: cfg, MAINNET: 'https://fixture.invalid', read: async key => key === 'activeNetwork' ? 'regtest' : cfg,
      readRpcAuth: async () => '', exists: async () => stored, write: async () => {},
      store: async () => {
        stored = true;
        if (interrupt) {
          appState.currentState = 'background';
          listener('background');
        }
      },
      unlock: async () => ({ profile, secret: {} }),
    },
    './src/ui': ui,
  });
  const Shell = App().children[0].type;
  return { render: () => hooks.render(Shell, {}), appState };
}
const turn = () => new Promise(resolve => setImmediate(resolve));
test('successful onboarding enters explicit unlocked state; manual lock clears profile', async () => {
  const f = shellFixture(false);
  f.render();
  await turn();
  let screen = f.render();
  const onboarding = find(screen, t => t.type === 'Onboarding');
  assert.ok(onboarding);
  await onboarding.props.finish(profile, {});
  screen = f.render();
  assert.ok(find(screen, t => t.type === 'Wallet'));
  find(screen, t => t.type === 'Header').props.lock();
  screen = f.render();
  assert.ok(!find(screen, t => t.type === 'Wallet'));
  assert.ok(find(screen, t => t.type === 'Button' && t.props.title === 'Unlock wallet'));
});
test('interrupted onboarding after storage succeeds mounts locked screen, never wallet', async () => {
  const f = shellFixture(true);
  f.render();
  await turn();
  const onboarding = find(f.render(), t => t.type === 'Onboarding');
  assert.ok(onboarding);
  await onboarding.props.finish(profile, {});
  f.appState.currentState = 'active';
  const screen = f.render();
  assert.ok(!find(screen, t => t.type === 'Wallet'));
  assert.ok(find(screen, t => t.type === 'Button' && t.props.title === 'Unlock wallet'));
});


test('broadcast distinguishes local acceptance, relay queued, unknown RPC relay, and response mismatch', async () => {
  const txid = 'a'.repeat(64), tx = { txid, hex: '00' };
  async function fixture(reply, useRpc = false) {
    const json = v => ({ ok: true, status: 200, text: async () => JSON.stringify(v) });
    const explorer = source('src/explorer.ts', {
      buffer: require('node:buffer'),
      './engine': { engine: async () => ({ currency: { magic_hex: 'feed', bech32_hrp: 'rc' }, coinbase_maturity: 100, max_supply: 4_200_000_000_000 }) },
    }, {
      fetch: async (url, opts) => {
        const p = new URL(url).pathname;
        if (p === '/api/status') return json({ height: 1, network: 'regtest', best_hash: 'c'.repeat(64) });
        if (p === '/api/network-params') return json({ currency: { network: 'regtest', magic_hex: 'feed', bech32_hrp: 'rc' } });
        if (p === '/api/fee-estimates') return json({ 3: 2 });
        if (p === '/api/tx') return json(reply);
        if (p === '/rpc') {
          const method = JSON.parse(opts.body).method;
          if (method === 'getblockchaininfo') return json({ result: { chain: 'regtest' } });
          assert.equal(method, 'sendrawtransaction');
          return json({ result: reply });
        }
        throw new Error('Unexpected mocked endpoint ' + url);
      },
    });
    return explorer.broadcast({ ...fakeConfig, rpc: useRpc ? 'https://fixture.invalid/rpc' : '' }, tx);
  }
  assert.deepEqual(await fixture({ txid, status: 'queued', relay_queued: true }), { relayQueued: true });
  assert.deepEqual(await fixture({ txid, status: 'queued', relay_queued: false }), { relayQueued: false });
  assert.deepEqual(await fixture({ txid, status: 'queued' }), { relayQueued: null });
  assert.deepEqual(await fixture(txid, true), { relayQueued: null });
  await assert.rejects(() => fixture({ txid: 'b'.repeat(64), status: 'queued' }), /response differs/);
  await assert.rejects(() => fixture({ txid, status: 'not_queued' }), /did not confirm local acceptance/);
});

test('RPC credentials are bound to an exact endpoint; legacy unbound strings and mismatched endpoints fail closed', async () => {
  let keychainValue = { password: 'legacy-fixture-unbound' };
  let fail = false;
  const secure = source('src/vault.ts', {
    'react-native-keychain': {
      ACCESSIBLE: { WHEN_PASSCODE_SET_THIS_DEVICE_ONLY: 'fixture' },
      STORAGE_TYPE: { AES_GCM: 'fixture' },
      getGenericPassword: async () => keychainValue,
      setGenericPassword: async (_, password) => {
        if (fail) return false;
        keychainValue = { password };
        return true;
      },
      resetGenericPassword: async () => { keychainValue = false; return true; },
    },
    '@react-native-async-storage/async-storage': {},
  });
  const a = 'https://rpc-a.invalid', b = 'https://rpc-b.invalid';
  assert.equal(await secure.readRpcAuth('regtest', a), '');
  await secure.writeRpcAuth('regtest', a, 'fixture-a');
  assert.equal(await secure.readRpcAuth('regtest', a), 'fixture-a');
  assert.equal(await secure.readRpcAuth('regtest', b), '');
  // If writing the new public config fails after Keychain commit, the old
  // endpoint must not receive the new endpoint's credential on restart.
  await secure.writeRpcAuth('regtest', b, 'fixture-b');
  assert.equal(await secure.readRpcAuth('regtest', a), '');
  assert.equal(await secure.readRpcAuth('regtest', b), 'fixture-b');
  fail = true;
  await assert.rejects(() => secure.writeRpcAuth('regtest', a, 'fixture-c'), /Could not protect RPC credentials/);
  assert.equal(await secure.readRpcAuth('regtest', b), 'fixture-b');
});

test('editing RPC URL clears the old credential before any verification request', async () => {
  const c = { ...approved, rpc: 'https://rpc-a.invalid', rpcAuth: 'fixture-a' };
  const f = walletFixture({ config: c });
  f.render();
  await f.wait();
  f.tab('Settings');
  field(f.render(), 'HTTPS JSON-RPC URL (optional)')('https://rpc-b.invalid');
  const input = find(f.render(), t => t.type === 'Field' && t.props.label === 'RPC Basic Auth (user:pass)');
  assert.equal(input.props.value, '');
  await f.press('Verify and save endpoints');
  assert.deepEqual(f.calls.find(x => x.endpoint), { endpoint: 'https://rpc-b.invalid', auth: '' });
});

test('payment discovery advances the visible receive address with its persisted cursor', async () => {
  const f = walletFixture();
  f.render();
  await f.wait();
  f.nextReceive(3);
  await f.payment();
  assert.equal(f.journal.receive, 3);
  f.walletTab();
  await f.press('↙  Receive');
  const code = find(f.render(), t => t.type === 'Code');
  assert.equal(code.props.value, 'fixture-address-3');
});

test('fresh scan with failed local persistence does not display prior balance as fresh', async () => {
  const f = walletFixture();
  f.render();
  await f.wait();
  f.nextReceive(3);
  f.failWrites();
  await assert.rejects(() => f.press('Refresh account'), /persistence failure/);
  assert.equal(f.journal.receive, 0);
  assert.ok(find(f.render(), t => t.type === 'Txt' && t.children.includes('Last synced balance · not refreshed')));
  await f.press('↙  Receive');
  await assert.rejects(() => f.press('Reserve next address'), /Refresh the account/);
  assert.equal(find(f.render(), t => t.type === 'Code').props.value, 'fixture-address-0');
});

test('a late authorized backup reveal is rejected if the wallet session has ended', async () => {
  const f = walletFixture();
  f.render();
  await f.wait();
  f.tab('Settings');
  let finish;
  f.props.authorize = () => new Promise(resolve => { finish = resolve; });
  let active = true;
  f.props.alive = () => active;
  const pending = f.press('Reveal recovery words');
  active = false;
  finish({ phrase: 'synthetic-not-a-wallet', passphrase: '' });
  await assert.rejects(pending, /Wallet locked/);
  assert.ok(!find(f.render(), t => t.type === 'Txt' && t.children.includes('synthetic-not-a-wallet')));
});

test('discovery rejects mismatched parent value/script/ID, impossible coinbase metadata, changing tip and incomplete scan', async () => {
  const txid = 'a'.repeat(64), tip = 'c'.repeat(64), script = '0014';
  async function fixture(opts = {}) {
    let calls = 0, statuses = 0;
    const json = v => ({ ok: true, status: 200, text: async () => JSON.stringify(v) });
    const text = v => ({ ok: true, status: 200, text: async () => v });
    const explorer = source('src/explorer.ts', {
      buffer: require('node:buffer'),
      './engine': {
        addresses: async () => [{ address: 'fixture', script, index: 0, change: false }],
        engine: async (op) => {
          if (op === 'network') return { currency: { magic_hex: 'feed', bech32_hrp: 'rc' }, coinbase_maturity: 100, max_supply: 4_200_000_000_000 };
          if (op === 'transaction') return { txid: opts.actualId || txid, spent: [],
            outputs: [{ value: opts.actualValue ?? 100, script: opts.actualScript || script }],
            is_coinbase: opts.actualCoinbase ?? false };
          throw new Error('Unexpected mocked operation ' + op);
        },
      },
    }, {
      fetch: async url => {
        calls++;
        const p = new URL(url).pathname;
        if (p === '/api/status') return json({ height: 1, network: 'regtest', best_hash: ++statuses === 2 && opts.reorg ? 'd'.repeat(64) : tip });
        if (p === '/api/network-params') return json({ currency: { network: 'regtest', magic_hex: 'feed', bech32_hrp: 'rc' } });
        if (p === '/api/fee-estimates') return json({ 3: 2 });
        const value = opts.reportedValue ?? 100;
        const height = opts.reportedHeight ?? 1;
        const coinbase = opts.reportedCoinbase ?? false;
        const mature = !coinbase || 2 - height >= 100;
        const pending = opts.pending ?? 0;
        const spendable = mature && (opts.legacy || pending === 0);
        const extra = opts.legacy ? {} : { mature, };
        const statusExtra = opts.legacy ? {} : { confirmations: 2 - height };
        if (p.endsWith('/utxo')) return json([{ txid, vout: 0, value, scriptpubkey: script,
          status: { confirmed: true, block_height: height, ...statusExtra }, is_coinbase: coinbase, spendable, ...extra }]);
        if (p.endsWith('/txs')) return json([]);
        if (p === '/api/balance/fixture') return json({
          address: 'fixture', utxo_count: 1, total_units: value, spendable_units: mature ? value : 0,
          immature_units: mature ? 0 : value,
          available_units: (mature ? value : 0) - pending + (opts.availableDelta ?? 0),
          pending_out_units: pending,
          utxos: [{ txid, vout: 0, value_units: value, height, mature, is_coinbase: coinbase,
            ...(opts.legacy ? {} : { confirmations: 2 - height, spendable }) }],
        });
        if (p.endsWith('/hex')) return text('00');
        throw new Error('Unexpected synthetic endpoint ' + url);
      },
    });
    try {
      return await explorer.discover(fakeConfig, opts.account ?? account, opts.fixed ?? true, () => true);
    } finally {
      if (opts.expectCalls) assert.equal(calls, opts.expectCalls);
    }
  }
  assert.equal((await fixture()).utxos[0].spendable, true);
  assert.equal((await fixture()).utxos[0].availability_known, true);
  assert.equal((await fixture({ actualCoinbase: true, reportedCoinbase: true })).utxos[0].spendable, false);
  assert.equal((await fixture({ legacy: true })).utxos[0].availability_known, true);
  assert.equal((await fixture({ legacy: true, pending: 100 })).utxos[0].availability_known, false);
  assert.equal((await fixture({ legacy: true, pending: 100 })).utxos[0].spendable, false);
  assert.equal((await fixture({ pending: 100 })).utxos[0].availability_known, true);
  assert.equal((await fixture({ pending: 100 })).utxos[0].spendable, false);
  await assert.rejects(() => fixture({ availableDelta: 1 }), /balance totals disagree/);
  await assert.rejects(() => fixture({ reportedValue: 200 }), /differs from its actual parent/);
  await assert.rejects(() => fixture({ actualScript: '0015' }), /differs from its actual parent/);
  await assert.rejects(() => fixture({ actualId: 'b'.repeat(64) }), /Transaction ID does not match/);
  await assert.rejects(() => fixture({ actualCoinbase: true }), /differs from its actual parent/);
  await assert.rejects(() => fixture({ reportedHeight: 2 }), /Invalid UTXO confirmation metadata/);
  await assert.rejects(() => fixture({ reorg: true }), /tip changed during address sync/);
  await assert.rejects(() => fixture({ fixed: false, account: { ...account, next_receive_index: 9_990 }, expectCalls: 3 }), /index limit/);
});

test('legacy unknown funding displays incomplete balance and refuses a sweep even if Max was selected earlier', async () => {
  const unknown = { txid: 'a'.repeat(64), vout: 0, value: 100, spendable: false, availability_known: false };
  const f = walletFixture();
  f.render();
  await f.wait();
  await f.press('↗  Send');
  field(f.render(), 'Recipient address')('recipient');
  await f.press('Max');
  f.nextUtxos([unknown]);
  await assert.rejects(() => f.press('Review payment'), /Cannot verify all spendable outputs for Send Max/);
  f.walletTab();
  await f.press('Refresh account');
  assert.ok(find(f.render(), t => t.type === 'Txt' && t.props.tone === 'big' && t.children.includes('—')));
  assert.ok(find(f.render(), t => t.type === 'Txt' && t.children.some(c =>
    typeof c === 'string' && c.includes('Explorer cannot identify all pending-spend reservations'))));
});

test('generic RPC errors retain uncertain submissions; explicit HTTP validation rejection can release them', () => {
  const e = source('src/explorer.ts', { buffer: require('node:buffer'), './engine': {} });
  assert.equal(e.isDeterministicRejection(new e.NodeRpcError('sendrawtransaction', 'fixture-unknown')), false);
  assert.equal(e.isDeterministicRejection(new e.NodeHttpError(503)), false);
  assert.equal(e.isDeterministicRejection(new e.NodeHttpError(400)), true);
});

test('read-only explorer rate limits retry once, respect cancellation and fail without looping', async () => {
  async function fixture(mode) {
    let count = 0, alive = true;
    const json = v => ({ ok: true, status: 200, text: async () => JSON.stringify(v) });
    const tooMany = delay => ({ ok: false, status: 429, headers: { get: n => n === 'retry-after' ? delay : null } });
    const explorer = source('src/explorer.ts', {
      buffer: require('node:buffer'),
      './engine': {
        addresses: async () => [{ address: 'fixture', script: '0014', index: 0, change: false }],
        engine: async () => ({ currency: { magic_hex: 'feed', bech32_hrp: 'rc' }, coinbase_maturity: 100, max_supply: 4_200_000_000_000 }),
      },
    }, {
      fetch: async url => {
        const p = new URL(url).pathname;
        if (p === '/api/status') return json({ height: 1, network: 'regtest', best_hash: 'c'.repeat(64) });
        if (p === '/api/network-params') return json({ currency: { network: 'regtest', magic_hex: 'feed', bech32_hrp: 'rc' } });
        if (p === '/api/fee-estimates') return json({ 3: 2 });
        if (p.endsWith('/utxo')) {
          count++;
          if (mode === 'cancel') { alive = false; return tooMany('60'); }
          if (mode === 'long') return tooMany('3600');
          if (count === 1 || mode === 'persist') return tooMany('0');
          return json([]);
        }
        if (p.endsWith('/txs')) return json([]);
        throw new Error('Unexpected mocked endpoint: ' + url);
      },
    });
    try {
      return await explorer.discover(fakeConfig, account, true, () => alive);
    } finally {
      assert.equal(count, mode === 'cancel' || mode === 'long' ? 1 : 2);
    }
  }
  assert.deepEqual((await fixture('success')).utxos, []);
  await assert.rejects(() => fixture('persist'), /rate limit persists/);
  await assert.rejects(() => fixture('cancel'), /Wallet session ended/);
  await assert.rejects(() => fixture('long'), /rate limit wait exceeds/);
});
