// Actual Expo transport module exercised entirely against fake permissions,
// fake native protocol frames and a fake BLE device. No adapter or wallet is accessed.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');
const ts = require('typescript');
const { Buffer } = require('node:buffer');

function loadLedger({ platform = { OS: 'android', Version: 31 }, permissions, transport, engine,
  timer = setTimeout } = {}) {
  const perms = {
    BLUETOOTH_SCAN: 'fixture-scan',
    BLUETOOTH_CONNECT: 'fixture-connect',
    ACCESS_FINE_LOCATION: 'fixture-location',
  };
  const reactNative = {
    Platform: platform,
    PermissionsAndroid: {
      PERMISSIONS: perms,
      requestMultiple: permissions || (async keys => Object.fromEntries(keys.map(k => [k, 'granted']))),
    },
  };
  const modules = {
    'react-native': reactNative,
    '@ledgerhq/react-native-hw-transport-ble': transport || {},
    buffer: { Buffer },
    './engine': { engine: engine || (async () => { throw new Error('Unexpected mocked engine call'); }) },
  };
  const filename = path.join(__dirname, '../src/ledger.ts');
  const source = ts.transpileModule(fs.readFileSync(filename, 'utf8'), {
    fileName: filename,
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
  }).outputText;
  const result = { exports: {} };
  vm.runInThisContext('(function(require,module,exports,setTimeout,clearTimeout) {' + source + '\n})', { filename })(
    name => {
      assert.ok(Object.hasOwn(modules, name), 'Unexpected native dependency: ' + name);
      return modules[name];
    }, result, result.exports, timer, clearTimeout
  );
  return result.exports;
}

test('Ledger scan asks the correct Android permissions and only reports discovered devices', async () => {
  for (const [version, expected] of [[31, ['fixture-scan', 'fixture-connect']], [30, ['fixture-location']]]) {
    let requested, observer, stopped = false;
    const seen = [], errors = [];
    const ledger = loadLedger({
      platform: { OS: 'android', Version: version },
      permissions: async keys => { requested = keys; return Object.fromEntries(keys.map(k => [k, 'granted'])); },
      transport: { listen: o => { observer = o; return { unsubscribe() { stopped = true; } }; } },
    });
    const handle = await ledger.scan((...args) => seen.push(args), e => errors.push(e.message));
    assert.deepEqual(requested, expected);
    observer.next({ type: 'add', descriptor: { id: 'fixture-A', name: '' } });
    observer.next({ type: 'remove', descriptor: { id: 'fixture-A', name: 'Ignored' } });
    observer.next({ type: 'add', descriptor: { id: 'fixture-B', name: 'Fixture Ledger' } });
    observer.error(new Error('Synthetic BLE error'));
    handle.unsubscribe();
    assert.deepEqual(seen, [['fixture-A', 'Ledger'], ['fixture-B', 'Fixture Ledger']]);
    assert.deepEqual(errors, ['Synthetic BLE error']);
    assert.equal(stopped, true);
  }
});

test('denied Android permissions prevent BLE scan; iOS does not request Android permission', async () => {
  let listened = 0;
  const transport = { listen: () => { listened++; return { unsubscribe() {} }; } };
  const deny = loadLedger({ transport, permissions: async keys => Object.fromEntries(keys.map(k => [k, 'denied'])) });
  await assert.rejects(() => deny.scan(() => {}, () => {}), /Bluetooth permission is required/);
  assert.equal(listened, 0);
  const ios = loadLedger({
    platform: { OS: 'ios', Version: '18.0' },
    transport,
    permissions: async () => assert.fail('Unexpected Android permission on iOS'),
  });
  (await ios.scan(() => {}, () => {})).unsubscribe();
  assert.equal(listened, 1);
});

test('APDU response frames are forwarded exactly and simultaneous Ledger jobs remain serialized', async () => {
  const events = [];
  let active, frame;
  const ledger = loadLedger({
    transport: {
      open: async id => {
        events.push('open:' + id);
        return {
          exchange: async bytes => {
            events.push('apdu:' + id + ':' + bytes.toString('hex'));
            await new Promise(resolve => setImmediate(resolve));
            return Buffer.from('beef9000', 'hex');
          },
          close: async () => { events.push('close:' + id); },
        };
      },
    },
    engine: async (op, args) => {
      if (op === 'ledgerStart') {
        assert.equal(active, undefined);
        active = args.command;
        frame = 0;
        events.push('start:' + active);
        return { apdu: 'e001' };
      }
      if (op === 'ledgerStep') {
        assert.equal(args.response, 'beef9000');
        frame++;
        return frame === 1 ? { apdu: 'e002' } : { result: active };
      }
      if (op === 'ledgerCancel') {
        events.push('cancel:' + active);
        active = undefined;
        return;
      }
      assert.fail('Unexpected mocked operation ' + op);
    },
  });
  assert.deepEqual(await Promise.all([
    ledger.ledger('fixture-A', 'fingerprint'),
    ledger.ledger('fixture-B', 'xpub'),
  ]), ['fingerprint', 'xpub']);
  assert.deepEqual(events, [
    'open:fixture-A', 'start:fingerprint', 'apdu:fixture-A:e001', 'apdu:fixture-A:e002',
    'cancel:fingerprint', 'close:fixture-A',
    'open:fixture-B', 'start:xpub', 'apdu:fixture-B:e001', 'apdu:fixture-B:e002',
    'cancel:xpub', 'close:fixture-B',
  ]);
});

test('APDU failure and disconnect clean up the native session; queue remains usable', async () => {
  const events = [];
  const ledger = loadLedger({
    transport: {
      open: async id => {
        events.push('open:' + id);
        if (id === 'missing') throw new Error('Synthetic connect rejection');
        return {
          exchange: async () => {
            if (id === 'fail') throw new Error('Synthetic exchange failure');
            return Buffer.from('9000', 'hex');
          },
          close: async () => {
            events.push('close:' + id);
            if (id === 'fail') throw new Error('Synthetic close failure');
          },
        };
      },
    },
    engine: async op => {
      events.push(op);
      if (op === 'ledgerStart') return { apdu: 'e001' };
      if (op === 'ledgerStep') return { result: 'ok' };
      if (op === 'ledgerCancel') return;
      assert.fail('Unexpected mocked operation');
    },
  });
  await assert.rejects(() => ledger.ledger('missing', 'address'), /Synthetic connect rejection/);
  await assert.rejects(() => ledger.ledger('fail', 'sign'), /Synthetic exchange failure/);
  assert.equal(await ledger.ledger('next', 'address'), 'ok');
  assert.deepEqual(events, [
    'open:missing', 'open:fail', 'ledgerStart', 'ledgerCancel', 'close:fail',
    'open:next', 'ledgerStart', 'ledgerStep', 'ledgerCancel', 'close:next',
  ]);
});

test('exchange timeout cancels/ closes and a later job can proceed', async () => {
  let canceled = 0, closed = 0;
  const ledger = loadLedger({
    timer: (fn, ms) => { assert.equal(ms, 60_000); return setTimeout(fn, 0); },
    transport: { open: async id => ({
      exchange: () => id === 'stall' ? new Promise(() => {}) : Promise.resolve(Buffer.from('9000', 'hex')),
      close: async () => { closed++; },
    }) },
    engine: async op => {
      if (op === 'ledgerStart') return { apdu: 'e001' };
      if (op === 'ledgerStep') return { result: 'ok' };
      if (op === 'ledgerCancel') { canceled++; return; }
      assert.fail('Unexpected mocked operation');
    },
  });
  await assert.rejects(() => ledger.ledger('stall', 'sign'), /Ledger device timed out/);
  assert.equal(await ledger.ledger('next', 'address'), 'ok');
  assert.equal(canceled, 2);
  assert.equal(closed, 2);
});

test('pairing derives the correct public origin, registers and verifies address; unsupported legacy is rejected', async () => {
  for (const [scheme, network, index, path] of [
    ['segwit', 'mainnet', 2, "84'/0'/2'"],
    ['nested', 'regtest', 3, "49'/1'/3'"],
    ['taproot', 'testnet', 7, "86'/1'/7'"],
  ]) {
    const commands = [];
    let opened = 0;
    const ledger = loadLedger({
      transport: { open: async () => { opened++; return { close: async () => {} }; } },
      engine: async (op, args) => {
        if (op === 'ledgerCancel') return;
        if (op === 'account') {
          assert.deepEqual(args, { kind: 'ledger', network, scheme, xpub: '[fixture-fp/' + path + ']fixture-xpub' });
          return { policy_keys: [args.xpub], network };
        }
        assert.equal(op, 'ledgerStart');
        commands.push(args.command);
        if (args.command === 'fingerprint') return { result: 'fixture-fp' };
        if (args.command === 'xpub') { assert.equal(args.path, 'm/' + path); return { result: 'fixture-xpub' }; }
        if (args.command === 'register') return { result: 'fixture-hmac' };
        if (args.command === 'address') {
          assert.equal(args.account.ledger_hmac_hex, 'fixture-hmac');
          assert.equal(args.index, 0);
          assert.equal(args.change, false);
          return { result: { coin: 'fixture-address' } };
        }
        assert.fail('Unexpected mocked command');
      },
    });
    await assert.rejects(() => ledger.pair('fixture', 'legacy', network, index), /COIN-aware Ledger firmware/);
    assert.equal(opened, 0);
    const account = await ledger.pair('fixture', scheme, network, index);
    assert.equal(account.ledger_hmac_hex, 'fixture-hmac');
    assert.deepEqual(commands, ['fingerprint', 'xpub', 'register', 'address']);
    assert.equal(opened, 4);
  }
});
