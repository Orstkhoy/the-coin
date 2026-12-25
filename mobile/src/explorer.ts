import { Buffer } from 'buffer';
import { Account, Activity, Address, addresses, engine, Utxo } from './engine';
import { Config } from './vault';

const MAX_RESPONSE_BYTES = 12_000_000;
const REQUEST_TIMEOUT_MS = 18_000;
// Bound a single scan; never silently truncate a balance or recovery.
const MAX_DISCOVERY_INDICES = 10_000;
const MAX_DISCOVERY_ENTRIES = 50_000;
const MAX_DISCOVERY_PAYLOAD = 12_000_000;
const MAX_CACHED_HEADERS = 50_000;
const MAX_DISCOVERY_MS = 180_000;
const DEFAULT_RATE_LIMIT_WAIT_MS = 60_000;

function retryAfterMs(value: string | null | undefined): number | undefined {
  if (!value) return undefined;
  if (/^\d+$/.test(value.trim())) return Number(value) * 1000;
  const when = Date.parse(value);
  return Number.isFinite(when) ? Math.max(0, when - Date.now()) : undefined;
}

export function endpoint(value: string): string {
  const u = new URL(value.trim());
  if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash) {
    throw new Error(
      'Enter an HTTPS endpoint without credentials, query, or fragment.',
    );
  }
  return u.toString().replace(/\/$/, '');
}

function id(value: unknown): string {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) {
    throw new Error('Invalid transaction or block hash.');
  }
  return value;
}

function integer(value: unknown, min = 0): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < min) {
    throw new Error('Node returned an invalid amount or height.');
  }
  return value;
}

export class NodeHttpError extends Error {
  readonly status: number;
  readonly retryDelayMs?: number;

  constructor(status: number, message?: string, retryDelayMs?: number) {
    super(message || `Node request failed (${status}).`);
    this.name = 'NodeHttpError';
    this.status = status;
    this.retryDelayMs = retryDelayMs;
  }
}

export class NodeRpcError extends Error {
  readonly method: string;

  constructor(method: string, message: string) {
    super(`Node rejected ${method}: ${message}`);
    this.name = 'NodeRpcError';
    this.method = method;
  }
}

export function isDeterministicRejection(error: unknown): boolean {
  // A generic RPC error does not prove a prior submission was never accepted.
  // Retain the local receipt/reservations until a reliable sync or user dismissal.
  if (error instanceof NodeHttpError) {
    return error.status === 400 || error.status === 422;
  }
  return false;
}

async function request(
  url: string,
  body?: object,
  text = false,
  extraHeaders?: Record<string, string>,
) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const headers: Record<string, string> = {
      ...(body ? { 'Content-Type': 'application/json' } : {}),
      ...(extraHeaders ?? {}),
    };
    const response = await fetch(url, {
      method: body ? 'POST' : 'GET',
      signal: controller.signal,
      headers,
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!response.ok) {
      throw new NodeHttpError(
        response.status,
        undefined,
        response.status === 429 ? retryAfterMs(response.headers?.get('retry-after')) : undefined,
      );
    }
    const declaredLength = Number(response.headers?.get('content-length'));
    if (Number.isFinite(declaredLength) && declaredLength > MAX_RESPONSE_BYTES) {
      throw new Error('Node response is too large.');
    }
    const raw = await response.text();
    if (raw.length > MAX_RESPONSE_BYTES) {
      throw new Error('Node response is too large.');
    }
    return text ? raw.trim() : JSON.parse(raw);
  } finally {
    clearTimeout(timer);
  }
}

async function rpc(c: Config, method: string, params: unknown[]) {
  const headers: Record<string, string> = {};
  const auth = c.rpcAuth?.trim();
  if (auth) {
    headers.Authorization = `Basic ${Buffer.from(auth, 'utf8').toString('base64')}`;
  }
  const response = await request(
    endpoint(c.rpc),
    { jsonrpc: '2.0', id: 1, method, params },
    false,
    headers,
  );
  if (response.error) {
    throw new NodeRpcError(
      method,
      String(response.error.message || response.error),
    );
  }
  return response.result;
}

const api = (c: Config, path: string) =>
  request(`${endpoint(c.explorer)}/api/${path}`);

// Cache verified 88-byte headers in memory per (network, explorer/rpc) to avoid re-downloading genesis..tip.
const headerCache = new Map<string, string[]>();

function headerCacheKey(c: Config): string {
  const rpcPart = c.rpc ? endpoint(c.rpc) : '';
  return `${c.network}|${endpoint(c.explorer)}|${rpcPart}`;
}

export async function connect(c: Config) {
  const [status, params, fees, local] = await Promise.all([
    api(c, 'status'),
    api(c, 'network-params'),
    api(c, 'fee-estimates'),
    engine<{ currency: { magic_hex: string; bech32_hrp: string }; coinbase_maturity: number; max_supply: number }>('network', {
      network: c.network,
    }),
  ]);
  if (
    status.network?.toLowerCase() !== c.network ||
    params.currency?.network !== c.network ||
    params.currency?.magic_hex !== local.currency.magic_hex ||
    params.currency?.bech32_hrp !== local.currency.bech32_hrp
  ) {
    throw new Error('Explorer network parameters do not match this wallet.');
  }
  if (c.rpc && (await rpc(c, 'getblockchaininfo', [])).chain !== c.network) {
    throw new Error('RPC network mismatch.');
  }
  return {
    height: integer(status.height),
    tipHash: id(status.best_hash),
    rate: integer(fees['3'], 1),
    maturity: integer(local.coinbase_maturity, 1),
    maxSupply: integer(local.max_supply, 1),
  };
}

async function raw(c: Config, txid: string): Promise<string> {
  id(txid);
  const hex = c.rpc
    ? await rpc(c, 'getrawtransaction', [txid, false])
    : await request(`${endpoint(c.explorer)}/api/tx/${txid}/hex`, undefined, true);
  if (typeof hex !== 'string' || !/^([a-f0-9]{2})+$/i.test(hex)) {
    throw new Error('Invalid parent transaction.');
  }
  return hex;
}

export type Submission = { relayQueued: boolean | null };

export async function broadcast(
  c: Config,
  tx: { hex: string; txid: string },
): Promise<Submission> {
  await connect(c);
  const response = c.rpc
    ? await rpc(c, 'sendrawtransaction', [tx.hex])
    : await request(`${endpoint(c.explorer)}/api/tx`, { tx: tx.hex });
  const result = c.rpc ? response : response?.txid;
  if (result !== tx.txid) {
    throw new Error(
      'Broadcast response differs from the local COIN transaction ID. Check Activity before retrying.',
    );
  }
  if (!c.rpc && response.status !== 'queued') {
    throw new Error('Explorer did not confirm local acceptance. Check Activity before retrying.');
  }
  // JSON-RPC keeps the compatible txid-only response. Never infer peer
  // propagation or confirmation from a local node accepting the bytes.
  return {
    relayQueued: !c.rpc && typeof response.relay_queued === 'boolean'
      ? response.relay_queued
      : null,
  };
}

async function verifyHeadersWithCache(
  c: Config,
  tipHeight: number,
  tipHash: string,
  blockHeight: number,
  blockHash: string,
  txid: string,
  spvProof: unknown,
  allowRetry = true,
): Promise<boolean> {
  const key = headerCacheKey(c);
  const cached = headerCache.get(key) ?? [];
  const session = await engine<number>('proofStart', {
    network: c.network,
    tipHeight,
    tipHash,
    blockHeight,
    blockHash,
  });

  try {
    let from = 0;

    // Replay cached headers first in chunks of 512.
    while (from < cached.length && from <= tipHeight) {
      const end = Math.min(cached.length, tipHeight + 1, from + 512);
      const slice = cached.slice(from, end);
      from = await engine<number>('proofPage', {
        session,
        from,
        headers: slice,
      });
    }

    // Download only new headers above the cached height.
    const nextCache = cached.slice(0, Math.min(cached.length, tipHeight + 1, MAX_CACHED_HEADERS));
    while (from <= tipHeight) {
      const count = Math.min(512, tipHeight - from + 1);
      const page = await api(c, `headers?from=${from}&count=${count}`);
      if (
        page.from !== from ||
        !Array.isArray(page.headers) ||
        page.headers.length !== count
      ) {
        throw new Error('Incomplete header page.');
      }
      from = await engine<number>('proofPage', {
        session,
        from,
        headers: page.headers,
      });
      nextCache.push(...page.headers.slice(0, MAX_CACHED_HEADERS - nextCache.length));
    }

    const ok = await engine<boolean>('proof', {
      session,
      txid,
      proof: spvProof,
    });
    if (!ok && allowRetry && cached.length > 0) {
      // Possible reorg against stale cached headers: clear cache and retry from genesis once.
      headerCache.delete(key);
      return verifyHeadersWithCache(
        c,
        tipHeight,
        tipHash,
        blockHeight,
        blockHash,
        txid,
        spvProof,
        false,
      );
    }
    if (ok) {
      // Cache only one bounded prefix; arbitrary endpoint changes cannot grow RAM.
      headerCache.clear();
      headerCache.set(key, nextCache);
    }
    return ok;
  } catch (e) {
    if (allowRetry && cached.length > 0) {
      headerCache.delete(key);
      return verifyHeadersWithCache(
        c,
        tipHeight,
        tipHash,
        blockHeight,
        blockHash,
        txid,
        spvProof,
        false,
      );
    }
    throw e;
  } finally {
    await engine('proofCancel', { session }).catch(() => {});
  }
}

export async function inspectTx(c: Config, txid: string) {
  const tx = await api(c, `tx/${id(txid)}`);
  if (tx.txid !== txid) {
    throw new Error('Explorer returned another transaction.');
  }

  let txHex: string | null = null;
  let hexVerified = false;
  try {
    const fetched = await request(
      `${endpoint(c.explorer)}/api/tx/${txid}/hex`,
      undefined,
      true,
    );
    if (typeof fetched === 'string' && /^([a-f0-9]{2})+$/i.test(fetched)) {
      txHex = fetched;
    }
  } catch {
    // Fall back gracefully if the hex endpoint is unavailable.
  }

  if (txHex !== null) {
    const local = await engine<{ txid: string; spent: string[] }>('transaction', {
      hex: txHex,
    });
    if (local.txid !== txid) {
      throw new Error('Transaction hex does not match expected COIN transaction ID.');
    }
    hexVerified = true;
  }

  let proof: boolean | null = null;
  let confirmations = integer(tx.confirmations);
  let proofMessage = 'No inclusion proof yet';

  if (tx.spv_proof) {
    try {
      const status = await api(c, 'status');
      const tipHeight = integer(status.height);
      const blockHeight = integer(tx.block_height);
      proof = await verifyHeadersWithCache(
        c,
        tipHeight,
        id(status.best_hash),
        blockHeight,
        id(tx.block_hash),
        txid,
        tx.spv_proof,
      );
      proofMessage = proof
        ? 'Merkle inclusion verified from network genesis to the reported tip'
        : 'Invalid inclusion proof';
      if (proof) {
        confirmations = tipHeight - blockHeight + 1;
      }
    } catch (e) {
      proofMessage =
        'Header verification unavailable: ' +
        (e instanceof Error ? e.message : String(e));
    }
  }

  return {
    txid,
    hexVerified,
    proof,
    proofMessage,
    status: String(tx.status),
    confirmations,
    block: tx.block_hash as string | undefined,
    memos: (tx.memos || []) as string[],
  };
}

export type Snapshot = {
  utxos: Utxo[];
  activity: Activity[];
  height: number;
  rate: number;
  receive: number;
  change: number;
  usedReceive: number;
  usedChange: number;
};

export async function discover(
  c: Config,
  account: Account,
  fixed: boolean,
  active: () => boolean,
): Promise<Snapshot> {
  const deadline = Date.now() + MAX_DISCOVERY_MS;
  let stopped = false;
  let cooldownUntil = 0;
  const check = () => {
    if (stopped || !active()) {
      throw new Error('Wallet session ended.');
    }
    if (Date.now() >= deadline) {
      throw new Error('Wallet address sync exceeded the mobile time limit. No partial balance was saved.');
    }
  };
  const waitForCooldown = async () => {
    check();
    while (cooldownUntil > Date.now()) {
      // Cancel quickly on lock/background; do not keep polling addresses after
      // the session ends or the parent scan fails.
      await new Promise(resolve => setTimeout(resolve, Math.min(250, cooldownUntil - Date.now())));
      check();
    }
  };
  // Only discovery invokes this wrapper, and its operations are read-only.
  // Never automatically retry a signed broadcast or secret operation.
  const read = async <T,>(load: () => Promise<T>): Promise<T> => {
    await waitForCooldown();
    try {
      const result = await load();
      check();
      return result;
    } catch (error) {
      if (!(error instanceof NodeHttpError) || error.status !== 429) throw error;
      check();
      const until = Date.now() + (error.retryDelayMs ?? DEFAULT_RATE_LIMIT_WAIT_MS);
      if (!Number.isFinite(until) || until >= deadline) {
        throw new Error('Explorer rate limit wait exceeds the mobile scan budget. Try again later.');
      }
      cooldownUntil = Math.max(cooldownUntil, until);
      await waitForCooldown();
      try {
        const result = await load();
        check();
        return result;
      } catch (retryError) {
        if (retryError instanceof NodeHttpError && retryError.status === 429) {
          throw new Error('Explorer rate limit persists. Try syncing again later.');
        }
        throw retryError;
      }
    }
  };
  const get = (path: string) => read(() => api(c, path));
  try {
    const { height, tipHash, rate, maturity, maxSupply } = await read(() => connect(c));
    const activity = new Map<string, Activity>();
    const all = new Map<string, Utxo>();
    type ParsedParent = {
      hex: string;
      tx: {
        txid: string;
        spent: string[];
        outputs: { value: number; script: string }[];
        is_coinbase: boolean;
      };
    };
    const parents = new Map<string, Promise<ParsedParent>>();
    let rawBytes = 0;
    let utxoPayload = 0;
    let total = 0;
    const parent = (txid: string) => {
      if (!parents.has(txid)) {
        parents.set(txid, (async () => {
          check();
          const hex = await read(() => raw(c, txid));
          rawBytes += hex.length;
          if (rawBytes > MAX_DISCOVERY_PAYLOAD || parents.size > MAX_DISCOVERY_ENTRIES) {
            throw new Error('Wallet scan exceeds the mobile data limit. No partial balance was saved.');
          }
          const tx = await engine<ParsedParent['tx']>('transaction', { hex });
          if (tx.txid !== txid) throw new Error('Transaction ID does not match the requested COIN parent.');
          return { hex, tx };
        })());
      }
      return parents.get(txid)!;
    };

    // The old endpoint's spendable meant only maturity, not reservation.
    // Cross-check the address summary before treating any legacy output as known.
    // New per-output fields are checked against the same aggregate when available.
    const funding = async (d: Address, rows: any[]) => {
      const summary = await get(`balance/${encodeURIComponent(d.address)}`);
      if (summary.address !== d.address || !Array.isArray(summary.utxos) ||
          integer(summary.utxo_count) !== rows.length || summary.utxos.length !== rows.length) {
        throw new Error('Invalid address balance summary.');
      }
      const byOutput = new Map<string, any>();
      for (const row of summary.utxos) {
        const op = `${id(row.txid)}:${integer(row.vout)}`;
        if (byOutput.has(op)) throw new Error('Duplicate UTXO in balance summary.');
        byOutput.set(op, row);
      }
      const newer = rows.filter(u => typeof u.mature === 'boolean' &&
        typeof u.status?.confirmations === 'number');
      const legacy = newer.length === 0;
      if ((!legacy && newer.length !== rows.length) ||
          (legacy && rows.some(u => u.mature !== undefined || u.status?.confirmations !== undefined))) {
        throw new Error('Inconsistent explorer availability schema. Refresh again.');
      }
      let confirmed = 0, matured = 0, listedAvailable = 0;
      for (const u of rows) {
        const op = `${id(u.txid)}:${integer(u.vout)}`;
        const row = byOutput.get(op);
        byOutput.delete(op);
        const value = integer(u.value);
        const outputHeight = integer(u.status?.block_height);
        if (outputHeight > height || typeof u.is_coinbase !== 'boolean') {
          throw new Error('Invalid UTXO confirmation metadata.');
        }
        const confirmations = height + 1 - outputHeight;
        const mature = !u.is_coinbase || confirmations >= maturity;
        if (!row || row.value_units !== value || row.height !== outputHeight ||
            row.is_coinbase !== u.is_coinbase || row.mature !== mature ||
            typeof u.spendable !== 'boolean' ||
            (legacy ? u.spendable !== mature :
              u.status.confirmations !== confirmations || u.mature !== mature ||
              row.confirmations !== confirmations || row.spendable !== u.spendable ||
              (u.spendable && !mature))) {
          throw new Error('Explorer UTXO and balance summary disagree. Refresh again.');
        }
        confirmed += value;
        if (!Number.isSafeInteger(confirmed) || confirmed > maxSupply) {
          throw new Error('Address balance exceeds the monetary limit.');
        }
        if (mature) matured += value;
        if (u.spendable) listedAvailable += value;
      }
      const pending = integer(summary.pending_out_units);
      const available = integer(summary.available_units);
      if (byOutput.size || integer(summary.total_units) !== confirmed ||
          integer(summary.spendable_units) !== matured ||
          integer(summary.immature_units) !== confirmed - matured ||
          pending > matured || matured - pending !== available ||
          (!legacy && listedAvailable !== available)) {
        throw new Error('Explorer balance totals disagree with UTXOs. Refresh again.');
      }
      return { legacy, pending };
    };

    const scan = async (d: Address) => {
      check();
      const prefix = `address/${encodeURIComponent(d.address)}`;
      const [utxos, txs] = await Promise.all([
        get(`${prefix}/utxo`),
        get(`${prefix}/txs`),
      ]);
      if (!Array.isArray(utxos) || !Array.isArray(txs)) {
        throw new Error('Invalid address response.');
      }
      const availability = utxos.length || txs.length
        ? await funding(d, utxos)
        : { legacy: false, pending: 0 };
      for (const t of txs) {
        const txid = id(t.txid);
        const prev = activity.get(txid);
        if (typeof t.confirmed !== 'boolean' || (prev && prev.confirmed !== t.confirmed)) {
          throw new Error('Transaction status changed during address sync. Refresh again.');
        }
        const net = integer(t.net_units, -maxSupply) + (prev?.net_units || 0);
        if (!Number.isSafeInteger(net) || Math.abs(net) > maxSupply) {
          throw new Error('Address history amount outside monetary range.');
        }
        activity.set(txid, {
          txid,
          net_units: net,
          confirmed: t.confirmed,
          block_height: t.block_height == null ? null : integer(t.block_height),
          timestamp: t.timestamp == null ? null : integer(t.timestamp),
          confirmations: t.confirmations == null ? 0 : integer(t.confirmations),
          memo: typeof t.memo === 'string' ? t.memo.slice(0, 320) : null,
          rbf: t.rbf === true,
        });
        if (activity.size > MAX_DISCOVERY_ENTRIES) {
          throw new Error('Wallet history exceeds the mobile data limit. No partial balance was saved.');
        }
      }
      for (const u of utxos) {
        if (
          u.scriptpubkey !== d.script ||
          u.status?.confirmed !== true ||
          typeof u.spendable !== 'boolean'
        ) {
          throw new Error('Invalid UTXO ownership or status.');
        }
        const txid = id(u.txid);
        const vout = integer(u.vout);
        const op = `${txid}:${vout}`;
        if (all.has(op)) {
          throw new Error('Duplicate UTXO.');
        }
        const value = integer(u.value);
        const outputHeight = integer(u.status.block_height);
        if (outputHeight > height || typeof u.is_coinbase !== 'boolean') {
          throw new Error('Invalid UTXO confirmation metadata.');
        }
        const parsed = await parent(txid);
        const output = parsed.tx.outputs[vout];
        if (!output || output.value !== value || output.script !== d.script ||
            parsed.tx.is_coinbase !== u.is_coinbase) {
          throw new Error('Explorer UTXO amount, script or coinbase flag differs from its actual parent.');
        }
        total += value;
        // Include duplicate raw-parent references because the bridge serializes
        // the selected UTXO list as JSON when building a PSBT.
        utxoPayload += parsed.hex.length + 512;
        if (!Number.isSafeInteger(total) || total > maxSupply ||
            utxoPayload > MAX_DISCOVERY_PAYLOAD || all.size >= MAX_DISCOVERY_ENTRIES) {
          throw new Error('Wallet UTXOs exceed the mobile data or monetary limit. No partial balance was saved.');
        }
        const confirmations = height + 1 - outputHeight;
        const mature = !parsed.tx.is_coinbase || confirmations >= maturity;
        const known = !availability.legacy || availability.pending === 0 || !mature;
        all.set(op, {
          txid,
          vout,
          value,
          height: outputHeight,
          confirmations,
          is_coinbase: parsed.tx.is_coinbase,
          availability_known: known,
          spendable: known && u.spendable && mature,
          address: d.address,
          is_change: d.change,
          index: d.index,
          raw_tx_hex: parsed.hex,
        });
      }
      return utxos.length > 0 || txs.length > 0;
    };

    const cursors = [integer(account.next_receive_index), integer(account.next_change_index)];
    const usedCursors = [0, 0];

    for (const branch of fixed ? [0] : [0, 1]) {
      let start = 0;
      let end = fixed ? 1 : cursors[branch] + 20;
      while (start < end) {
        check();
        if (end > MAX_DISCOVERY_INDICES) {
          throw new Error('Wallet address scan exceeds the mobile index limit. No partial balance was saved.');
        }
        const batch = await addresses(
          account,
          branch === 1,
          start,
          Math.min(4, end - start),
        );
        if (batch.length !== Math.min(4, end - start)) {
          throw new Error('Incomplete local address derivation.');
        }
        const used = await Promise.all(batch.map(scan));
        for (let j = 0; j < used.length; j++) {
          if (used[j] && !fixed) {
            usedCursors[branch] = start + j + 1;
            cursors[branch] = Math.max(cursors[branch], start + j + 1);
            end = cursors[branch] + 20;
          }
        }
        start += batch.length;
      }
    }

    for (const tx of activity.values()) {
      if (tx.confirmed) continue;
      // A failed lookup is not evidence that a spend was evicted. Even on 404,
      // the previously read address/UTXO data may be stale. Reject the entire
      // snapshot and let the next refresh obtain a coherent view.
      let detail: ParsedParent['tx'];
      try {
        detail = (await parent(tx.txid)).tx;
      } catch {
        throw new Error('Pending transaction could not be verified. Refresh the account before spending.');
      }
      for (const op of detail.spent) {
        const u = all.get(op);
        if (u) {
          u.spendable = false;
        }
      }
    }

    check();
    // A block or same-height reorg during discovery invalidates an otherwise
    // plausible mixed snapshot. A stable tip does not prove a stable mempool.
    const finalTip = await get('status');
    if (finalTip.network?.toLowerCase() !== c.network ||
        integer(finalTip.height) !== height || id(finalTip.best_hash) !== tipHash) {
      throw new Error('Explorer tip changed during address sync. Refresh again.');
    }
    check();
    return {
      rate,
      height,
      utxos: [...all.values()],
      receive: cursors[0],
      change: cursors[1],
      usedReceive: usedCursors[0],
      usedChange: usedCursors[1],
      activity: [...activity.values()].sort(
        (a, b) => (b.timestamp || 0) - (a.timestamp || 0),
      ),
    };
  } finally {
    stopped = true;
  }
}
