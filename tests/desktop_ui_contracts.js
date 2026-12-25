
// Offline source-handler regressions. Run: node tests/desktop_ui_contracts.js
// APIs are intercepted. No actual network requests, wallet secrets or transactions are used.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const root = path.join(__dirname, "..");
const load = name => fs.readFileSync(path.join(root, "web", name + ".html"), "utf8");
const miner = load("miner"), studio = load("studio"), explorer = load("explorer");

function slice(source, first, last) {
  const start = source.indexOf(first);
  assert.notEqual(start, -1, "source start marker");
  const end = source.indexOf(last, start + first.length);
  assert(end > start, "source end marker");
  return source.slice(start, end);
}
function elements() {
  const entries = new Map(), listeners = new Map();
  function byId(id) {
    if (!entries.has(id)) entries.set(id, {
      value: "", checked: false, hidden: true, disabled: false, textContent: "",
      addEventListener(type, cb) { listeners.set(id + ":" + type, cb); }
    });
    return entries.get(id);
  }
  return { byId, listeners };
}
function runSource(source, context) {
  vm.runInNewContext(source, context);
}

const minerSource =
  slice(miner, "      function buildSendPayload()", '      document.getElementById("btn-send-preview")') +
  slice(miner, '      document.getElementById("send-form").addEventListener', "      bootstrapAuth().then(");
const studioSource = slice(studio, "    async function sendLocalTx()", "    async function startMiner()");
const backupSource = slice(studio, "    async function downloadStudioBackup()", "    async function loadNetworkSpec()");

async function minerCase({ sweep = false, approve = true, status = "local_only", failPreview = false, malformed = false } = {}) {
  const {byId, listeners} = elements(), calls = [], prompts = [], messages = [];
  byId("send-from").value = "fixture-from";
  byId("send-to").value = "fixture-recipient";
  byId("send-fee").value = "0.001";
  byId("send-amount").value = sweep ? "" : "0.12";
  byId("send-rbf").checked = true;
  byId("send-sweep").checked = sweep;
  byId("send-memo").value = "fixture memo";
  const pv = { recipient: "fixture-recipient", sent_units: 12000000, fee_units: 2800,
    sent_formatted: "0.12000000 COIN", fee_formatted: "0.00002800 COIN",
    fee_rate: 20, vsize: 140, total_spend_formatted: "0.12002800 COIN" };
  const ctx = {
    sweepChk: byId("send-sweep"), amtInput: byId("send-amount"),
    document: { getElementById: byId, querySelector: () => ({ value: "20" }) },
    api: async (route, method, body) => {
      calls.push({route, method, body});
      if (route === "/api/send/preview") {
        if (failPreview) throw Error("offline fixture");
        return malformed ? { recipient: "fixture-recipient" } : pv;
      }
      assert.equal(route, "/api/send");
      return { txid: "synthetic-txid", vsize: pv.vsize, sent_formatted: pv.sent_formatted,
        fee_formatted: pv.fee_formatted, relay_status: status, peer_ack: status === "local_only" ? null : "fixture peer response" };
    },
    confirm: text => {
      prompts.push(text);
      // Changing controls during confirmation must not change the frozen submitted payload.
      byId("send-to").value = "different-recipient";
      byId("send-amount").value = "99999";
      return approve;
    },
    toast: (text, type) => messages.push({text, type}), poll: async () => {}
  };
  runSource(minerSource, ctx);
  await listeners.get("send-form:submit")({preventDefault() {}});
  assert.equal(byId("btn-send-submit").disabled, false);
  return { calls, prompts, messages, byId, pv };
}
async function studioCase(status) {
  const { byId } = elements(), messages = [];
  byId("send-from").value = "fixture-from";
  byId("send-to").value = "fixture-to";
  byId("send-amount").value = "0.12";
  byId("send-fee").value = "0.00001";
  const ctx = { document: {getElementById: byId}, confirm: () => true,
    toast: (text, type) => messages.push({text,type}), refresh: () => {},
    api: async () => ({txid:"synthetic-txid",relay_status:status,peer_ack:"fixture peer response"}) };
  runSource(studioSource, ctx);
  await ctx.sendLocalTx();
  return messages[0];
}
async function backupCase(response, full) {
  const messages = [], saves = [], routes = [];
  const ctx = { state: { full_backup_ready: true, wallet_encrypted: true },
    api: async (route) => {routes.push(route); return response;},
    confirm: () => true, promptStudioPassphrase: async () => "fixture-passphrase",
    saveBackupJson: (data,name) => saves.push({data,name}),
    toast: (text,type) => messages.push({text,type}) };
  runSource(backupSource, ctx);
  await (full ? ctx.downloadStudioBackup() : ctx.downloadStudioSeed());
  return { messages, routes, saves };
}

(async () => {
  for (const [file,html] of [["miner",miner],["studio",studio],["explorer",explorer]]) {
    const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
    assert(scripts.length > 0);
    scripts.forEach(s => new vm.Script(s[1], {filename:file}));
    const ids = new Set([...html.matchAll(/\bid=["']([^"']+)["']/g)].map(m=>m[1]));
    for (const m of html.matchAll(/getElementById\(["']([^"']+)["']\)/g)) assert(ids.has(m[1]), file + ": missing element " + m[1]);
  }
  for (const sweep of [false,true]) {
    const res = await minerCase({sweep});
    assert.equal(res.calls.length, 2);
    assert.equal(res.calls[1].body.to, "fixture-recipient");
    assert.equal(res.calls[1].body.approved_recipient, res.pv.recipient);
    assert.equal(res.calls[1].body.approved_sent_units, res.pv.sent_units);
    assert.equal(res.calls[1].body.approved_fee_units, res.pv.fee_units);
    assert(res.prompts[0].includes(res.pv.sent_formatted) && res.prompts[0].includes(res.pv.fee_formatted));
    assert(!res.prompts[0].includes("0.001 COIN"));
    assert(res.prompts[0].includes("fixture memo") && res.prompts[0].includes("fixture-from"));
    assert.match(res.byId("send-result").textContent, /local mempool only/);
    assert(!res.byId("send-result").textContent.includes("Broadcasted!"));
  }
  for (const variant of [{approve:false}, {failPreview:true}, {malformed:true}]) {
    const res = await minerCase(variant);
    assert.equal(res.calls.length, 1, "failed/cancelled preview must never submit");
  }
  const rejected = await minerCase({status:"peer_unacknowledged"});
  assert.match(rejected.byId("send-result").textContent, /no peer acknowledgment/);
  const acknowledged = await minerCase({status:"peer_acknowledged"});
  assert.match(acknowledged.byId("send-result").textContent, /Peer acknowledged \(not confirmed\)/);
  assert.match((await studioCase("local_only")).text, /local mempool only/);
  assert.match((await studioCase("peer_unacknowledged")).text, /no peer acknowledgment/);
  assert.match((await studioCase("peer_acknowledged")).text, /not confirmed/);

  const full = { format:"the-coin-studio-encrypted-backup-v1", wallet_vault:{format:"encrypted"},
    wallets:{format:"encrypted"}, pair_manifest:{} };
  const good = await backupCase(full, true);
  assert.equal(good.routes[0], "/api/standalone/export-backup");
  assert.equal(good.saves.length, 1);
  assert.equal((await backupCase({...full,wallets:{format:"plain"}}, true)).saves.length, 0);
  assert.equal((await backupCase({...full,pair_manifest:null}, true)).saves.length, 0);
  const partial = await backupCase({format:"studio-partial-seed-export-v1",mnemonic:"synthetic fixture"}, false);
  assert.equal(partial.routes[0], "/api/standalone/export-seed");
  assert.match(partial.messages[0].text, /not a full wallet backup/);
  console.log("Desktop UI contracts passed: 3 scripts and DOM references; 7 miner fixtures, 3 Studio statuses, 4 backup cases.");
})().catch(err => {console.error(err); process.exitCode = 1;});
