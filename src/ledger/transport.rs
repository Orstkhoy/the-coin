//! Ledger Hardware Wallet transports (Speculos TCP, USB HID, and an in-process
//! Ledger Bitcoin APDU Protocol Software Signer implementing `Transport`).
//!
//! TCP & HID transports adapted directly from
//! `LedgerHQ/app-bitcoin/bitcoin_client_rs/examples/ledger_hwi/src/transport.rs` (Apache-2.0).

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use bitcoin::bip32::{ChainCode, ChildNumber, DerivationPath, Fingerprint, Xpriv, Xpub};
use bitcoin::consensus::encode::Encodable;
use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::Network as BtcNetwork;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use ledger_bitcoin_client::apdu::{
    APDUCommand, BitcoinCommandCode, Cla, ClientCommandCode, FrameworkCommandCode, StatusWord,
};
use ledger_bitcoin_client::async_client::Transport as AsyncTransport;
use ledger_bitcoin_client::client::Transport as SyncTransport;
use ledger_bitcoin_client::wallet::{Version as PolicyVersion, WalletPolicy, WalletPubKey};
use miniscript::{Descriptor, DescriptorPublicKey};

use super::psbt_signer::sign_psbt_with_xpriv;
use super::psbt_v2::{Input as V2Input, Map as V2Map, Output as V2Output, PsbtV2};

type HmacSha256 = Hmac<Sha256>;

/// Synchronous & asynchronous TCP transport to the Ledger Speculos emulator (`127.0.0.1:9999`).
pub struct SpeculosTransport {
    addr: SocketAddr,
    conn: Mutex<Option<TcpStream>>,
}

impl SpeculosTransport {
    pub fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            conn: Mutex::new(None),
        }
    }

    pub fn default_speculos() -> Self {
        Self::new("127.0.0.1:9999".parse().expect("valid socket addr"))
    }

    fn exchange_sync(&self, command: &APDUCommand) -> Result<(StatusWord, Vec<u8>), String> {
        let mut guard = self.conn.lock().map_err(|_| "speculos lock poisoned".to_string())?;
        if guard.is_none() {
            let stream = TcpStream::connect_timeout(&self.addr, Duration::from_secs(3))
                .map_err(|e| format!("failed to connect to Speculos at {}: {e}", self.addr))?;
            let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
            *guard = Some(stream);
        }
        let bytes = command.encode();
        let mut req = Vec::with_capacity(4 + bytes.len());
        req.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        req.extend_from_slice(&bytes);

        let read_result: Result<Vec<u8>, String> = (|| {
            let stream = guard.as_mut().ok_or("speculos stream missing")?;
            stream.write_all(&req).map_err(|e| format!("speculos write: {e}"))?;
            stream.flush().map_err(|e| format!("speculos flush: {e}"))?;

            let mut len_buf = [0u8; 4];
            stream
                .read_exact(&mut len_buf)
                .map_err(|e| format!("speculos read len: {e}"))?;
            let resp_len = u32::from_be_bytes(len_buf) as usize;
            if resp_len > 65536 {
                return Err("speculos response too large".into());
            }
            let mut resp = vec![0u8; resp_len + 2];
            stream
                .read_exact(&mut resp)
                .map_err(|e| format!("speculos read body: {e}"))?;
            Ok(resp)
        })();
        let resp = match read_result {
            Ok(r) => r,
            Err(e) => {
                // Drop broken/desynchronized TCP stream so the next APDU reconnects cleanly.
                *guard = None;
                return Err(e);
            }
        };
        let resp_len = resp.len() - 2;
        let sw = u16::from_be_bytes([resp[resp_len], resp[resp_len + 1]]);
        Ok((StatusWord::from(sw), resp[..resp_len].to_vec()))
    }
}

impl SyncTransport for SpeculosTransport {
    type Error = String;
    fn exchange(&self, command: &APDUCommand) -> Result<(StatusWord, Vec<u8>), Self::Error> {
        self.exchange_sync(command)
    }
}

#[async_trait]
impl AsyncTransport for SpeculosTransport {
    type Error = String;
    async fn exchange(&self, command: &APDUCommand) -> Result<(StatusWord, Vec<u8>), Self::Error> {
        self.exchange_sync(command)
    }
}

/// Physical USB HID Ledger hardware wallet transport (enabled with `--features hardware-hid`).
#[cfg(feature = "hardware-hid")]
pub struct HardwareHidTransport {
    inner: ledger_transport_hid::TransportNativeHID,
}

#[cfg(feature = "hardware-hid")]
impl HardwareHidTransport {
    pub fn open() -> Result<Self, String> {
        let api = hidapi::HidApi::new().map_err(|e| format!("HIDAPI init failed: {e}"))?;
        let inner = ledger_transport_hid::TransportNativeHID::new(&api)
            .map_err(|e| format!("No Ledger USB HID device found: {e}"))?;
        Ok(Self { inner })
    }
}

#[cfg(feature = "hardware-hid")]
impl SyncTransport for HardwareHidTransport {
    type Error = String;
    fn exchange(&self, cmd: &APDUCommand) -> Result<(StatusWord, Vec<u8>), Self::Error> {
        let apdu_cmd = ledger_apdu::APDUCommand {
            cla: cmd.cla,
            ins: cmd.ins,
            p1: cmd.p1,
            p2: cmd.p2,
            data: cmd.data.clone(),
        };
        let ans = self
            .inner
            .exchange(&apdu_cmd)
            .map_err(|e| format!("Ledger USB HID exchange failed: {e}"))?;
        Ok((StatusWord::from(ans.retcode()), ans.data().to_vec()))
    }
}

#[cfg(feature = "hardware-hid")]
#[async_trait]
impl AsyncTransport for HardwareHidTransport {
    type Error = String;
    async fn exchange(&self, cmd: &APDUCommand) -> Result<(StatusWord, Vec<u8>), Self::Error> {
        SyncTransport::exchange(self, cmd)
    }
}

// ============================================================================
// Pure-Rust In-Process Ledger Bitcoin App APDU Server (`SoftwareLedgerDevice`)
// ============================================================================
// Allows `ledger_bitcoin_client::BitcoinClient` to run the FULL Ledger Merkleized
// APDU protocol (WalletPolicy registration + HMAC, paranoid address checks,
// ClientCommandInterpreter preimage/Merkle-proof exchange, and PSBTv2 signing)
// with zero external hardware required.

fn encode_varint(n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    match n {
        0..=0xFC => out.push(n as u8),
        0xFD..=0xFFFF => {
            out.push(0xFD);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x10000..=0xFFFF_FFFF => {
            out.push(0xFE);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xFF);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
    out
}

fn decode_varint(data: &mut &[u8]) -> Result<u64, String> {
    if data.is_empty() {
        return Err("unexpected EOF in varint".into());
    }
    let first = data[0];
    *data = &data[1..];
    match first {
        0..=0xFC => Ok(first as u64),
        0xFD => {
            if data.len() < 2 {
                return Err("truncated u16 varint".into());
            }
            let v = u16::from_le_bytes([data[0], data[1]]) as u64;
            *data = &data[2..];
            Ok(v)
        }
        0xFE => {
            if data.len() < 4 {
                return Err("truncated u32 varint".into());
            }
            let v = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as u64;
            *data = &data[4..];
            Ok(v)
        }
        0xFF => {
            if data.len() < 8 {
                return Err("truncated u64 varint".into());
            }
            let v = u64::from_le_bytes(data[..8].try_into().unwrap());
            *data = &data[8..];
            Ok(v)
        }
    }
}

const MAX_PREIMAGE_BYTES: usize = 1024 * 1024; // 1 MiB cap on APDU preimage buffers

fn largest_power_of_2_less_than_u64(n: u64) -> u64 {
    debug_assert!(n >= 2);
    1u64 << (63 - (n - 1).leading_zeros())
}

/// Verify a Ledger Bitcoin Merkle tree leaf inclusion proof (SHA256 with `0x01` internal node prefix).
fn verify_merkle_proof(
    root: &[u8; 32],
    tree_size: u64,
    index: u64,
    leaf_hash: &[u8; 32],
    proof: &[[u8; 32]],
) -> bool {
    if tree_size == 0 || index >= tree_size {
        return false;
    }
    let mut directions_top_down = Vec::new();
    let mut size = tree_size;
    let mut idx = index;
    while size > 1 {
        let left_size = largest_power_of_2_less_than_u64(size);
        if idx < left_size {
            directions_top_down.push(true);
            size = left_size;
        } else {
            directions_top_down.push(false);
            idx -= left_size;
            size -= left_size;
        }
    }
    if directions_top_down.len() != proof.len() {
        return false;
    }
    let mut current = *leaf_hash;
    for (&is_left, sibling) in directions_top_down.iter().rev().zip(proof.iter()) {
        let mut engine = sha256::Hash::engine();
        engine.input(&[0x01]);
        if is_left {
            engine.input(&current);
            engine.input(sibling);
        } else {
            engine.input(sibling);
            engine.input(&current);
        }
        current = sha256::Hash::from_engine(engine).to_byte_array();
    }
    &current == root
}

#[derive(Debug, Clone)]
enum FetchKind {
    Preimage {
        hash: [u8; 32],
        strip_leaf_prefix: bool,
        buf: Vec<u8>,
        expected_len: Option<usize>,
    },
    MerkleLeaf {
        root: [u8; 32],
        tree_size: u64,
        index: u64,
        leaf_hash: Option<[u8; 32]>,
        proof: Vec<[u8; 32]>,
        expected_proof_len: Option<usize>,
    },
}

#[derive(Debug)]
enum SessionPhase {
    GetWalletPolicyBytes,
    GetWalletDescriptor(Vec<u8>), // holds raw serialized policy
    GetWalletKeys {
        version: u8,
        name: String,
        desc: String,
        n_keys: usize,
        keys_root: [u8; 32],
        collected_keys: Vec<String>,
        change: bool,
        address_index: u32,
    },
    SignFetchPolicyBytes,
    SignFetchPolicyKeys {
        n_keys: usize,
        keys_root: [u8; 32],
        collected_keys: Vec<String>,
    },
    FetchGlobalKeys,
    FetchGlobalVals,
    FetchInputCommitments,
    FetchInputMapKeys(usize),
    FetchInputMapVals(usize),
    FetchOutputCommitments,
    FetchOutputMapKeys(usize),
    FetchOutputMapVals(usize),
    Yielding,
}

struct ActivePsbtSession {
    phase: SessionPhase,
    current_fetch: Option<FetchKind>,
    pending_list_items: Vec<Vec<u8>>,
    target_count: usize,
    // For GetWalletAddress or SignPSBT:
    global_n: usize,
    global_keys_root: [u8; 32],
    global_vals_root: [u8; 32],
    n_inputs: usize,
    inputs_root: [u8; 32],
    n_outputs: usize,
    outputs_root: [u8; 32],
    global_keys: Vec<Vec<u8>>,
    global_vals: Vec<Vec<u8>>,
    input_commitments: Vec<(usize, [u8; 32], [u8; 32])>,
    output_commitments: Vec<(usize, [u8; 32], [u8; 32])>,
    input_maps: Vec<V2Input>,
    output_maps: Vec<V2Output>,
    tmp_keys: Vec<Vec<u8>>,
    sign_policy_keys: Vec<WalletPubKey>,
    yield_queue: VecDeque<Vec<u8>>,
}

impl ActivePsbtSession {
    fn start_preimage(hash: [u8; 32], strip_leaf_prefix: bool) -> (FetchKind, Vec<u8>) {
        let mut cmd = Vec::with_capacity(34);
        cmd.push(ClientCommandCode::GetPreimage as u8);
        cmd.push(0x00);
        cmd.extend_from_slice(&hash);
        let fk = FetchKind::Preimage {
            hash,
            strip_leaf_prefix,
            buf: Vec::new(),
            expected_len: None,
        };
        (fk, cmd)
    }

    fn start_merkle_leaf(root: [u8; 32], tree_size: u64, index: u64) -> (FetchKind, Vec<u8>) {
        let mut cmd = Vec::with_capacity(1 + 32 + 16);
        cmd.push(ClientCommandCode::GetMerkleLeafProof as u8);
        cmd.extend_from_slice(&root);
        cmd.extend(encode_varint(tree_size));
        cmd.extend(encode_varint(index));
        let fk = FetchKind::MerkleLeaf {
            root,
            tree_size,
            index,
            leaf_hash: None,
            proof: Vec::new(),
            expected_proof_len: None,
        };
        (fk, cmd)
    }
}

/// Pure-Rust in-process Ledger Bitcoin App APDU emulator.
/// Uses the exact Ledger Bitcoin APDU protocol (`WalletPolicy`, Merkleized maps, `Yield` responses)
/// backed by a BIP-32 master `Xpriv` and an internal HMAC key.
pub struct SoftwareLedgerDevice {
    master_xprv: Xpriv,
    hmac_key: [u8; 32],
    btc_network: BtcNetwork,
    session: Mutex<Option<ActivePsbtSession>>,
}

impl Drop for SoftwareLedgerDevice {
    fn drop(&mut self) {
        self.master_xprv.private_key.non_secure_erase();
        self.master_xprv.chain_code = ChainCode::from([0u8; 32]);
        self.hmac_key.zeroize();
    }
}

impl SoftwareLedgerDevice {
    pub fn from_xprv(master_xprv: Xpriv) -> Self {
        let secp = Secp256k1::new();
        let mut hmac_material = Zeroizing::new(Vec::from(&b"ledger-software-hmac:"[..]));
        hmac_material.extend_from_slice(&master_xprv.private_key.secret_bytes());
        hmac_material.extend_from_slice(&master_xprv.fingerprint(&secp).to_bytes());
        let hmac_key = sha256::Hash::hash(&hmac_material).to_byte_array();
        let btc_network = match master_xprv.network {
            bitcoin::network::NetworkKind::Main => BtcNetwork::Bitcoin,
            bitcoin::network::NetworkKind::Test => BtcNetwork::Testnet,
        };
        Self {
            btc_network,
            master_xprv,
            hmac_key,
            session: Mutex::new(None),
        }
    }

    pub fn fingerprint(&self) -> Fingerprint {
        let secp = Secp256k1::new();
        self.master_xprv.fingerprint(&secp)
    }

    fn compute_wallet_hmac(&self, wallet_id: &[u8; 32]) -> [u8; 32] {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.hmac_key).expect("hmac key");
        mac.update(wallet_id);
        mac.finalize().into_bytes().into()
    }

    /// Constant-time HMAC verification using `hmac::Mac::verify_slice`.
    fn verify_wallet_hmac(&self, wallet_id: &[u8; 32], expected_hmac: &[u8; 32]) -> bool {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.hmac_key).expect("hmac key");
        mac.update(wallet_id);
        mac.verify_slice(expected_hmac).is_ok()
    }

    fn handle_exchange(&self, cmd: &APDUCommand) -> Result<(StatusWord, Vec<u8>), String> {
        // Framework CONTINUE_INTERRUPTED
        if cmd.cla == Cla::Framework as u8
            && cmd.ins == FrameworkCommandCode::ContinueInterrupted as u8
        {
            return self.step_session(&cmd.data);
        }

        if cmd.cla == Cla::Default as u8 && cmd.ins == BitcoinCommandCode::GetVersion as u8 {
            let mut out = vec![1u8];
            "Bitcoin".to_string().consensus_encode(&mut out).unwrap();
            "2.2.3".to_string().consensus_encode(&mut out).unwrap();
            vec![0x00u8].consensus_encode(&mut out).unwrap();
            return Ok((StatusWord::OK, out));
        }

        if cmd.cla != Cla::Bitcoin as u8 {
            return Ok((StatusWord::ClaNotSupported, Vec::new()));
        }

        if cmd.ins == BitcoinCommandCode::GetMasterFingerprint as u8 {
            return Ok((StatusWord::OK, self.fingerprint().to_bytes().to_vec()));
        }

        if cmd.ins == BitcoinCommandCode::GetExtendedPubkey as u8 {
            if cmd.data.len() < 2 {
                return Ok((StatusWord::WrongDataLength, Vec::new()));
            }
            let len = cmd.data[1] as usize;
            if cmd.data.len() != 2 + len * 4 {
                return Ok((StatusWord::WrongDataLength, Vec::new()));
            }
            let mut steps = Vec::with_capacity(len);
            for chunk in cmd.data[2..].chunks_exact(4) {
                steps.push(ChildNumber::from(u32::from_be_bytes(chunk.try_into().unwrap())));
            }
            let path = DerivationPath::from(steps);
            let secp = Secp256k1::new();
            let child = self
                .master_xprv
                .derive_priv(&secp, &path)
                .map_err(|e| e.to_string())?;
            let xpub = Xpub::from_priv(&secp, &child);
            return Ok((StatusWord::OK, xpub.to_string().into_bytes()));
        }

        if cmd.ins == BitcoinCommandCode::RegisterWallet as u8 {
            let mut s = cmd.data.as_slice();
            let len = decode_varint(&mut s)? as usize;
            if s.len() != len {
                return Ok((StatusWord::WrongDataLength, Vec::new()));
            }
            let wallet_id = sha256::Hash::hash(s).to_byte_array();
            let hmac = self.compute_wallet_hmac(&wallet_id);
            let mut out = Vec::with_capacity(64);
            out.extend_from_slice(&wallet_id);
            out.extend_from_slice(&hmac);
            return Ok((StatusWord::OK, out));
        }

        if cmd.ins == BitcoinCommandCode::GetWalletAddress as u8 {
            if cmd.data.len() != 1 + 32 + 32 + 1 + 4 {
                return Ok((StatusWord::WrongDataLength, Vec::new()));
            }
            let mut wallet_id = [0u8; 32];
            wallet_id.copy_from_slice(&cmd.data[1..33]);
            let mut hmac = [0u8; 32];
            hmac.copy_from_slice(&cmd.data[33..65]);
            if hmac != [0u8; 32] && !self.verify_wallet_hmac(&wallet_id, &hmac) {
                return Ok((StatusWord::IncorrectData, Vec::new()));
            }
            let change = cmd.data[65] != 0;
            let address_index = u32::from_be_bytes(cmd.data[66..70].try_into().unwrap());

            let (fk, ccmd) = ActivePsbtSession::start_preimage(wallet_id, false);
            let sess = ActivePsbtSession {
                phase: SessionPhase::GetWalletPolicyBytes,
                current_fetch: Some(fk),
                pending_list_items: Vec::new(),
                target_count: 0,
                global_n: 0,
                global_keys_root: [0; 32],
                global_vals_root: [0; 32],
                n_inputs: 0,
                inputs_root: [0; 32],
                n_outputs: 0,
                outputs_root: [0; 32],
                global_keys: Vec::new(),
                global_vals: Vec::new(),
                input_commitments: Vec::new(),
                output_commitments: Vec::new(),
                input_maps: Vec::new(),
                output_maps: Vec::new(),
                tmp_keys: Vec::new(),
                sign_policy_keys: Vec::new(),
                yield_queue: VecDeque::new(),
            };
            // Store address params inside GetWalletKeys placeholder on policy completion via initial values:
            let mut sess = sess;
            sess.target_count = if change { 1 } else { 0 };
            sess.global_n = address_index as usize;
            *self.session.lock().map_err(|_| "software ledger session lock poisoned".to_string())? = Some(sess);
            return Ok((StatusWord::InterruptedExecution, ccmd));
        }

        if cmd.ins == BitcoinCommandCode::SignPSBT as u8 {
            let mut s = cmd.data.as_slice();
            let global_n = usize::try_from(decode_varint(&mut s)?)
                .map_err(|_| "global_n overflow".to_string())?;
            if global_n > 4096 {
                return Err(format!("global_n {global_n} exceeds maximum 4096"));
            }
            if s.len() < 64 {
                return Ok((StatusWord::WrongDataLength, Vec::new()));
            }
            let mut global_keys_root = [0u8; 32];
            global_keys_root.copy_from_slice(&s[..32]);
            let mut global_vals_root = [0u8; 32];
            global_vals_root.copy_from_slice(&s[32..64]);
            s = &s[64..];

            let n_inputs = usize::try_from(decode_varint(&mut s)?)
                .map_err(|_| "n_inputs overflow".to_string())?;
            if n_inputs > 4096 {
                return Err(format!("n_inputs {n_inputs} exceeds maximum 4096"));
            }
            if s.len() < 32 {
                return Ok((StatusWord::WrongDataLength, Vec::new()));
            }
            let mut inputs_root = [0u8; 32];
            inputs_root.copy_from_slice(&s[..32]);
            s = &s[32..];

            let n_outputs = usize::try_from(decode_varint(&mut s)?)
                .map_err(|_| "n_outputs overflow".to_string())?;
            if n_outputs > 4096 {
                return Err(format!("n_outputs {n_outputs} exceeds maximum 4096"));
            }
            if s.len() < 32 + 32 + 32 {
                return Ok((StatusWord::WrongDataLength, Vec::new()));
            }
            let mut outputs_root = [0u8; 32];
            outputs_root.copy_from_slice(&s[..32]);
            let mut wallet_id = [0u8; 32];
            wallet_id.copy_from_slice(&s[32..64]);
            let mut hmac = [0u8; 32];
            hmac.copy_from_slice(&s[64..96]);
            if hmac != [0u8; 32] && !self.verify_wallet_hmac(&wallet_id, &hmac) {
                return Ok((StatusWord::IncorrectData, Vec::new()));
            }

            if global_n == 0 && n_inputs == 0 {
                return Ok((StatusWord::IncorrectData, Vec::new()));
            }
            let (fk, ccmd) = ActivePsbtSession::start_preimage(wallet_id, false);
            let target_count = if global_n > 0 { global_n } else { n_inputs };

            *self.session.lock().map_err(|_| "software ledger session lock poisoned".to_string())? = Some(ActivePsbtSession {
                phase: SessionPhase::SignFetchPolicyBytes,
                current_fetch: Some(fk),
                pending_list_items: Vec::new(),
                target_count,
                global_n,
                global_keys_root,
                global_vals_root,
                n_inputs,
                inputs_root,
                n_outputs,
                outputs_root,
                global_keys: Vec::new(),
                global_vals: Vec::new(),
                input_commitments: Vec::new(),
                output_commitments: Vec::new(),
                input_maps: Vec::new(),
                output_maps: Vec::new(),
                tmp_keys: Vec::new(),
                sign_policy_keys: Vec::new(),
                yield_queue: VecDeque::new(),
            });
            return Ok((StatusWord::InterruptedExecution, ccmd));
        }

        if cmd.ins == BitcoinCommandCode::SignMessage as u8 {
            return Ok((StatusWord::InsNotSupported, Vec::new()));
        }

        Ok((StatusWord::InsNotSupported, Vec::new()))
    }

    fn step_session(&self, data: &[u8]) -> Result<(StatusWord, Vec<u8>), String> {
        let mut guard = self
            .session
            .lock()
            .map_err(|_| "software ledger session lock poisoned".to_string())?;
        let Some(sess) = guard.as_mut() else {
            return Ok((StatusWord::BadState, Vec::new()));
        };

        if matches!(sess.phase, SessionPhase::Yielding) {
            if let Some(next_yield) = sess.yield_queue.pop_front() {
                let mut ccmd = Vec::with_capacity(1 + next_yield.len());
                ccmd.push(ClientCommandCode::Yield as u8);
                ccmd.extend_from_slice(&next_yield);
                return Ok((StatusWord::InterruptedExecution, ccmd));
            }
            *guard = None;
            return Ok((StatusWord::OK, Vec::new()));
        }

        let Some(fetch) = sess.current_fetch.take() else {
            return Ok((StatusWord::BadState, Vec::new()));
        };

        match fetch {
            FetchKind::MerkleLeaf {
                root,
                tree_size,
                index,
                mut leaf_hash,
                mut proof,
                mut expected_proof_len,
            } => {
                if leaf_hash.is_none() {
                    if data.len() < 34 {
                        *guard = None;
                        return Ok((StatusWord::IncorrectData, Vec::new()));
                    }
                    let mut lh = [0u8; 32];
                    lh.copy_from_slice(&data[..32]);
                    let total_proof_len = data[32] as usize;
                    let n_resp = data[33] as usize;
                    if n_resp > total_proof_len || data.len() != 34 + n_resp * 32 {
                        *guard = None;
                        return Ok((StatusWord::IncorrectData, Vec::new()));
                    }
                    for chunk in data[34..].chunks_exact(32) {
                        let mut node = [0u8; 32];
                        node.copy_from_slice(chunk);
                        proof.push(node);
                    }
                    leaf_hash = Some(lh);
                    expected_proof_len = Some(total_proof_len);
                } else {
                    if data.len() < 2 {
                        *guard = None;
                        return Ok((StatusWord::IncorrectData, Vec::new()));
                    }
                    let n_elems = data[0] as usize;
                    let elem_len = data[1] as usize;
                    let payload = &data[2..];
                    let expected_total = expected_proof_len.unwrap_or(0);
                    if elem_len != 32
                        || n_elems.checked_mul(32) != Some(payload.len())
                        || proof.len().saturating_add(n_elems) > expected_total
                    {
                        *guard = None;
                        return Ok((StatusWord::IncorrectData, Vec::new()));
                    }
                    for chunk in payload.chunks_exact(32) {
                        let mut node = [0u8; 32];
                        node.copy_from_slice(chunk);
                        proof.push(node);
                    }
                }

                let total_proof_len = expected_proof_len.unwrap_or(0);
                if proof.len() < total_proof_len {
                    sess.current_fetch = Some(FetchKind::MerkleLeaf {
                        root,
                        tree_size,
                        index,
                        leaf_hash,
                        proof,
                        expected_proof_len,
                    });
                    return Ok((
                        StatusWord::InterruptedExecution,
                        vec![ClientCommandCode::GetMoreElements as u8],
                    ));
                }

                let lh = leaf_hash.unwrap();
                if !verify_merkle_proof(&root, tree_size, index, &lh, &proof) {
                    *guard = None;
                    return Ok((StatusWord::IncorrectData, Vec::new()));
                }

                let (fk, ccmd) = ActivePsbtSession::start_preimage(lh, true);
                sess.current_fetch = Some(fk);
                return Ok((StatusWord::InterruptedExecution, ccmd));
            }
            FetchKind::Preimage {
                hash,
                strip_leaf_prefix,
                mut buf,
                mut expected_len,
            } => {
                if expected_len.is_none() {
                    let mut s = data;
                    let total_len_u64 = decode_varint(&mut s)?;
                    let total_len = usize::try_from(total_len_u64).unwrap_or(usize::MAX);
                    if total_len > MAX_PREIMAGE_BYTES || s.is_empty() {
                        *guard = None;
                        return Ok((StatusWord::IncorrectData, Vec::new()));
                    }
                    let chunk_len = s[0] as usize;
                    let chunk = &s[1..];
                    if chunk.len() != chunk_len || chunk.len() > total_len {
                        *guard = None;
                        return Ok((StatusWord::IncorrectData, Vec::new()));
                    }
                    buf.extend_from_slice(chunk);
                    expected_len = Some(total_len);
                } else {
                    if data.len() < 2 {
                        *guard = None;
                        return Ok((StatusWord::IncorrectData, Vec::new()));
                    }
                    let n_elems = data[0] as usize;
                    let elem_len = data[1] as usize;
                    let payload = &data[2..];
                    let total_len = expected_len.unwrap_or(0);
                    if n_elems.checked_mul(elem_len) != Some(payload.len())
                        || buf.len().saturating_add(payload.len()) > total_len
                        || buf.len().saturating_add(payload.len()) > MAX_PREIMAGE_BYTES
                    {
                        *guard = None;
                        return Ok((StatusWord::IncorrectData, Vec::new()));
                    }
                    buf.extend_from_slice(payload);
                }

                let total_len = expected_len.unwrap();
                if buf.len() < total_len {
                    sess.current_fetch = Some(FetchKind::Preimage {
                        hash,
                        strip_leaf_prefix,
                        buf,
                        expected_len: Some(total_len),
                    });
                    return Ok((
                        StatusWord::InterruptedExecution,
                        vec![ClientCommandCode::GetMoreElements as u8],
                    ));
                }

                // Verify cryptographic commitment: sha256(buf) == requested hash.
                if buf.len() != total_len || sha256::Hash::hash(&buf).to_byte_array() != hash {
                    *guard = None;
                    return Ok((StatusWord::IncorrectData, Vec::new()));
                }

                let actual_bytes = if strip_leaf_prefix {
                    if buf.is_empty() || buf[0] != 0x00 {
                        *guard = None;
                        return Ok((StatusWord::IncorrectData, Vec::new()));
                    }
                    buf[1..].to_vec()
                } else {
                    buf
                };
                drop(guard);
                return self.on_item_fetched(actual_bytes);
            }
        }
    }

    fn on_item_fetched(&self, item: Vec<u8>) -> Result<(StatusWord, Vec<u8>), String> {
        let mut guard = self
            .session
            .lock()
            .map_err(|_| "software ledger session lock poisoned".to_string())?;
        let Some(sess) = guard.as_mut() else {
            return Ok((StatusWord::BadState, Vec::new()));
        };

        match &mut sess.phase {
            SessionPhase::GetWalletPolicyBytes => {
                // Parse serialized WalletPolicy
                let version = *item.first().ok_or("empty policy")?;
                let name_len = *item.get(1).ok_or("missing name len")? as usize;
                if item.len() < 2 + name_len {
                    return Err("truncated policy name".into());
                }
                let name = String::from_utf8(item[2..2 + name_len].to_vec())
                    .map_err(|e| e.to_string())?;
                let mut rest = &item[2 + name_len..];
                let desc_len = decode_varint(&mut rest)? as usize;
                if version == 2 {
                    if rest.len() < 32 {
                        return Err("truncated V2 descriptor hash".into());
                    }
                    let mut desc_hash = [0u8; 32];
                    desc_hash.copy_from_slice(&rest[..32]);
                    rest = &rest[32..];
                    let _ = desc_len;
                    let n_keys = usize::try_from(decode_varint(&mut rest)?)
                        .map_err(|_| "n_keys overflow".to_string())?;
                    if n_keys == 0 || n_keys > 64 {
                        return Err(format!("wallet policy key count {n_keys} out of range 1..=64"));
                    }
                    if rest.len() != 32 {
                        return Err("missing keys root".into());
                    }
                    let mut keys_root = [0u8; 32];
                    keys_root.copy_from_slice(rest);

                    let change = sess.target_count != 0;
                    let addr_idx = sess.global_n as u32;
                    sess.phase = SessionPhase::GetWalletKeys {
                        version,
                        name,
                        desc: String::new(),
                        n_keys,
                        keys_root,
                        collected_keys: Vec::new(),
                        change,
                        address_index: addr_idx,
                    };
                    // Reuse GetWalletDescriptor phase to fetch descriptor template first!
                    let mut meta = Vec::new();
                    meta.extend_from_slice(&item);
                    sess.phase = SessionPhase::GetWalletDescriptor(meta);
                    let (fk, ccmd) = ActivePsbtSession::start_preimage(desc_hash, false);
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                } else {
                    if rest.len() < desc_len {
                        return Err("truncated V1 descriptor".into());
                    }
                    let desc = String::from_utf8(rest[..desc_len].to_vec())
                        .map_err(|e| e.to_string())?;
                    rest = &rest[desc_len..];
                    let n_keys = usize::try_from(decode_varint(&mut rest)?)
                        .map_err(|_| "n_keys overflow".to_string())?;
                    if n_keys == 0 || n_keys > 64 {
                        return Err(format!("wallet policy key count {n_keys} out of range 1..=64"));
                    }
                    if rest.len() != 32 {
                        return Err("missing V1 keys root".into());
                    }
                    let mut keys_root = [0u8; 32];
                    keys_root.copy_from_slice(rest);
                    let change = sess.target_count != 0;
                    let addr_idx = sess.global_n as u32;
                    sess.phase = SessionPhase::GetWalletKeys {
                        version,
                        name,
                        desc,
                        n_keys,
                        keys_root,
                        collected_keys: Vec::new(),
                        change,
                        address_index: addr_idx,
                    };
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(keys_root, n_keys as u64, 0);
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }
            }
            SessionPhase::GetWalletDescriptor(raw_policy) => {
                let desc = String::from_utf8(item).map_err(|e| e.to_string())?;
                let version = raw_policy[0];
                let name_len = raw_policy[1] as usize;
                let name = String::from_utf8(raw_policy[2..2 + name_len].to_vec())
                    .map_err(|e| e.to_string())?;
                let mut rest = &raw_policy[2 + name_len..];
                let _ = decode_varint(&mut rest)?;
                if rest.len() < 32 {
                    return Err("truncated V2 descriptor hash".into());
                }
                rest = &rest[32..];
                let n_keys = usize::try_from(decode_varint(&mut rest)?)
                    .map_err(|_| "n_keys overflow".to_string())?;
                if n_keys == 0 || n_keys > 64 {
                    return Err(format!("wallet policy key count {n_keys} out of range 1..=64"));
                }
                if rest.len() != 32 {
                    return Err("missing keys root".into());
                }
                let mut keys_root = [0u8; 32];
                keys_root.copy_from_slice(rest);

                let change = sess.target_count != 0;
                let addr_idx = sess.global_n as u32;
                sess.phase = SessionPhase::GetWalletKeys {
                    version,
                    name,
                    desc,
                    n_keys,
                    keys_root,
                    collected_keys: Vec::new(),
                    change,
                    address_index: addr_idx,
                };
                let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(keys_root, n_keys as u64, 0);
                sess.current_fetch = Some(fk);
                return Ok((StatusWord::InterruptedExecution, ccmd));
            }
            SessionPhase::GetWalletKeys {
                version,
                name,
                desc,
                n_keys,
                keys_root,
                collected_keys,
                change,
                address_index,
                ..
            } => {
                let key_str = String::from_utf8(item).map_err(|e| e.to_string())?;
                collected_keys.push(key_str);
                if collected_keys.len() < *n_keys {
                    let idx = collected_keys.len() as u64;
                    let root = *keys_root;
                    let total = *n_keys as u64;
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(root, total, idx);
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }

                let keys: Vec<WalletPubKey> = collected_keys
                    .iter()
                    .map(|k| WalletPubKey::from_str(k).map_err(|e| format!("{e}")))
                    .collect::<Result<_, _>>()?;
                let ver = if *version == 2 {
                    PolicyVersion::V2
                } else {
                    PolicyVersion::V1
                };
                let policy = WalletPolicy::new(name.clone(), ver, desc.clone(), keys);
                let full_desc = policy.get_descriptor(*change).map_err(|e| format!("{e:?}"))?;
                let parsed = Descriptor::<DescriptorPublicKey>::from_str(&full_desc)
                    .map_err(|e| format!("descriptor parse error: {e}"))?;
                let derived = parsed
                    .at_derivation_index(*address_index)
                    .map_err(|e| format!("descriptor derive error: {e}"))?;
                let addr = derived
                    .address(self.btc_network)
                    .map_err(|e| format!("descriptor address error: {e}"))?;
                *guard = None;
                return Ok((StatusWord::OK, addr.to_string().into_bytes()));
            }
            SessionPhase::SignFetchPolicyBytes => {
                let version = *item.first().ok_or("empty policy")?;
                let name_len = *item.get(1).ok_or("missing name len")? as usize;
                if item.len() < 2 + name_len {
                    return Err("truncated policy name".into());
                }
                let mut rest = &item[2 + name_len..];
                let desc_len = decode_varint(&mut rest)? as usize;
                if version == 2 {
                    if rest.len() < 32 {
                        return Err("truncated V2 descriptor hash".into());
                    }
                    let _ = desc_len;
                    rest = &rest[32..];
                } else {
                    if rest.len() < desc_len {
                        return Err("truncated V1 descriptor".into());
                    }
                    rest = &rest[desc_len..];
                }
                let n_keys = decode_varint(&mut rest)? as usize;
                if n_keys == 0 {
                    return Err("wallet policy has 0 keys".into());
                }
                if n_keys > 64 {
                    return Err(format!("wallet policy has too many keys ({n_keys} > 64)"));
                }
                if rest.len() != 32 {
                    return Err("missing keys root".into());
                }
                let mut keys_root = [0u8; 32];
                keys_root.copy_from_slice(rest);
                sess.phase = SessionPhase::SignFetchPolicyKeys {
                    n_keys,
                    keys_root,
                    collected_keys: Vec::with_capacity(n_keys),
                };
                let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(keys_root, n_keys as u64, 0);
                sess.current_fetch = Some(fk);
                return Ok((StatusWord::InterruptedExecution, ccmd));
            }
            SessionPhase::SignFetchPolicyKeys {
                n_keys,
                keys_root,
                collected_keys,
            } => {
                let key_str = String::from_utf8(item).map_err(|e| e.to_string())?;
                collected_keys.push(key_str);
                if collected_keys.len() < *n_keys {
                    let idx = collected_keys.len() as u64;
                    let root = *keys_root;
                    let total = *n_keys as u64;
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(root, total, idx);
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }
                let keys: Vec<WalletPubKey> = collected_keys
                    .iter()
                    .map(|k| WalletPubKey::from_str(k).map_err(|e| format!("{e}")))
                    .collect::<Result<_, _>>()?;
                sess.sign_policy_keys = keys;
                if sess.global_n > 0 {
                    sess.phase = SessionPhase::FetchGlobalKeys;
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(
                        sess.global_keys_root,
                        sess.global_n as u64,
                        0,
                    );
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }
                sess.phase = SessionPhase::FetchInputCommitments;
                let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(
                    sess.inputs_root,
                    sess.n_inputs as u64,
                    0,
                );
                sess.current_fetch = Some(fk);
                return Ok((StatusWord::InterruptedExecution, ccmd));
            }
            SessionPhase::FetchGlobalKeys => {
                sess.global_keys.push(item);
                if sess.global_keys.len() < sess.global_n {
                    let idx = sess.global_keys.len() as u64;
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(
                        sess.global_keys_root,
                        sess.global_n as u64,
                        idx,
                    );
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }
                sess.phase = SessionPhase::FetchGlobalVals;
                let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(
                    sess.global_vals_root,
                    sess.global_n as u64,
                    0,
                );
                sess.current_fetch = Some(fk);
                return Ok((StatusWord::InterruptedExecution, ccmd));
            }
            SessionPhase::FetchGlobalVals => {
                sess.global_vals.push(item);
                if sess.global_vals.len() < sess.global_n {
                    let idx = sess.global_vals.len() as u64;
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(
                        sess.global_vals_root,
                        sess.global_n as u64,
                        idx,
                    );
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }
                if sess.n_inputs > 0 {
                    sess.phase = SessionPhase::FetchInputCommitments;
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(
                        sess.inputs_root,
                        sess.n_inputs as u64,
                        0,
                    );
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }
                return Err("PSBT has 0 inputs".into());
            }
            SessionPhase::FetchInputCommitments => {
                let commitment = parse_map_commitment(&item)?;
                sess.input_commitments.push(commitment);
                if sess.input_commitments.len() < sess.n_inputs {
                    let idx = sess.input_commitments.len() as u64;
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(
                        sess.inputs_root,
                        sess.n_inputs as u64,
                        idx,
                    );
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }
                sess.tmp_keys.clear();
                let (n, kroot, _) = sess.input_commitments[0];
                if n > 0 {
                    sess.phase = SessionPhase::FetchInputMapKeys(0);
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(kroot, n as u64, 0);
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }
                return Err("empty input map".into());
            }
            SessionPhase::FetchInputMapKeys(inp_idx) => {
                let idx_now = *inp_idx;
                sess.tmp_keys.push(item);
                let (n, kroot, vroot) = sess.input_commitments[idx_now];
                if sess.tmp_keys.len() < n {
                    let kidx = sess.tmp_keys.len() as u64;
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(kroot, n as u64, kidx);
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }
                sess.pending_list_items.clear();
                sess.phase = SessionPhase::FetchInputMapVals(idx_now);
                let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(vroot, n as u64, 0);
                sess.current_fetch = Some(fk);
                return Ok((StatusWord::InterruptedExecution, ccmd));
            }
            SessionPhase::FetchInputMapVals(inp_idx) => {
                let idx_now = *inp_idx;
                sess.pending_list_items.push(item);
                let (n, _, vroot) = sess.input_commitments[idx_now];
                if sess.pending_list_items.len() < n {
                    let vidx = sess.pending_list_items.len() as u64;
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(vroot, n as u64, vidx);
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }

                let mut map = V2Map::default();
                for (k, v) in sess
                    .tmp_keys
                    .drain(..)
                    .zip(sess.pending_list_items.drain(..))
                {
                    if !k.is_empty() {
                        map.insert(k[0], &k[1..], v);
                    }
                }
                sess.input_maps.push(V2Input(map));

                let next = idx_now + 1;
                if next < sess.n_inputs {
                    let (nn, kroot, _) = sess.input_commitments[next];
                    if nn == 0 {
                        return Err("empty input map".into());
                    }
                    sess.phase = SessionPhase::FetchInputMapKeys(next);
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(kroot, nn as u64, 0);
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }

                if sess.n_outputs > 0 {
                    sess.phase = SessionPhase::FetchOutputCommitments;
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(
                        sess.outputs_root,
                        sess.n_outputs as u64,
                        0,
                    );
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }
                // Zero outputs? Finish signing!
                drop(guard);
                return self.finish_psbt_signing();
            }
            SessionPhase::FetchOutputCommitments => {
                let commitment = parse_map_commitment(&item)?;
                sess.output_commitments.push(commitment);
                if sess.output_commitments.len() < sess.n_outputs {
                    let idx = sess.output_commitments.len() as u64;
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(
                        sess.outputs_root,
                        sess.n_outputs as u64,
                        idx,
                    );
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }
                sess.tmp_keys.clear();
                let (n, kroot, _) = sess.output_commitments[0];
                if n > 0 {
                    sess.phase = SessionPhase::FetchOutputMapKeys(0);
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(kroot, n as u64, 0);
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }
                return Err("empty output map".into());
            }
            SessionPhase::FetchOutputMapKeys(out_idx) => {
                let idx_now = *out_idx;
                sess.tmp_keys.push(item);
                let (n, kroot, vroot) = sess.output_commitments[idx_now];
                if sess.tmp_keys.len() < n {
                    let kidx = sess.tmp_keys.len() as u64;
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(kroot, n as u64, kidx);
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }
                sess.pending_list_items.clear();
                sess.phase = SessionPhase::FetchOutputMapVals(idx_now);
                let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(vroot, n as u64, 0);
                sess.current_fetch = Some(fk);
                return Ok((StatusWord::InterruptedExecution, ccmd));
            }
            SessionPhase::FetchOutputMapVals(out_idx) => {
                let idx_now = *out_idx;
                sess.pending_list_items.push(item);
                let (n, _, vroot) = sess.output_commitments[idx_now];
                if sess.pending_list_items.len() < n {
                    let vidx = sess.pending_list_items.len() as u64;
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(vroot, n as u64, vidx);
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }

                let mut map = V2Map::default();
                for (k, v) in sess
                    .tmp_keys
                    .drain(..)
                    .zip(sess.pending_list_items.drain(..))
                {
                    if !k.is_empty() {
                        map.insert(k[0], &k[1..], v);
                    }
                }
                sess.output_maps.push(V2Output(map));

                let next = idx_now + 1;
                if next < sess.n_outputs {
                    let (nn, kroot, _) = sess.output_commitments[next];
                    if nn == 0 {
                        return Err("empty output map".into());
                    }
                    sess.phase = SessionPhase::FetchOutputMapKeys(next);
                    let (fk, ccmd) = ActivePsbtSession::start_merkle_leaf(kroot, nn as u64, 0);
                    sess.current_fetch = Some(fk);
                    return Ok((StatusWord::InterruptedExecution, ccmd));
                }

                drop(guard);
                return self.finish_psbt_signing();
            }
            SessionPhase::Yielding => unreachable!(),
        }
    }

    fn finish_psbt_signing(&self) -> Result<(StatusWord, Vec<u8>), String> {
        let mut guard = self
            .session
            .lock()
            .map_err(|_| "software ledger session lock poisoned".to_string())?;
        let Some(sess) = guard.as_mut() else {
            return Ok((StatusWord::BadState, Vec::new()));
        };

        let mut global = V2Map::default();
        for (k, v) in sess.global_keys.drain(..).zip(sess.global_vals.drain(..)) {
            if !k.is_empty() {
                global.insert(k[0], &k[1..], v);
            }
        }
        let v2 = PsbtV2 {
            global,
            inputs: std::mem::take(&mut sess.input_maps),
            outputs: std::mem::take(&mut sess.output_maps),
        };
        let mut btc_psbt = v2.to_bitcoin_psbt().map_err(|e| e.to_string())?;

        // Verify every input derivation path belonging to this device matches the
        // registered `wallet_id` policy keys before signing.
        let secp = Secp256k1::new();
        let master_fpr = self.master_xprv.fingerprint(&secp);
        let mut allowed_prefixes: Vec<DerivationPath> = Vec::new();
        for wpk in &sess.sign_policy_keys {
            if let Some((fpr, acct_path)) = &wpk.source {
                if *fpr == master_fpr {
                    let derived_child = self
                        .master_xprv
                        .derive_priv(&secp, acct_path)
                        .map_err(|e| e.to_string())?;
                    if Xpub::from_priv(&secp, &derived_child) == wpk.inner {
                        allowed_prefixes.push(acct_path.clone());
                    }
                }
            }
        }
        for inp in &btc_psbt.inputs {
            for (fpr, path) in inp.bip32_derivation.values() {
                if *fpr == master_fpr
                    && !allowed_prefixes
                        .iter()
                        .any(|pref| path_matches_policy_prefix(path, pref))
                {
                    *guard = None;
                    return Ok((StatusWord::IncorrectData, Vec::new()));
                }
            }
            for (_, (fpr, path)) in inp.tap_key_origins.values() {
                if *fpr == master_fpr
                    && !allowed_prefixes
                        .iter()
                        .any(|pref| path_matches_policy_prefix(path, pref))
                {
                    *guard = None;
                    return Ok((StatusWord::IncorrectData, Vec::new()));
                }
            }
        }

        sign_psbt_with_xpriv(&mut btc_psbt, &self.master_xprv)?;

        let mut yields = VecDeque::new();
        for (idx, inp) in btc_psbt.inputs.iter().enumerate() {
            for (pk, sig) in &inp.partial_sigs {
                let pk_bytes = pk.to_bytes();
                let mut payload = encode_varint(idx as u64);
                payload.push(pk_bytes.len() as u8);
                payload.extend_from_slice(&pk_bytes);
                payload.extend_from_slice(&sig.to_vec());
                yields.push_back(payload);
            }
            if let Some(sig) = inp.tap_key_sig {
                let spk = inp
                    .witness_utxo
                    .as_ref()
                    .map(|u| &u.script_pubkey)
                    .ok_or("missing witness_utxo for taproot key sig")?;
                if !spk.is_p2tr() || spk.as_bytes().len() != 34 {
                    return Err("invalid Taproot scriptPubKey for taproot key sig".into());
                }
                let xpk_bytes = &spk.as_bytes()[2..34];
                let mut payload = encode_varint(idx as u64);
                payload.push(32u8);
                payload.extend_from_slice(xpk_bytes);
                payload.extend_from_slice(&sig.to_vec());
                yields.push_back(payload);
            }
            for ((xpk, leaf), sig) in &inp.tap_script_sigs {
                let mut payload = encode_varint(idx as u64);
                payload.push(64u8);
                payload.extend_from_slice(&xpk.serialize());
                payload.extend_from_slice(leaf.as_ref());
                payload.extend_from_slice(&sig.to_vec());
                yields.push_back(payload);
            }
        }

        if let Some(first) = yields.pop_front() {
            sess.phase = SessionPhase::Yielding;
            sess.yield_queue = yields;
            let mut ccmd = Vec::with_capacity(1 + first.len());
            ccmd.push(ClientCommandCode::Yield as u8);
            ccmd.extend_from_slice(&first);
            Ok((StatusWord::InterruptedExecution, ccmd))
        } else {
            *guard = None;
            Ok((StatusWord::OK, Vec::new()))
        }
    }
}

fn path_matches_policy_prefix(path: &DerivationPath, prefix: &DerivationPath) -> bool {
    let p_steps = path.as_ref();
    let pref_steps = prefix.as_ref();
    if p_steps.len() != pref_steps.len() + 2 {
        return false;
    }
    if &p_steps[..pref_steps.len()] != pref_steps {
        return false;
    }
    matches!(p_steps[pref_steps.len()], ChildNumber::Normal { index } if index <= 1)
        && matches!(p_steps[pref_steps.len() + 1], ChildNumber::Normal { .. })
}

fn parse_map_commitment(mut data: &[u8]) -> Result<(usize, [u8; 32], [u8; 32]), String> {
    let n = decode_varint(&mut data)? as usize;
    if data.len() != 64 {
        return Err("invalid map commitment length".into());
    }
    let mut kroot = [0u8; 32];
    let mut vroot = [0u8; 32];
    kroot.copy_from_slice(&data[..32]);
    vroot.copy_from_slice(&data[32..64]);
    Ok((n, kroot, vroot))
}

impl SyncTransport for SoftwareLedgerDevice {
    type Error = String;
    fn exchange(&self, command: &APDUCommand) -> Result<(StatusWord, Vec<u8>), Self::Error> {
        self.handle_exchange(command)
    }
}

#[async_trait]
impl AsyncTransport for SoftwareLedgerDevice {
    type Error = String;
    async fn exchange(&self, command: &APDUCommand) -> Result<(StatusWord, Vec<u8>), Self::Error> {
        self.handle_exchange(command)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_device() -> SoftwareLedgerDevice {
        let master = Xpriv::new_master(BtcNetwork::Testnet, &[0x77u8; 32]).unwrap();
        SoftwareLedgerDevice::from_xprv(master)
    }

    #[test]
    fn verify_merkle_proof_accepts_valid_and_rejects_forged() {
        // 3 leaves: L0, L1, L2 -> Node(Node(L0, L1), L2)
        let l0 = sha256::Hash::hash(b"\x00leaf0").to_byte_array();
        let l1 = sha256::Hash::hash(b"\x00leaf1").to_byte_array();
        let l2 = sha256::Hash::hash(b"\x00leaf2").to_byte_array();

        let hash_node = |a: &[u8; 32], b: &[u8; 32]| -> [u8; 32] {
            let mut e = sha256::Hash::engine();
            e.input(&[0x01]);
            e.input(a);
            e.input(b);
            sha256::Hash::from_engine(e).to_byte_array()
        };
        let left = hash_node(&l0, &l1);
        let root = hash_node(&left, &l2);

        assert!(verify_merkle_proof(&root, 3, 0, &l0, &[l1, l2]));
        assert!(verify_merkle_proof(&root, 3, 1, &l1, &[l0, l2]));
        assert!(verify_merkle_proof(&root, 3, 2, &l2, &[left]));

        // Forged leaf or wrong index or wrong proof must fail
        assert!(!verify_merkle_proof(&root, 3, 0, &l1, &[l1, l2]));
        assert!(!verify_merkle_proof(&root, 3, 1, &l0, &[l1, l2]));
        assert!(!verify_merkle_proof(&root, 3, 3, &l0, &[l1, l2]));
        assert!(!verify_merkle_proof(&root, 0, 0, &l0, &[]));
    }

    #[test]
    fn software_ledger_rejects_mismatched_preimage_and_oversized_preimage() {
        let dev = test_device();
        let expected_preimage = b"hello-policy";
        let wallet_id = sha256::Hash::hash(expected_preimage).to_byte_array();

        // Start GetWalletAddress session (requests preimage of wallet_id)
        let mut init_data = vec![0u8];
        init_data.extend_from_slice(&wallet_id);
        init_data.extend_from_slice(&[0u8; 32]); // zero hmac
        init_data.push(0u8); // change = false
        init_data.extend_from_slice(&0u32.to_be_bytes());
        let cmd = APDUCommand {
            cla: Cla::Bitcoin as u8,
            ins: BitcoinCommandCode::GetWalletAddress as u8,
            p1: 0,
            p2: 0,
            data: init_data.clone(),
        };
        let (sw, _) = dev.handle_exchange(&cmd).unwrap();
        assert_eq!(sw, StatusWord::InterruptedExecution);

        // Respond with wrong preimage bytes (sha256 mismatch)
        let wrong = b"wrong-policy";
        let mut resp = encode_varint(wrong.len() as u64);
        resp.push(wrong.len() as u8);
        resp.extend_from_slice(wrong);
        let cont = APDUCommand {
            cla: Cla::Framework as u8,
            ins: FrameworkCommandCode::ContinueInterrupted as u8,
            p1: 0,
            p2: 0,
            data: resp,
        };
        let (sw2, _) = dev.handle_exchange(&cont).unwrap();
        assert_eq!(sw2, StatusWord::IncorrectData);

        // Restart session and send an oversized preimage length (> 1 MiB)
        let (sw3, _) = dev.handle_exchange(&cmd).unwrap();
        assert_eq!(sw3, StatusWord::InterruptedExecution);
        let mut huge_resp = encode_varint((MAX_PREIMAGE_BYTES + 1) as u64);
        huge_resp.push(1);
        huge_resp.push(0xaa);
        let cont_huge = APDUCommand {
            cla: Cla::Framework as u8,
            ins: FrameworkCommandCode::ContinueInterrupted as u8,
            p1: 0,
            p2: 0,
            data: huge_resp,
        };
        let (sw4, _) = dev.handle_exchange(&cont_huge).unwrap();
        assert_eq!(sw4, StatusWord::IncorrectData);
    }

    #[test]
    fn software_ledger_rejects_v2_policy_with_zero_keys() {
        let dev = test_device();
        // Construct a serialized V2 WalletPolicy with n_keys = 0
        let mut policy_bytes = Vec::new();
        policy_bytes.push(2u8); // version = 2
        policy_bytes.push(4u8); // name len = 4
        policy_bytes.extend_from_slice(b"test");
        policy_bytes.extend(encode_varint(10)); // desc_len
        policy_bytes.extend_from_slice(&[0x11u8; 32]); // desc_hash
        policy_bytes.extend(encode_varint(0)); // n_keys = 0
        policy_bytes.extend_from_slice(&[0x22u8; 32]); // keys_root

        let wallet_id = sha256::Hash::hash(&policy_bytes).to_byte_array();
        let mut init_data = vec![0u8];
        init_data.extend_from_slice(&wallet_id);
        init_data.extend_from_slice(&[0u8; 32]);
        init_data.push(0u8);
        init_data.extend_from_slice(&0u32.to_be_bytes());
        let cmd = APDUCommand {
            cla: Cla::Bitcoin as u8,
            ins: BitcoinCommandCode::GetWalletAddress as u8,
            p1: 0,
            p2: 0,
            data: init_data,
        };
        let (sw, _) = dev.handle_exchange(&cmd).unwrap();
        assert_eq!(sw, StatusWord::InterruptedExecution);

        let mut resp = encode_varint(policy_bytes.len() as u64);
        resp.push(policy_bytes.len() as u8);
        resp.extend_from_slice(&policy_bytes);
        let cont = APDUCommand {
            cla: Cla::Framework as u8,
            ins: FrameworkCommandCode::ContinueInterrupted as u8,
            p1: 0,
            p2: 0,
            data: resp,
        };
        assert!(dev.handle_exchange(&cont).is_err());
    }

    #[test]
    fn software_ledger_enforces_policy_path_match_on_sign_psbt() {
        use bitcoin::{absolute::LockTime, Amount, OutPoint, PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
        use bitcoin::psbt::Psbt as BitcoinPsbt;
        use ledger_bitcoin_client::client::BitcoinClient;

        let master = Xpriv::new_master(BtcNetwork::Testnet, &[0x88u8; 32]).unwrap();
        let secp = Secp256k1::new();
        let fpr = master.fingerprint(&secp);
        let acct0_path = DerivationPath::from_str("m/84'/1'/0'").unwrap();
        let acct0_xpub = Xpub::from_priv(&secp, &master.derive_priv(&secp, &acct0_path).unwrap());
        let wpk0 = WalletPubKey::from_str(&format!("[{fpr}/84'/1'/0']{acct0_xpub}")).unwrap();
        let policy = WalletPolicy::new(
            "acct0".to_string(),
            PolicyVersion::V2,
            "wpkh(@0/**)".to_string(),
            vec![wpk0],
        );

        let client = BitcoinClient::new(SoftwareLedgerDevice::from_xprv(master));
        let (_wid, hmac) = client.register_wallet(&policy).unwrap();

        // Build a PSBT whose input derivation path belongs to a DIFFERENT account (m/84'/1'/99'/0/0)
        let foreign_path = DerivationPath::from_str("m/84'/1'/99'/0/0").unwrap();
        let foreign_child = master.derive_priv(&secp, &foreign_path).unwrap();
        let foreign_pk = PublicKey::new(foreign_child.private_key.public_key(&secp));
        let foreign_spk = ScriptBuf::new_p2wpkh(&foreign_pk.wpubkey_hash().unwrap());
        let unsigned = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([0x12; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: foreign_spk.clone(),
            }],
        };
        let mut psbt = BitcoinPsbt::from_unsigned_tx(unsigned).unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: foreign_spk,
        });
        psbt.inputs[0]
            .bip32_derivation
            .insert(foreign_pk.inner, (fpr, foreign_path));

        // Signing with acct0 policy must reject the mismatched account 99' input path
        assert!(client.sign_psbt(&psbt, &policy, Some(&hmac)).is_err());
    }
}
