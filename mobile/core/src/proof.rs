use super::*;
use std::sync::{
    atomic::{AtomicU32, Ordering},
    Mutex,
};
use the_coin::{block::current_unix_timestamp, headers::HeaderChain};

struct Verification {
    id: u32,
    chain: HeaderChain,
    tip: [u8; 32],
    height: usize,
    block_height: usize,
    block_hash: [u8; 32],
    root: Option<[u8; 32]>,
    now: u64,
}

static SESSION: Mutex<Option<Verification>> = Mutex::new(None);
static NEXT: AtomicU32 = AtomicU32::new(1);

pub(super) fn run(v: &Value) -> Result<Value> {
    let mut slot = SESSION
        .lock()
        .map_err(|_| "Header verification unavailable")?;
    let op = string(v, "op")?;
    if op == "proofStart" {
        let height = arg(v, "tipHeight")?;
        let block_height = arg(v, "blockHeight")?;
        if block_height > height || height >= 2_000_000 {
            return Err("Header range outside mobile budget".into());
        }
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        *slot = Some(Verification {
            id,
            chain: HeaderChain::canonical(arg(v, "network")?),
            height,
            tip: hash(string(v, "tipHash")?)?,
            block_height,
            block_hash: hash(string(v, "blockHash")?)?,
            root: None,
            now: current_unix_timestamp(),
        });
        return Ok(json!(id));
    }
    let id: u32 = arg(v, "session")?;
    let s = slot
        .as_mut()
        .filter(|s| s.id == id)
        .ok_or("Header verification session expired")?;
    if op == "proofCancel" {
        *slot = None;
        return Ok(Value::Null);
    }
    if op == "proofPage" {
        let page = v["headers"].as_array().ok_or("Missing header page")?;
        let from: usize = arg(v, "from")?;
        if page.is_empty()
            || page.len() > 512
            || from != s.chain.count()
            || from + page.len() > s.height + 1
        {
            return Err("Unexpected header page".into());
        }
        for item in page {
            let mut bytes = [0; 88];
            hex::decode_to_slice(item.as_str().ok_or("Missing header hex")?, &mut bytes)
                .map_err(|_| "Invalid COIN header")?;
            let header = BlockHeader::from_bytes(&bytes);
            s.chain.push(&header, s.now).map_err(|e| e.to_string())?;
            if s.chain.count() - 1 == s.block_height && s.chain.tip == s.block_hash {
                s.root = Some(header.merkle_root);
            }
        }
        return Ok(json!(s.chain.count()));
    }

    let s = slot.take().unwrap();
    let p = &v["proof"];
    let path = p["steps"].as_array().ok_or("Missing Merkle path")?;
    if path.len() > 64 {
        return Err("Merkle path too long".into());
    }
    let mut steps = Vec::with_capacity(path.len());
    for step in path {
        let is_left = match string(step, "side")? {
            "LEFT" => true,
            "RIGHT" => false,
            _ => return Err("Invalid proof direction".into()),
        };
        steps.push(MerkleProofStep {
            is_left,
            sibling_hash: hash(string(step, "hash")?)?,
        });
    }
    let proof = MerkleProof {
        txid: hash(string(v, "txid")?)?,
        block_hash: s.block_hash,
        merkle_root: hash(string(p, "merkle_root")?)?,
        steps,
    };
    Ok(json!(
        s.chain.count() == s.height + 1
            && s.chain.tip == s.tip
            && s.root == Some(proof.merkle_root)
            && verify_merkle_proof(&proof)
    ))
}
