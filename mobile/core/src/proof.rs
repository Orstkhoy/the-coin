use super::*;
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicU32, Ordering},
    Mutex, OnceLock,
};
use the_coin::{block::current_unix_timestamp, headers::HeaderChain};

const MAX_SESSIONS: usize = 4;

struct Verification {
    chain: HeaderChain,
    tip: [u8; 32],
    height: usize,
    block_height: usize,
    block_hash: [u8; 32],
    root: Option<[u8; 32]>,
    now: u64,
}

static SESSIONS: OnceLock<Mutex<HashMap<u32, Verification>>> = OnceLock::new();
static NEXT: AtomicU32 = AtomicU32::new(1);

fn sessions() -> &'static Mutex<HashMap<u32, Verification>> {
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn run(v: &Value) -> Result<Value> {
    let mut map = sessions()
        .lock()
        .map_err(|_| "Header verification unavailable")?;
    let op = string(v, "op")?;
    if op == "proofStart" {
        let height = arg(v, "tipHeight")?;
        let block_height = arg(v, "blockHeight")?;
        if block_height > height || height >= 2_000_000 {
            return Err("Header range outside mobile budget".into());
        }
        let verification = Verification {
            chain: HeaderChain::canonical(arg(v, "network")?),
            height,
            tip: hash(string(v, "tipHash")?)?,
            block_height,
            block_hash: hash(string(v, "blockHash")?)?,
            root: None,
            now: current_unix_timestamp(),
        };
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        while map.len() >= MAX_SESSIONS {
            if let Some(&oldest_id) = map.keys().min() {
                map.remove(&oldest_id);
            } else {
                break;
            }
        }
        map.insert(id, verification);
        return Ok(json!(id));
    }

    let id: u32 = arg(v, "session")?;
    if op == "proofCancel" {
        map.remove(&id)
            .ok_or("Header verification session expired")?;
        return Ok(Value::Null);
    }
    if op == "proofPage" {
        let s = map
            .get_mut(&id)
            .ok_or("Header verification session expired")?;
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

    if op != "proof" {
        return Err("Unknown proof operation".into());
    }

    // Validate proof payload schema before removing the session so malformed calls do not destroy it.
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
    let txid = hash(string(v, "txid")?)?;
    let merkle_root = hash(string(p, "merkle_root")?)?;

    let s = map
        .remove(&id)
        .ok_or("Header verification session expired")?;
    let proof = MerkleProof {
        txid,
        block_hash: s.block_hash,
        merkle_root,
        steps,
    };
    Ok(json!(
        s.chain.count() == s.height + 1
            && s.chain.tip == s.tip
            && s.root == Some(proof.merkle_root)
            && verify_merkle_proof(&proof)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use the_coin::{
        blockchain::Blockchain, constants::Network, crypto::AddressType, merkle::build_merkle_proof,
        wallet::Wallet,
    };

    #[test]
    fn concurrent_proof_sessions_are_isolated_and_bounded() {
        let net = Network::Regtest;
        let mut chain = Blockchain::init_canonical_genesis(net);
        let miner = Wallet::generate(None, AddressType::Segwit, net);
        chain.mine_block(&miner.address).unwrap();

        let headers = chain.headers();
        let tip_hash = headers.last().unwrap().hash_hex();
        let b0 = &chain.blocks[0];
        let b1 = &chain.blocks[1];
        let tx0 = b0.transactions[0].txid();
        let tx1 = b1.transactions[0].txid();
        let proof0 = build_merkle_proof(&[tx0], 0, b0.header.hash()).unwrap();
        let proof1 = build_merkle_proof(&[tx1], 0, b1.header.hash()).unwrap();
        let path0 = json!({"merkle_root": hex::encode(proof0.merkle_root), "steps": []});
        let path1 = json!({"merkle_root": hex::encode(proof1.merkle_root), "steps": []});

        // Start two overlapping sessions before feeding headers to either.
        let s1 = run(&json!({
            "op": "proofStart",
            "network": net,
            "tipHeight": 1,
            "tipHash": tip_hash,
            "blockHeight": 0,
            "blockHash": b0.hash_hex(),
        }))
        .unwrap();
        let s2 = run(&json!({
            "op": "proofStart",
            "network": net,
            "tipHeight": 1,
            "tipHash": tip_hash,
            "blockHeight": 1,
            "blockHash": b1.hash_hex(),
        }))
        .unwrap();
        assert_ne!(s1, s2);

        // Interleave proofPage calls across both sessions.
        let h0_hex = hex::encode(headers[0].serialize_bytes());
        let h1_hex = hex::encode(headers[1].serialize_bytes());
        assert_eq!(
            run(&json!({"op": "proofPage", "session": s1, "from": 0, "headers": [&h0_hex]})).unwrap(),
            json!(1)
        );
        assert_eq!(
            run(&json!({"op": "proofPage", "session": s2, "from": 0, "headers": [&h0_hex]})).unwrap(),
            json!(1)
        );
        assert_eq!(
            run(&json!({"op": "proofPage", "session": s1, "from": 1, "headers": [&h1_hex]})).unwrap(),
            json!(2)
        );
        assert_eq!(
            run(&json!({"op": "proofPage", "session": s2, "from": 1, "headers": [&h1_hex]})).unwrap(),
            json!(2)
        );

        // Unknown op and malformed proof schema must fail without consuming the session.
        assert!(run(&json!({"op": "bogusOp", "session": s1})).is_err());
        assert!(run(&json!({"op": "proof", "session": s1, "proof": {}})).is_err());

        // Both sessions verify independently without clobbering each other.
        assert_eq!(
            run(&json!({"op": "proof", "session": s1, "txid": hex::encode(tx0), "proof": path0})).unwrap(),
            json!(true)
        );
        assert_eq!(
            run(&json!({"op": "proof", "session": s2, "txid": hex::encode(tx1), "proof": path1})).unwrap(),
            json!(true)
        );

        // Bounded capacity: opening MAX_SESSIONS + 1 sessions evicts the oldest (lowest) ID.
        let mut ids = Vec::new();
        for _ in 0..=MAX_SESSIONS {
            let sid = run(&json!({
                "op": "proofStart",
                "network": net,
                "tipHeight": 1,
                "tipHash": tip_hash,
                "blockHeight": 0,
                "blockHash": b0.hash_hex(),
            }))
            .unwrap();
            ids.push(sid);
        }
        // Oldest session was evicted.
        assert!(run(&json!({"op": "proofCancel", "session": ids[0]})).is_err());
        // Remaining MAX_SESSIONS sessions are still active and cancellable.
        for sid in &ids[1..] {
            assert_eq!(
                run(&json!({"op": "proofCancel", "session": sid})).unwrap(),
                Value::Null
            );
        }
    }
}
