use super::*;
use bitcoin::{bip32::DerivationPath, secp256k1::Secp256k1, PrivateKey};
use miniscript::{Descriptor, DescriptorPublicKey, ForEachKey};
use std::str::FromStr;
use the_coin::{
    ledger::{client::wallet::WalletPubKey, networks::to_bitcoin_network},
    standalone_wallet::{AccountScheme, KeystoreKind, StandaloneVault},
};

pub(super) fn secret(v: &Value) -> Result<StandaloneVault> {
    let phrase = string(v, "phrase")?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if !matches!(phrase.split_whitespace().count(), 12 | 15 | 18 | 21 | 24) {
        return Err("Enter a 12-, 15-, 18-, 21-, or 24-word BIP39 phrase".into());
    }
    let mut vault = StandaloneVault::default();
    vault.master_mnemonic = Some(phrase);
    Ok(vault)
}

fn key(v: &Value, net: Network) -> Result<PrivateKey> {
    let k = PrivateKey::from_wif(string(v, "wif")?).map_err(|_| "Invalid WIF")?;
    if k.network != to_bitcoin_network(net).into() {
        return Err("WIF belongs to another network".into());
    }
    Ok(k)
}

pub(super) fn make(v: &Value) -> Result<Value> {
    let net: Network = arg(v, "network")?;
    let scheme = AccountScheme::parse(string(v, "scheme")?)?;
    let name = "COIN Wallet";
    let mut vault = StandaloneVault::default();
    let a = match string(v, "kind")? {
        "seed" => secret(v)?.create_hd_account(
            name,
            scheme,
            index(v, "index")?,
            string(v, "passphrase")?,
            net,
        )?,
        "watch" | "ledger" => {
            let expr = string(v, "xpub")?;
            let k = WalletPubKey::from_str(expr).map_err(|_| "Invalid account xpub or origin")?;
            if k.inner.network != to_bitcoin_network(net).into()
                || k.inner.depth != 3
                || !k.inner.child_number.is_hardened()
            {
                return Err("Expected an account-level xpub for this network".into());
            }
            let mut a = vault.import_watch_only_xpub(name, expr, scheme, net)?;
            if string(v, "kind")? == "ledger" {
                a.keystore = KeystoreKind::LedgerHardware;
            }
            a
        }
        "policy" => {
            let mut keys: Vec<String> = arg(v, "keys")?;
            for k in &keys {
                if WalletPubKey::from_str(k)
                    .map_err(|_| "Invalid policy key")?
                    .inner
                    .network
                    != to_bitcoin_network(net).into()
                {
                    return Err("Policy key network mismatch".into());
                }
            }
            let template = string(v, "template")?;
            // Accept public descriptors only. Parsing also verifies a supplied BIP380 checksum.
            let mut full = template.to_owned();
            for (i, k) in keys.iter().enumerate().rev() {
                full = full.replace(&format!("@{i}"), k);
            }
            let descriptor =
                Descriptor::<DescriptorPublicKey>::from_str(&full.replace("/**", "/<0;1>/*"))
                    .map_err(|_| "Invalid public descriptor or checksum")?;
            let mut policy = template.split('#').next().unwrap().to_string();
            if keys.is_empty() {
                // Preserve origins in the PSBT when importing a complete multipath descriptor.
                let canonical = descriptor.to_string();
                policy = canonical.split('#').next().unwrap().to_owned();
                let mut valid = true;
                descriptor.for_each_key(|k| {
                    let value = k.to_string();
                    match k {
                        DescriptorPublicKey::Single(_) => {}
                        DescriptorPublicKey::MultiXPub(x)
                            if x.xkey.network == to_bitcoin_network(net).into()
                                && value.ends_with("/<0;1>/*") =>
                        {
                            let key = value.trim_end_matches("/<0;1>/*");
                            if !keys.iter().any(|k| k == key) {
                                policy = policy.replace(&value, &format!("@{}/**", keys.len()));
                                keys.push(key.to_owned());
                            }
                        }
                        _ => valid = false,
                    }
                    true
                });
                if !valid {
                    return Err(
                        "Use a public account descriptor for this network with /<0;1>/* branches"
                            .into(),
                    );
                }
            }
            vault.import_policy_account(name, &policy, keys, KeystoreKind::WatchOnly, None, net)?
        }
        "wif" => {
            let k = key(v, net)?;
            if !k.compressed && scheme != AccountScheme::LegacyBip44 {
                return Err("Uncompressed WIF requires Legacy".into());
            }
            let pk = k.public_key(&Secp256k1::new());
            let template = match scheme {
                AccountScheme::LegacyBip44 => format!("pkh({pk})"),
                AccountScheme::NestedSegwitBip49 => format!("sh(wpkh({pk}))"),
                AccountScheme::NativeSegwitBip84 => format!("wpkh({pk})"),
                AccountScheme::TaprootBip86 => format!("tr({pk})"),
                _ => return Err("Unsupported WIF scheme".into()),
            };
            vault.import_policy_account(
                name,
                &template,
                vec![],
                KeystoreKind::WatchOnly,
                None,
                net,
            )?
        }
        _ => return Err("Unknown account type".into()),
    };
    Ok(json!(a))
}

pub(super) fn wif(v: &Value) -> Result<Value> {
    let a = account(v)?;
    if v["wif"].is_string() {
        return Ok(json!(key(v, a.network)?.to_wif()));
    }
    let path = a
        .derive_address(arg(v, "change")?, index(v, "index")?)?
        .full_path
        .ok_or("Account has no private key origin")?;
    let master = secret(v)?.master_xpriv(string(v, "passphrase")?, a.network)?;
    let derived = master
        .derive_priv(
            &Secp256k1::new(),
            &DerivationPath::from_str(&path).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
    Ok(json!(derived.to_priv().to_wif()))
}
