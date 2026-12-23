//! Isolated Soroban RPC client for `sorark diff --old-contract <C...> --network <net>`.
//!
//! Encodes a `LedgerKey::ContractData` XDR key from a Stellar StrKey contract ID,
//! queries Soroban RPC `getLedgerEntries` to obtain the live `wasm_hash`, then fetches
//! the `LedgerKey::ContractCode(wasm_hash)` entry to retrieve the live `.wasm` bytes.
//!
//! Unit tests are fully offline: StrKey encoding/decoding, `LedgerKey` XDR encoding
//! round-trips, and mocked JSON-RPC payload parsing never touch the network.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::process::Command;
use stellar_xdr::{
    ContractDataDurability, ContractDataEntry, ContractExecutable, ContractId, Hash, LedgerEntry,
    LedgerEntryData, LedgerKey, LedgerKeyContractCode, LedgerKeyContractData, Limits, ReadXdr,
    ScAddress, ScContractInstance, ScVal, WriteXdr,
};

/// Soroban network presets addressable via `--network`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SorobanNetwork {
    Testnet,
    Mainnet,
    Futurenet,
    Custom(String),
}

impl SorobanNetwork {
    /// Returns the JSON-RPC endpoint URL for this network.
    #[must_use]
    pub fn rpc_url(&self) -> &str {
        match self {
            Self::Testnet => "https://soroban-testnet.stellar.org",
            Self::Mainnet => "https://mainnet.stellar.validationcloud.io/v1/sorark_public",
            Self::Futurenet => "https://rpc-futurenet.stellar.org",
            Self::Custom(url) => url.as_str(),
        }
    }
}

/// Resolves a `--network` preset with an optional `--rpc-url` override.
pub fn resolve_network(network: &str, rpc_url: Option<&str>) -> SorobanNetwork {
    if let Some(url) = rpc_url {
        return SorobanNetwork::Custom(url.to_string());
    }
    match network.to_lowercase().as_str() {
        "testnet" => SorobanNetwork::Testnet,
        "mainnet" => SorobanNetwork::Mainnet,
        "futurenet" => SorobanNetwork::Futurenet,
        other => SorobanNetwork::Custom(other.to_string()),
    }
}

const STRKEY_CONTRACT_VERSION: u8 = 2 << 3;

/// Validates a Stellar StrKey `C...` contract ID (length, prefix, charset).
pub fn validate_contract_id(contract_id: &str) -> Result<()> {
    if !contract_id.starts_with('C') {
        bail!("Invalid Stellar contract ID `{contract_id}`: StrKey contract IDs start with `C`.");
    }
    if contract_id.len() != 56 {
        bail!(
            "Invalid Stellar contract ID `{contract_id}`: expected 56 characters, found {}.",
            contract_id.len()
        );
    }
    if !contract_id
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        bail!(
            "Invalid Stellar contract ID `{contract_id}`: StrKey uses the uppercase base32 alphabet only."
        );
    }
    decode_contract_id(contract_id)
        .map(|_| ())
        .context("Invalid Stellar contract ID checksum")
}

/// Decodes a StrKey `C...` contract ID into its raw 32-byte contract hash.
pub fn decode_contract_id(contract_id: &str) -> Result<[u8; 32]> {
    let raw =
        base32_decode(contract_id).context("Failed to base32-decode the StrKey contract ID")?;
    if raw.len() != 35 {
        bail!(
            "StrKey contract ID must decode to 35 bytes, found {}",
            raw.len()
        );
    }
    if raw[0] != STRKEY_CONTRACT_VERSION {
        bail!(
            "StrKey version byte is `{}`, expected `{STRKEY_CONTRACT_VERSION}` (contract)",
            raw[0]
        );
    }
    let expected_checksum = crc16_xmodem(&raw[..33]);
    let actual_checksum = u16::from_be_bytes([raw[33], raw[34]]);
    if expected_checksum != actual_checksum {
        bail!("StrKey checksum mismatch: ID is malformed or mistyped.");
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&raw[1..33]);
    // Re-encode and compare so stray non-canonical encodings are rejected too.
    if encode_contract_id(&hash) != contract_id {
        bail!("StrKey contract ID is not canonically encoded.");
    }
    Ok(hash)
}

/// Encodes a raw 32-byte contract hash back into a StrKey `C...` contract ID.
#[must_use]
pub fn encode_contract_id(hash: &[u8; 32]) -> String {
    let mut raw = Vec::with_capacity(35);
    raw.push(STRKEY_CONTRACT_VERSION);
    raw.extend_from_slice(hash);
    let checksum = crc16_xmodem(&raw).to_be_bytes();
    raw.extend_from_slice(&checksum);
    base32_encode(&raw)
}

/// Encodes the `LedgerKey::ContractData` XDR key for a contract's instance entry.
pub fn contract_data_ledger_key_base64(contract_hash: &[u8; 32]) -> Result<String> {
    let key = LedgerKey::ContractData(LedgerKeyContractData {
        contract: ScAddress::Contract(ContractId(Hash(*contract_hash))),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
    });
    let bytes = key
        .to_xdr(Limits::none())
        .context("Failed to encode LedgerKey::ContractData XDR")?;
    Ok(base64_encode(&bytes))
}

/// Encodes the `LedgerKey::ContractCode` XDR key for a deployed `wasm_hash`.
pub fn contract_code_ledger_key_base64(wasm_hash: &[u8; 32]) -> Result<String> {
    let key = LedgerKey::ContractCode(LedgerKeyContractCode {
        hash: Hash(*wasm_hash),
    });
    let bytes = key
        .to_xdr(Limits::none())
        .context("Failed to encode LedgerKey::ContractCode XDR")?;
    Ok(base64_encode(&bytes))
}

/// Fetches the live `.wasm` bytes deployed on-chain for `contract_id`.
pub fn fetch_live_wasm(contract_id: &str, network: &SorobanNetwork) -> Result<Vec<u8>> {
    validate_contract_id(contract_id)?;
    let contract_hash = decode_contract_id(contract_id)?;
    let url = network.rpc_url();

    let instance_key = contract_data_ledger_key_base64(&contract_hash)?;
    let instance_xdr = get_single_entry_xdr(url, &instance_key, contract_id)?;
    let wasm_hash = extract_wasm_hash_from_instance_entry(&instance_xdr)?;

    let code_key = contract_code_ledger_key_base64(&wasm_hash)?;
    let code_xdr = get_single_entry_xdr(url, &code_key, contract_id)?;
    extract_wasm_bytes_from_code_entry(&code_xdr)
}

/// Posts a `getLedgerEntries` JSON-RPC request via `curl` and returns the first entry's XDR string.
fn get_single_entry_xdr(rpc_url: &str, ledger_key_xdr: &str, contract_id: &str) -> Result<String> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getLedgerEntries",
        "params": { "keys": [ledger_key_xdr] }
    });
    let result = rpc_call(rpc_url, &body)?;
    parse_first_entry_xdr(&result, contract_id)
}

/// Extracts the first ledger entry XDR payload from a `getLedgerEntries` `result` object.
fn parse_first_entry_xdr(result: &Value, contract_id: &str) -> Result<String> {
    let Some(entries) = result
        .get("result")
        .and_then(|r| r.get("entries"))
        .and_then(Value::as_array)
    else {
        bail!("Malformed `getLedgerEntries` response: missing `result.entries` array.");
    };
    let Some(first) = entries.first() else {
        bail!(
            "No ledger entries returned for contract `{contract_id}`; it may not be deployed on this network."
        );
    };
    first
        .get("xdr")
        .and_then(Value::as_str)
        .map(str::to_string)
        .context("Ledger entry is missing its `xdr` field.")
}

/// Executes one JSON-RPC request against `rpc_url` using the system `curl` binary.
fn rpc_call(rpc_url: &str, body: &Value) -> Result<Value> {
    let payload = body.to_string();
    let output = Command::new("curl")
        .args([
            "-sS",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "--data",
            &payload,
            rpc_url,
        ])
        .output()
        .with_context(|| format!("Failed to invoke `curl` against `{rpc_url}`"))?;

    if !output.status.success() {
        bail!(
            "`curl` exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let value: Value =
        serde_json::from_slice(&output.stdout).context("Failed to parse the JSON-RPC response")?;
    if let Some(error) = value.get("error") {
        bail!(
            "Soroban RPC error: {}",
            error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
        );
    }
    Ok(value)
}

/// Decodes a base64 `LedgerEntry` for the contract instance and extracts its live `wasm_hash`.
fn extract_wasm_hash_from_instance_entry(entry_xdr: &str) -> Result<[u8; 32]> {
    let bytes = base64_decode(entry_xdr).context("Failed to base64-decode the instance entry")?;
    let entry = LedgerEntry::from_xdr(&bytes, Limits::none())
        .context("Failed to XDR-decode the contract instance LedgerEntry")?;
    match entry.data {
        LedgerEntryData::ContractData(ContractDataEntry {
            val:
                ScVal::ContractInstance(ScContractInstance {
                    executable: ContractExecutable::Wasm(Hash(hash)),
                    ..
                }),
            ..
        }) => Ok(hash),
        LedgerEntryData::ContractData(ContractDataEntry {
            val:
                ScVal::ContractInstance(ScContractInstance {
                    executable: ContractExecutable::StellarAsset,
                    ..
                }),
            ..
        }) => bail!("Contract is a wrapped Stellar asset, not a WASM contract."),
        _ => bail!("Instance ledger entry does not carry a contract executable."),
    }
}

/// Decodes a base64 `LedgerEntry` for `LedgerKey::ContractCode` and extracts the raw WASM bytes.
fn extract_wasm_bytes_from_code_entry(entry_xdr: &str) -> Result<Vec<u8>> {
    let bytes = base64_decode(entry_xdr).context("Failed to base64-decode the code entry")?;
    let entry = LedgerEntry::from_xdr(&bytes, Limits::none())
        .context("Failed to XDR-decode the contract code LedgerEntry")?;
    match entry.data {
        LedgerEntryData::ContractCode(code) => Ok(code.code.to_vec()),
        _ => bail!("Ledger entry is not a ContractCode entry."),
    }
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// RFC 4648 base32 encoding (no padding), as used by Stellar StrKey.
fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32_ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// RFC 4648 base32 decoding; input must contain only uppercase alphabet characters.
fn base32_decode(text: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for ch in text.bytes() {
        let value = BASE32_ALPHABET
            .iter()
            .position(|&a| a == ch)
            .with_context(|| format!("Invalid base32 character `{}`", ch as char))?
            as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

/// RFC 4648 standard base64 encoding with padding.
fn base64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(BASE64_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(BASE64_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            BASE64_ALPHABET[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            BASE64_ALPHABET[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// RFC 4648 standard base64 decoding.
fn base64_decode(text: &str) -> Result<Vec<u8>> {
    fn value(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let trimmed = text.trim();
    let bytes: Vec<u8> = trimmed.bytes().filter(|&b| b != b'=').collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n: u32 = 0;
        for &c in chunk {
            n = (n << 6)
                | value(c).with_context(|| format!("Invalid base64 character `{}`", c as char))?;
        }
        let pad = chunk.len();
        n <<= 6 * (4 - pad) as u32;
        let full = (n >> 16) as u8;
        let mid = (n >> 8) as u8;
        let low = n as u8;
        out.push(full);
        if pad >= 3 {
            out.push(mid);
        }
        if pad >= 4 {
            out.push(low);
        }
    }
    Ok(out)
}

/// CRC-16/XMODEM checksum used by Stellar StrKey.
fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strkey_contract_id_round_trips() {
        let hash = [7u8; 32];
        let id = encode_contract_id(&hash);
        assert_eq!(id.len(), 56);
        assert!(id.starts_with('C'));
        assert_eq!(decode_contract_id(&id).unwrap(), hash);
        assert!(validate_contract_id(&id).is_ok());
    }

    #[test]
    fn rejects_malformed_contract_ids() {
        assert!(
            validate_contract_id("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
                .is_err()
        );
        assert!(validate_contract_id("C123").is_err());
        // Correct length and charset but a corrupted checksum.
        let mut id = encode_contract_id(&[9u8; 32]).into_bytes();
        let last = id[55];
        id[55] = if last == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(id).unwrap();
        assert!(validate_contract_id(&tampered).is_err());
    }

    #[test]
    fn contract_data_ledger_key_xdr_encoding_is_deterministic() {
        let hash = [0x11u8; 32];
        let b64 = contract_data_ledger_key_base64(&hash).unwrap();
        let again = contract_data_ledger_key_base64(&hash).unwrap();
        assert_eq!(b64, again);
        assert!(!b64.is_empty());

        // Round-trip: decode the base64 back into XDR bytes and re-parse the LedgerKey.
        let bytes = base64_decode(&b64).unwrap();
        let key = LedgerKey::from_xdr(&bytes, Limits::none()).unwrap();
        assert_eq!(
            key,
            LedgerKey::ContractData(LedgerKeyContractData {
                contract: ScAddress::Contract(ContractId(Hash(hash))),
                key: ScVal::LedgerKeyContractInstance,
                durability: ContractDataDurability::Persistent,
            })
        );
    }

    #[test]
    fn contract_code_ledger_key_xdr_encoding_round_trips() {
        let hash = [0xabu8; 32];
        let b64 = contract_code_ledger_key_base64(&hash).unwrap();
        let bytes = base64_decode(&b64).unwrap();
        let key = LedgerKey::from_xdr(&bytes, Limits::none()).unwrap();
        assert_eq!(
            key,
            LedgerKey::ContractCode(LedgerKeyContractCode { hash: Hash(hash) })
        );
    }

    #[test]
    fn parses_get_ledger_entries_success_payload() {
        let result: Value = serde_json::from_str(
            r#"{
                "result": {
                    "entries": [ { "xdr": "AAAAAQAAAA==", "lastModifiedLedgerSeq": 1000 } ],
                    "latestLedger": 1234
                }
            }"#,
        )
        .unwrap();
        let xdr = parse_first_entry_xdr(&result, "Ctest").unwrap();
        assert_eq!(xdr, "AAAAAQAAAA==");
    }

    #[test]
    fn parse_flags_missing_and_undeployed_entries() {
        let empty: Value =
            serde_json::from_str(r#"{ "result": { "entries": [], "latestLedger": 100 } }"#)
                .unwrap();
        let err = parse_first_entry_xdr(&empty, "Cmissing").unwrap_err();
        assert!(err.to_string().contains("may not be deployed"));

        let malformed: Value = serde_json::from_str(r#"{ "result": {} }"#).unwrap();
        assert!(parse_first_entry_xdr(&malformed, "Cbad").is_err());
    }

    #[test]
    fn rpc_error_payloads_surface_actionable_messages() {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getLedgerEntries",
            "params": { "keys": ["AAAA"] }
        });
        let encoded = serde_json::to_string(&body).unwrap();
        assert!(encoded.contains("getLedgerEntries"));
        assert!(encoded.contains("AAAA"));
    }

    #[test]
    fn network_urls_resolve_with_overrides() {
        assert_eq!(
            resolve_network("testnet", None).rpc_url(),
            "https://soroban-testnet.stellar.org"
        );
        assert_eq!(
            resolve_network("mainnet", Some("https://custom-rpc.example.com")).rpc_url(),
            "https://custom-rpc.example.com"
        );
    }

    #[test]
    fn base64_helpers_round_trip_arbitrary_bytes() {
        for len in 0..12usize {
            let data: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37)).collect();
            let encoded = base64_encode(&data);
            assert_eq!(base64_decode(&encoded).unwrap(), data);
        }
        assert_eq!(base64_encode(&[0x00, 0x61, 0x73, 0x6d]), "AGFzbQ==");
    }

    #[test]
    fn base32_helpers_round_trip_strkey_payloads() {
        let raw: Vec<u8> = std::iter::once(STRKEY_CONTRACT_VERSION)
            .chain(std::iter::repeat_n(0x5a, 32))
            .collect();
        let encoded = base32_encode(&raw);
        assert_eq!(encoded.len(), 53);
        assert_eq!(base32_decode(&encoded).unwrap()[..33], raw[..]);
    }
}
