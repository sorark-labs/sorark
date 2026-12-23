//! Deterministic diagnostic fingerprints and baseline snapshots (#37).

use serde::{Deserialize, Serialize};

/// Stable, dependency-free FNV-1a hash rendered as lowercase hex.
#[must_use]
pub fn short_hex_hash(value: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in value.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// Computes a deterministic fingerprint for a diagnostic.
#[must_use]
pub fn diagnostic_fingerprint(
    rule_id: &str,
    relative_path: &str,
    contract_item: &str,
    message: &str,
) -> String {
    let normalized = relative_path.replace('\\', "/");
    short_hex_hash(&format!(
        "{rule_id}\0{normalized}\0{contract_item}\0{message}"
    ))
}

/// Git-friendly baseline snapshot of known findings.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaselineFile {
    pub version: u32,
    pub fingerprints: Vec<String>,
}

impl BaselineFile {
    #[must_use]
    pub fn from_fingerprints(mut fingerprints: Vec<String>) -> Self {
        fingerprints.sort_unstable();
        fingerprints.dedup();
        Self {
            version: 1,
            fingerprints,
        }
    }

    #[must_use]
    pub fn contains(&self, fingerprint: &str) -> bool {
        self.fingerprints.iter().any(|f| f == fingerprint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_deterministic_and_path_separator_normalized() {
        let a = diagnostic_fingerprint("ARK-AUTH-002", "a/b.rs", "init", "late auth");
        let b = diagnostic_fingerprint("ARK-AUTH-002", "a\\b.rs", "init", "late auth");
        assert_eq!(a, b);
        assert_eq!(a.len(), 16);
    }

    #[test]
    fn baseline_deduplicates_and_detects_known_findings() {
        let baseline = BaselineFile::from_fingerprints(vec!["bb".into(), "aa".into(), "aa".into()]);
        assert_eq!(baseline.version, 1);
        assert_eq!(baseline.fingerprints, vec!["aa", "bb"]);
        assert!(baseline.contains("aa"));
        assert!(!baseline.contains("cc"));
    }
}
