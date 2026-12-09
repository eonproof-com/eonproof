//! Timestamps for documents. A payment's memo carries a file's SHA-256
//! fingerprint; once it is in a block, the chain shows that the file existed
//! by then, and the payment's signature shows which address said so. The
//! file never leaves its owner's computer: only the fingerprint is published.
//!
//! SHA-256 is used because every computer and browser can already compute
//! it, so a stamp can be checked without this software.

use aws_lc_rs::digest;
use eonproof_core::codec::{from_hex, to_hex};
use eonproof_core::tx::memo_text;
use std::io::Read;
use std::path::Path;

const PREFIX: &str = "stamp:";

/// The memo that stamps a file with this fingerprint.
pub fn memo_for(fingerprint: &[u8; 32]) -> String {
    format!("{PREFIX}{}", to_hex(fingerprint))
}

/// The fingerprint a memo stamps, if it is a stamp.
pub fn fingerprint_in(memo: &[u8]) -> Option<[u8; 32]> {
    let hex = memo_text(memo)?.strip_prefix(PREFIX)?;
    if hex.len() != 64 || hex.bytes().any(|c| c.is_ascii_uppercase()) {
        return None;
    }
    from_hex(hex).ok()?.try_into().ok()
}

/// A fingerprint written as 64 hex digits.
pub fn parse_fingerprint(hex: &str) -> Option<[u8; 32]> {
    fingerprint_in(format!("{PREFIX}{hex}").as_bytes())
}

/// The SHA-256 fingerprint of a file, read in pieces so its size does not matter.
pub fn fingerprint_of(path: &Path) -> Result<[u8; 32], String> {
    let mut file = std::fs::File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut context = digest::Context::new(&digest::SHA256);
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buffer).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        context.update(&buffer[..n]);
    }
    Ok(context.finish().as_ref().try_into().expect("SHA-256 is 32 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stamp_memo_carries_the_fingerprint_and_nothing_else_passes_for_one() {
        let dir = std::env::temp_dir().join(format!("eonproof-stamp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("abc.txt");
        std::fs::write(&path, "abc").unwrap();
        let fingerprint = fingerprint_of(&path).unwrap();
        // The well-known SHA-256 of "abc".
        assert_eq!(to_hex(&fingerprint), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let memo = memo_for(&fingerprint);
        assert!(memo.len() <= eonproof_core::tx::MAX_MEMO_BYTES);
        assert_eq!(fingerprint_in(memo.as_bytes()), Some(fingerprint));
        assert_eq!(parse_fingerprint(&memo[6..]), Some(fingerprint));
        assert_eq!(fingerprint_in(b"order 1042"), None);
        assert_eq!(fingerprint_in(memo.to_uppercase().as_bytes()), None);
        assert_eq!(fingerprint_in(&memo.as_bytes()[..60]), None);
        std::fs::remove_dir_all(&dir).ok();
    }
}
