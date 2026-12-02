//! SHA-256 helpers used to fingerprint artifacts.
//!
//! Evidence is only useful if it can be proven unchanged later, so every
//! captured output file gets a content hash when it is recorded.

use std::fmt::Write as _;
use std::path::Path;

/// Returns the lowercase hexadecimal SHA-256 of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        // Writing into a String cannot fail.
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// Hashes a file, returning `(hex digest, size in bytes)`.
pub fn sha256_file(path: &Path) -> std::io::Result<(String, u64)> {
    let bytes = std::fs::read(path)?;
    let size = bytes.len() as u64;
    Ok((sha256_hex(&bytes), size))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_fips_180_4_vector_for_abc() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hashes_a_file_on_disk() {
        let path = std::env::temp_dir().join(crate::model::new_id("aegis-hash-test"));
        std::fs::write(&path, b"abc").expect("write");
        let (digest, size) = sha256_file(&path).expect("hash");
        assert_eq!(size, 3);
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        std::fs::remove_file(&path).expect("cleanup");
    }
}
