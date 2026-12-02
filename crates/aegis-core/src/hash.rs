//! SHA-256 helpers used to fingerprint artifacts.
//!
//! Evidence is only useful if it can be proven unchanged later, so every
//! captured output file gets a content hash when it is recorded. Files are
//! hashed as a stream: a multi-gigabyte capture must not be loaded into memory
//! just to be fingerprinted.

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::Path;

/// Read size used while streaming a file through the hasher.
const HASH_BUFFER_BYTES: usize = 64 * 1024;

/// Returns the lowercase hexadecimal SHA-256 of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    to_hex(&Sha256::digest(bytes))
}

/// Hashes a file, returning `(hex digest, size in bytes)`.
pub fn sha256_file(path: &Path) -> std::io::Result<(String, u64)> {
    use sha2::{Digest, Sha256};

    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_BUFFER_BYTES];
    let mut size = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size += read as u64;
    }
    Ok((to_hex(&hasher.finalize()), size))
}

fn to_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing into a String cannot fail.
        let _ = write!(output, "{byte:02x}");
    }
    output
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

    #[test]
    fn streams_files_larger_than_one_read_buffer() {
        let path = std::env::temp_dir().join(crate::model::new_id("aegis-hash-large"));
        let bytes = vec![b'x'; HASH_BUFFER_BYTES * 3 + 17];
        std::fs::write(&path, &bytes).expect("write");
        let (digest, size) = sha256_file(&path).expect("hash");
        std::fs::remove_file(&path).expect("cleanup");
        assert_eq!(size, bytes.len() as u64);
        assert_eq!(digest, sha256_hex(&bytes));
    }
}
