// SPDX-License-Identifier: Apache-2.0

use sha2::{Digest, Sha256};

/// Stable 80-bit DNS naming digest over NUL-separated name components.
/// Callers supply components without embedded NULs.
pub fn dns_name_hash(components: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for (index, component) in components.iter().enumerate() {
        if index != 0 {
            hasher.update([0]);
        }
        hasher.update(component.as_bytes());
    }
    let digest = hasher.finalize();
    base32_lower_no_padding(&digest[..10])
}

fn base32_lower_no_padding(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut output = String::with_capacity(16);
    let mut accumulator = 0_u32;
    let mut bits = 0_u8;
    for byte in bytes {
        accumulator = (accumulator << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            output.push(char::from(
                ALPHABET[((accumulator >> bits) & 0x1f) as usize],
            ));
        }
    }
    if bits > 0 {
        output.push(char::from(
            ALPHABET[((accumulator << (5 - bits)) & 0x1f) as usize],
        ));
    }
    output
}
