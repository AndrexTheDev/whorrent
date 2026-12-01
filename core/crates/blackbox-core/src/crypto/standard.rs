//! Standards-compliant primitives for a future, versioned migration.
//!
//! These helpers are **not** used by the current protocol or store. They
//! must not replace legacy derivation in place: existing peers and stored
//! data depend on its different output. A migration still needs authenticated
//! version selection, compatibility handling and crash-safe persistence.

use hmac::{Hmac, Mac};
use sha3::Sha3_512;

use crate::error::{Error, Result};

/// Maximum output size of HKDF-SHA3-512, as specified by RFC 5869.
pub const MAX_HKDF_OUTPUT: usize = 255 * super::HASH512_LEN;

/// Compute standard HMAC-SHA3-512 for a key of any length.
///
/// This is distinct from the existing legacy `crypto::hmac_sha3_512`.
pub fn hmac_sha3_512(key: &[u8], message: &[u8]) -> [u8; super::HASH512_LEN] {
    // HMAC accepts keys of any size, including an empty key.
    let mut mac = <Hmac<Sha3_512> as Mac>::new_from_slice(key)
        .expect("HMAC accepts keys of any size");
    mac.update(message);
    let bytes = mac.finalize().into_bytes();
    let mut result = [0u8; super::HASH512_LEN];
    result.copy_from_slice(&bytes);
    result
}

/// Compute RFC 5869 HKDF using standard HMAC-SHA3-512.
///
/// `None` selects RFC 5869's default zero salt. `output` is owned by the
/// caller, who is responsible for wiping it when appropriate. Lengths above
/// [`MAX_HKDF_OUTPUT`] are rejected before `output` is modified.
pub fn hkdf_sha3_512(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    output: &mut [u8],
) -> Result<()> {
    if output.len() > MAX_HKDF_OUTPUT {
        return Err(Error::InvalidArgument(format!(
            "HKDF output is limited to {MAX_HKDF_OUTPUT} bytes"
        )));
    }
    let hkdf = hkdf::Hkdf::<Sha3_512>::new(salt, ikm);
    hkdf.expand(info, output)
        .map_err(|_| Error::Invariant("HKDF rejected a bounded output length".into()))
}
