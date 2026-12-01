//! Compatibility vectors for the existing, nonstandard keyed-hash scheme.
//!
//! These are not standard HMAC-SHA3-512 or HKDF vectors. They were generated
//! independently using SHA3-512 with the legacy 128-byte HMAC-like pads. A
//! future migration must preserve a way to interpret existing protocol and
//! store data rather than silently changing these outputs.

use blackbox_core::{crypto, storage, torrent};

#[test]
fn legacy_key_derivation_has_stable_vectors() {
    let master: [u8; 32] = std::array::from_fn(|i| i as u8);
    assert_eq!(
        hex::encode(crypto::derive_key(&master, b"fixture-label")),
        "835e247cd046d29dae2fb2734e1c656e643525e1a23d51b027e594e4b3d94420"
    );
    // Cross a digest-block boundary so that the expansion chain is covered.
    assert_eq!(
        hex::encode(crypto::hkdf_sha3_512(b"input key", b"test salt", b"test info", 80)),
        concat!(
            "83e13c0bb5023585232e95a0dc42752f80aaea13d31f5bd36fce893904c61c91",
            "07f762167a9d6ac9b3a9a404cc8a064adccb211ec924aa4828dd63e93af68d99",
            "b1862eea45e6ff2203661430d0499a73",
        )
    );
}

#[test]
fn legacy_torrent_and_store_keys_and_proofs_have_stable_vectors() {
    let secret: [u8; 20] = std::array::from_fn(|i| i as u8);
    let info_hash: [u8; 64] = std::array::from_fn(|i| i as u8);
    let index = 0x0102030405060708;
    assert_eq!(
        hex::encode(torrent::descriptor_key_from_secret(&secret)),
        "5f3fa39ab27bdcb289c683f01a755e213ccf57f8356d5f354390faf42494e2b4"
    );
    let key = storage::storage_key(&secret);
    assert_eq!(
        hex::encode(key),
        "b6ef2f58da2bfe0c6bf474dad7a3871866e5d4f94fb50175a4ce96cfb3da586d"
    );
    let proof = torrent::chunk_proof(&secret, &info_hash, index);
    assert_eq!(
        hex::encode(proof),
        "a7a6fa30375c25572b4b7c872d6fb9ebc12f0cf6ec65ea86dde8b1abfa2b880a"
    );
    assert!(torrent::verify_chunk_proof(&secret, &info_hash, index, &proof));
    assert!(!torrent::verify_chunk_proof(&secret, &info_hash, index + 1, &proof));
    // The journal keystream must also stay compatible across block boundaries.
    assert_eq!(hex::encode(storage::metadata_keystream(&key, 61, 10)), "f584aa6fc3a0fd385de1");
}
