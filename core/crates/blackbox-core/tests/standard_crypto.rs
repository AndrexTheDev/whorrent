//! Standard primitive vectors for a future, versioned migration.
//!
//! These helpers are not wired into the current protocol or store.

use blackbox_core::crypto::standard::{hkdf_sha3_512, hmac_sha3_512, MAX_HKDF_OUTPUT};

#[test]
fn hmac_sha3_512_matches_published_and_long_key_vectors() {
    // Project Wycheproof HMACSHA3-512, test case 1 (empty message).
    // https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/hmac_sha3_512_test.json
    let key = hex::decode(concat!(
        "5365244bb43f23f18dfc86c09d62db4741138bec1fbddc282d295e0a098eb5c3",
        "e37bd6f4cc16d5ce7d77b1d474a1eb4db313cc0c24e48992ac125196549df9a8",
    )).unwrap();
    assert_eq!(
        hex::encode(hmac_sha3_512(&key, b"")),
        concat!(
            "8327dc85e33898f05724b34a89dfc74f2581b228203ff148f7c86aa328e0e533",
            "0c00015d1d983ab005fbc18d3695f2dd5f304bab7a4b7c34f6d010ca0af1acf5",
        )
    );
    // A key longer than SHA3-512's 72-byte block must first be hashed.
    // This reference was independently calculated with Python's HMAC.
    assert_eq!(
        hex::encode(hmac_sha3_512(&[0xaa; 131], b"long key fixture")),
        concat!(
            "84d130a9a0b3069d6f09f091e333fdc3a686e6448dc79618e00b1a9b58619392",
            "eff78e760c4d7343d7aac514b779ad734b42c3eb04fbd19609bdfcc338325151",
        )
    );
}

#[test]
fn hkdf_sha3_512_matches_independent_openssl_vector() {
    // RFC 5869 extract/expand with SHA3-512, checked against OpenSSL 3 and
    // Python HMAC. Eighty bytes crosses the digest-block boundary.
    let mut output = [0u8; 80];
    hkdf_sha3_512(b"input key", Some(b"test salt"), b"test info", &mut output).unwrap();
    assert_eq!(
        hex::encode(output),
        concat!(
            "c01da4ed2da0e39f5b7fecaeb423fed4ae8eb0f7c53846b098d1fe4afc3fc006",
            "364f696826700855aec294efc517bf6e7e19d9833550932a908190798928af02",
            "9d7e648dfadf1c556a20c9aa2026c148",
        )
    );
}

#[test]
fn standard_and_legacy_outputs_are_not_interchangeable() {
    let key = b"key";
    let message = b"data";
    assert_ne!(hmac_sha3_512(key, message), blackbox_core::crypto::hmac_sha3_512(key, message));
    let mut standard = [0u8; 32];
    hkdf_sha3_512(key, Some(b"salt"), b"label", &mut standard).unwrap();
    let legacy = blackbox_core::crypto::hkdf_sha3_512(key, b"salt", b"label", 32);
    assert_ne!(standard.as_slice(), legacy.as_slice());
}

#[test]
fn hkdf_bounds_and_optional_salt_are_enforced() {
    let mut empty = [];
    hkdf_sha3_512(b"ikm", None, b"", &mut empty).unwrap();
    let mut default_salt = [0u8; 64];
    let mut empty_salt = [0u8; 64];
    hkdf_sha3_512(b"ikm", None, b"info", &mut default_salt).unwrap();
    hkdf_sha3_512(b"ikm", Some(b""), b"info", &mut empty_salt).unwrap();
    assert_eq!(default_salt, empty_salt);

    let mut maximum = vec![0u8; MAX_HKDF_OUTPUT];
    hkdf_sha3_512(b"ikm", None, b"info", &mut maximum).unwrap();
    assert_eq!(&maximum[..64], &default_salt);
    let mut too_long = vec![0xa5; MAX_HKDF_OUTPUT + 1];
    assert!(hkdf_sha3_512(b"ikm", None, b"info", &mut too_long).is_err());
    assert!(too_long.iter().all(|byte| *byte == 0xa5));
}
