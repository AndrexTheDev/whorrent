//! Cryptographic primitives used by every BlackBox layer.
//!
//! The core uses `sha3`, `chacha20poly1305` and `x25519-dalek` for hashing,
//! encryption and key agreement. However, the existing keyed-hash and
//! key-derivation code is a custom legacy construction, not standard
//! HMAC-SHA3-512 or HKDF-HMAC-SHA3-512. Its security has not been
//! independently reviewed; see [`hmac_sha3_512`] and [`hkdf_sha3_512`].

use std::fmt;

use chacha20poly1305::aead::{Aead as AeadTrait, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha3::{Digest, Sha3_256, Sha3_512};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

/// Standard primitives prepared for a future versioned migration. They are
/// not used by the current protocol or store.
pub mod standard;

/// Length of a SHA3-256 digest in bytes.
pub const HASH256_LEN: usize = 32;
/// Length of a SHA3-512 digest in bytes.
pub const HASH512_LEN: usize = 64;
/// Length of an X25519 secret key in bytes.
pub const KEY_LEN: usize = 32;
/// Length of a ChaCha20-Poly1305 nonce in bytes.
pub const NONCE_LEN: usize = 12;
/// Length of a ChaCha20-Poly1305 authentication tag in bytes.
pub const TAG_LEN: usize = 16;

/// Serde support for the 64 byte digests of the content model.
///
/// `serde` implements `Serialize` and `Deserialize` for arrays of up to 32
/// elements only, a SHA3-512 digest is 64 bytes long.  The digest travels as
/// a list of bytes, exactly like the shorter digests did.
pub mod digest {
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// Serialise a digest.
    pub fn serialize<S: Serializer>(
        value: &[u8; 64],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let slice: &[u8] = value;
        slice.serialize(serializer)
    }

    /// Deserialise a digest.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u8; 64], D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        if bytes.len() != 64 {
            return Err(D::Error::custom("a SHA3-512 digest has exactly 64 bytes"));
        }
        let mut out = [0u8; 64];
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

/// SHA3-512 digest.
pub fn sha3_512(data: &[u8]) -> [u8; HASH512_LEN] {
    let mut hasher = Sha3_512::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut result = [0u8; HASH512_LEN];
    result.copy_from_slice(&out);
    result
}

/// SHA3-256 digest.
pub fn sha3_256(data: &[u8]) -> [u8; HASH256_LEN] {
    let mut hasher = Sha3_256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut result = [0u8; HASH256_LEN];
    result.copy_from_slice(&out);
    result
}

/// Legacy SHA3-512 keyed hash used by the existing protocol and store.
///
/// Despite the historical name, this is **not standard HMAC-SHA3-512**:
/// it uses 128-byte pads rather than SHA3-512's 72-byte block size. Changing
/// it in place would make existing keys and persisted data incompatible; a
/// replacement needs protocol and storage versioning and migration.
pub fn hmac_sha3_512(key: &[u8], data: &[u8]) -> [u8; HASH512_LEN] {
    const BLOCK: usize = 128;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = sha3_512(key);
        key_block[..HASH512_LEN].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    // The padded key and the two prepared blocks are key material: they are
    // wiped as soon as the digests that they feed exist.  For a caller that
    // hashes with a secret - every keystream block of a content, every
    // derived key - this is the copy that would otherwise outlive the call.
    // The state of the digest inside the hash crate is outside of this
    // reach, like every temporary of a dependency.
    let mut inner = Sha3_512::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();
    let mut outer = Sha3_512::new();
    outer.update(opad);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut result = [0u8; HASH512_LEN];
    result.copy_from_slice(&out);
    wipe_material(&mut key_block);
    wipe_material(&mut ipad);
    wipe_material(&mut opad);
    result
}

/// Legacy HKDF-like expansion using the nonstandard keyed hash above.
///
/// This is not interoperable HKDF-HMAC-SHA3-512. The counter also wraps
/// beyond 255 blocks; callers must not rely on RFC 5869 compliance.
pub fn hkdf_sha3_512(ikm: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    // The pseudo random key is the key of every block that follows: it is
    // wiped once the last block is derived, together with the blocks that
    // build the message of the next block.  Only the requested bytes are
    // returned to the caller.
    let mut prk = hmac_sha3_512(salt, ikm);
    let mut out = Zeroizing::new(Vec::with_capacity(out_len));
    let mut previous = Zeroizing::new(Vec::new());
    let mut counter: u8 = 1;
    while out.len() < out_len {
        let mut msg = Zeroizing::new(Vec::with_capacity(previous.len() + info.len() + 1));
        msg.extend_from_slice(&previous);
        msg.extend_from_slice(info);
        msg.push(counter);
        let mut block = hmac_sha3_512(&prk, &msg);
        out.extend_from_slice(&block);
        previous.clear();
        previous.extend_from_slice(&block);
        wipe_material(&mut block);
        counter = counter.wrapping_add(1);
    }
    wipe_material(&mut prk);
    out.truncate(out_len);
    std::mem::take(&mut *out)
}

/// Derive a 32 byte symmetric key from a master secret and a context label.
pub fn derive_key(ikm: &[u8], label: &[u8]) -> [u8; KEY_LEN] {
    let bytes = hkdf_sha3_512(ikm, b"blackbox-hkdf-v1", label, KEY_LEN);
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&bytes);
    key
}

/// Constant time equality for secrets and tags.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Read operating system entropy.
///
/// `/dev/urandom` is used directly which keeps the crate free of a
/// `getrandom` dependency and therefore compiles unchanged for
/// `wasm32-unknown-unknown` (used by the browser based QA console).
pub fn os_entropy(n: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    #[cfg(target_arch = "wasm32")]
    {
        // The browser has no file system, the Web Crypto API is the only
        // source of entropy.
        getrandom::getrandom(&mut buf)
            .map_err(|_| Error::Crypto("the browser entropy source failed".into()))?;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::io::Read;
        let mut file = std::fs::File::open("/dev/urandom")
            .map_err(|_| Error::Crypto("cannot open /dev/urandom for entropy".into()))?;
        file.read_exact(&mut buf)
            .map_err(|_| Error::Crypto("cannot read /dev/urandom".into()))?;
    }
    Ok(buf)
}

/// Fill a buffer with cryptographically strong randomness.
pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    let bytes = os_entropy(buf.len())?;
    buf.copy_from_slice(&bytes);
    Ok(())
}

/// A deterministic, seeded random source.
///
/// Every simulation and test uses a seeded generator so that failures are
/// reproducible.  The same seed always yields the same network behaviour.
#[derive(Clone)]
pub struct SeededRng {
    inner: ChaCha20Rng,
}

impl fmt::Debug for SeededRng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SeededRng")
    }
}

impl SeededRng {
    /// Create a generator from a 32 byte seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        SeededRng {
            inner: ChaCha20Rng::from_seed(seed),
        }
    }

    /// Create a generator from an arbitrary length seed.
    pub fn from_seed_bytes(seed: &[u8]) -> Self {
        let mut material = [0u8; 32];
        material.copy_from_slice(&sha3_512(seed)[..32]);
        SeededRng::from_seed(material)
    }

    /// Derive an independent generator (used to give every simulated node its
    /// own deterministic stream).
    ///
    /// The stream depends on the generator it is derived from *and* on the
    /// label: two generators that share a label but not a seed do not share
    /// a stream.  The parent draws the material of the derivation, so the
    /// stream of the child does not depend on what the parent draws later.
    pub fn derive(&mut self, label: &[u8]) -> SeededRng {
        let mut material = Vec::with_capacity(32 + label.len());
        material.extend_from_slice(&self.bytes(32));
        material.extend_from_slice(label);
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&sha3_512(&material)[..32]);
        SeededRng::from_seed(seed)
    }

    /// Fill a byte buffer.
    pub fn fill_bytes(&mut self, buf: &mut [u8]) {
        use rand::RngCore;
        self.inner.fill_bytes(buf);
    }

    /// Return `n` random bytes.
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut buf = vec![0u8; n];
        self.fill_bytes(&mut buf);
        buf
    }

    /// Uniform random value in `0..bound` (`bound` must be non zero).
    pub fn below(&mut self, bound: usize) -> usize {
        draw_below(&mut self.inner, bound as u64) as usize
    }

    /// Randomly shuffle a slice.
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        use rand::seq::SliceRandom;
        items.shuffle(&mut self.inner);
    }
}

/// The size of the largest block of draws that holds whole values of a range.
///
/// The generator draws 64 bit numbers.  A reduction of a draw to a bound
/// is only fair when the number of the draws that are used is a multiple of
/// the bound: the draws that are left over at the end would give their
/// values a larger probability than the others.  The function returns the
/// size of the largest such block that the generator can reach.
fn unbiased_limit(bound: u64) -> u64 {
    debug_assert!(bound > 0, "the bound of a random value must not be zero");
    u64::MAX - (u64::MAX % bound)
}

/// Draw a value in `0..bound` with a uniform distribution.
///
/// The draws of the tail of the generator are thrown away and the generator
/// is asked again.  A plain reduction of a draw to the bound would give the
/// first values of the range a slightly larger probability than the last
/// ones: the number of the draws is not a multiple of the bound, and the
/// remainder of the division lands on the first values every time.
///
/// The shards of a split PIR query are drawn with this function, and a
/// biased choice would let an operator that counts the queries favour a
/// shard.  The bias of a reduction of a 64 bit number is tiny, but it costs
/// nothing to remove it.
fn draw_below<R: rand::RngCore>(rng: &mut R, bound: u64) -> u64 {
    if bound == 0 {
        return 0;
    }
    let limit = unbiased_limit(bound);
    loop {
        let value = rng.next_u64();
        if value < limit {
            return value % bound;
        }
    }
}

// Tests may inspect the allocation after wiping, before it is freed.
//
// The two observers are kept apart on purpose.  A key has exactly the
// length of [`KEY_LEN`], and a test that counts the keys of a request
// round trip must not see the buffers that a derivation makes on its way.
// The intermediate material of the primitives is observed by its own
// vector.
#[cfg(test)]
thread_local! {
    pub(crate) static WIPED_KEYS: std::cell::RefCell<Option<Vec<[u8; KEY_LEN]>>> = const { std::cell::RefCell::new(None) };
    pub(crate) static WIPED_MATERIAL: std::cell::RefCell<Option<Vec<Vec<u8>>>> = const { std::cell::RefCell::new(None) };
}

/// Wipe key material that is no longer needed.
///
/// Shared secrets, derived keys and ephemeral seeds are the crown jewels of
/// a transfer: whoever finds them in a memory dump opens the messages they
/// protect.  They are wiped as soon as the value derived from them exists.
/// This covers owned copies only; temporaries that the compiler or the
/// cryptography crates made are outside of its reach.
pub(crate) fn wipe_key_material(data: &mut [u8; KEY_LEN]) {
    data.zeroize();
    #[cfg(test)]
    WIPED_KEYS.with(|observed| {
        if let Some(buffers) = observed.borrow_mut().as_mut() {
            buffers.push(*data);
        }
    });
}

/// Wipe intermediate material of a primitive.
///
/// A padded key block of a keyed hash is longer than a key, and a block of
/// a derivation is exactly one digest long.  Both are key material and are
/// wiped the same way, but they are not keys: a count of the keys of a
/// protocol step stays a count of the keys.
pub(crate) fn wipe_material(data: &mut [u8]) {
    data.zeroize();
    #[cfg(test)]
    WIPED_MATERIAL.with(|observed| {
        if let Some(buffers) = observed.borrow_mut().as_mut() {
            buffers.push(data.to_vec());
        }
    });
}

/// An X25519 key pair used for node identities and per hop key agreement.
#[derive(Clone)]
pub struct KeyPair {
    secret: [u8; KEY_LEN],
    public: [u8; KEY_LEN],
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyPair(public={})", hex::encode(self.public))
    }
}

/// A dropped key pair wipes its secret: an ephemeral pair must not leave
/// its secret behind, and the pair of a node is wiped when the node ends.
impl Drop for KeyPair {
    fn drop(&mut self) {
        wipe_key_material(&mut self.secret);
    }
}

impl KeyPair {
    /// Generate a fresh key pair from operating system entropy.
    pub fn generate() -> Result<Self> {
        let mut seed = [0u8; KEY_LEN];
        fill_random(&mut seed)?;
        // from_secret copies the seed, so the local one is wiped.
        let pair = Self::from_secret(seed);
        wipe_key_material(&mut seed);
        Ok(pair)
    }

    /// Build a key pair from raw secret bytes.
    pub fn from_secret(secret: [u8; KEY_LEN]) -> Self {
        let sk = StaticSecret::from(secret);
        let pk = PublicKey::from(&sk);
        let mut public = [0u8; KEY_LEN];
        public.copy_from_slice(pk.as_bytes());
        KeyPair { secret, public }
    }

    /// The public key bytes.
    pub fn public(&self) -> [u8; KEY_LEN] {
        self.public
    }

    /// Raw secret key bytes (never leaves the process except when persisted as
    /// a node identity file inside the app private directory).
    pub fn secret_bytes(&self) -> [u8; KEY_LEN] {
        self.secret
    }

    /// Compute the X25519 shared secret with a peer public key.
    pub fn diffie_hellman(&self, peer_public: &[u8; KEY_LEN]) -> Result<[u8; KEY_LEN]> {
        if peer_public == &self.public {
            return Err(Error::Crypto("refusing to derive a key with ourselves".into()));
        }
        let sk = StaticSecret::from(self.secret);
        let peer = PublicKey::from(*peer_public);
        let shared = sk.diffie_hellman(&peer);
        let mut out = [0u8; KEY_LEN];
        out.copy_from_slice(shared.as_bytes());
        Ok(out)
    }
}

/// Convenience wrapper around ChaCha20-Poly1305.
#[derive(Clone)]
pub struct Aead {
    key: [u8; KEY_LEN],
}

impl fmt::Debug for Aead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Aead(redacted)")
    }
}

/// A dropped cipher wipes its key: a cipher is built for one operation, so
/// the key would otherwise stay in memory long after the operation ended.
impl Drop for Aead {
    fn drop(&mut self) {
        wipe_key_material(&mut self.key);
    }
}

impl Aead {
    /// Build an AEAD instance from a 32 byte key.
    pub fn new(key: [u8; KEY_LEN]) -> Self {
        Aead { key }
    }

    /// Derive an AEAD key from a master secret and a label.
    pub fn derive(master: &[u8], label: &[u8]) -> Self {
        Aead::new(derive_key(master, label))
    }

    /// Encrypt `plaintext` with a random nonce, binding `aad` as associated data.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        fill_random(&mut nonce_bytes)?;
        let ciphertext = self.seal_with_nonce(&nonce_bytes, plaintext, aad)?;
        let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Encrypt with an explicit nonce (used by the deterministic simulator).
    pub fn seal_with_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let ct = cipher
            .encrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| Error::Crypto("AEAD encryption failed".into()))?;
        Ok(ct)
    }

    /// Decrypt a ciphertext produced by [`Aead::seal`].
    pub fn open(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < NONCE_LEN + TAG_LEN {
            return Err(Error::Crypto("ciphertext too short".into()));
        }
        let nonce = &sealed[..NONCE_LEN];
        let body = &sealed[NONCE_LEN..];
        self.open_with_nonce(nonce, body, aad)
    }

    /// Decrypt with an explicit nonce.
    pub fn open_with_nonce(
        &self,
        nonce: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        if nonce.len() != NONCE_LEN {
            return Err(Error::Crypto("invalid nonce length".into()));
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| Error::Crypto("AEAD authentication failed".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha3_matches_known_vector() {
        // NIST "emptymsg" SHA3-512 digest.
        let digest = sha3_512(b"");
        assert_eq!(
            hex::encode(digest),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
             15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
                .replace(['\n', ' '], "")
        );
    }

    #[test]
    fn legacy_keyed_hash_is_not_standard_hmac_sha3_512() {
        // Both vectors are independently computed: the legacy construction
        // uses 128-byte pads, while standard HMAC-SHA3-512 uses 72 bytes.
        let legacy = concat!(
            "df1b57ee84a3ef85bab3623c4ff54c8e182aae42b266825b9c923e4fee71eaa4",
            "ceb72a58a43c0f070458bb63d4676d22bed4d4f1241263b3c69f08efcadd5e56",
        );
        let standard = concat!(
            "752bf49d54115aaa670ea62bdf79eb95e6df787938bec5fabdfc4745cf49f7fe",
            "11b7c2f73989ad2e568f06ced3a2d99536b05a121f43647b98ea43f818f38b33",
        );
        let actual = hex::encode(hmac_sha3_512(b"key", b"data"));
        assert_eq!(actual, legacy);
        assert_ne!(actual, standard);
    }

    #[test]
    fn hkdf_is_deterministic_and_label_separated() {
        let a = hkdf_sha3_512(b"master", b"salt", b"label-a", 32);
        let b = hkdf_sha3_512(b"master", b"salt", b"label-b", 32);
        assert_ne!(a, b);
        assert_eq!(a, hkdf_sha3_512(b"master", b"salt", b"label-a", 32));
    }

    #[test]
    fn aead_round_trip_and_tamper_detection() {
        let aead = Aead::derive(b"master", b"test");
        let sealed = aead.seal(b"hello world", b"aad").unwrap();
        assert_eq!(aead.open(&sealed, b"aad").unwrap(), b"hello world");
        assert!(aead.open(&sealed, b"other").is_err());
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(aead.open(&tampered, b"aad").is_err());
    }

    #[test]
    fn x25519_is_symmetric() {
        let a = KeyPair::from_secret([7u8; 32]);
        let b = KeyPair::from_secret([9u8; 32]);
        assert_eq!(
            a.diffie_hellman(&b.public()).unwrap(),
            b.diffie_hellman(&a.public()).unwrap()
        );
    }

    #[test]
    fn seeded_rng_reproduces() {
        let mut a = SeededRng::from_seed([42u8; 32]);
        let mut b = SeededRng::from_seed([42u8; 32]);
        assert_eq!(a.bytes(64), b.bytes(64));
    }

    #[test]
    fn a_derived_generator_depends_on_its_parent_and_on_its_label() {
        // Every simulated node draws from a generator of its own.  Two
        // nodes that share a label must not share their stream, and a
        // generator that is derived from two different parents must not
        // produce the same stream either - otherwise the whole simulation
        // would run the same way whatever seed it was given.
        let mut parent = SeededRng::from_seed([42u8; 32]);
        let mut first = parent.derive(b"node-1");
        let mut second = parent.derive(b"node-2");
        let mut other = SeededRng::from_seed([7u8; 32]);
        let mut third = other.derive(b"node-1");

        let one = first.bytes(32);
        let two = second.bytes(32);
        let three = third.bytes(32);
        assert_ne!(one, two, "two labels share their stream");
        assert_ne!(one, three, "two parents share their stream");

        // The derivation is reproducible: the same parent and the same
        // label give the same stream.
        let mut again = SeededRng::from_seed([42u8; 32]);
        let mut replay = again.derive(b"node-1");
        assert_eq!(one, replay.bytes(32));
    }

    /// A generator that hands out a fixed list of values and counts how
    /// many of them were taken.
    struct ScriptedRng {
        values: Vec<u64>,
        taken: usize,
    }

    impl rand::RngCore for ScriptedRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }

        fn next_u64(&mut self) -> u64 {
            let value = self.values[self.taken % self.values.len()];
            self.taken += 1;
            value
        }

        fn fill_bytes(&mut self, dst: &mut [u8]) {
            for chunk in dst.chunks_mut(8) {
                let bytes = self.next_u64().to_le_bytes();
                let len = chunk.len();
                chunk.copy_from_slice(&bytes[..len]);
            }
        }

        // The alias of the crate takes one parameter, the signature of the
        // trait takes the error of the generator: the standard result is
        // named here.
        fn try_fill_bytes(
            &mut self,
            dst: &mut [u8],
        ) -> std::result::Result<(), rand::Error> {
            self.fill_bytes(dst);
            Ok(())
        }
    }

    #[test]
    fn the_tail_of_the_generator_is_rejected() {
        // A reduction of a draw to the bound is only fair when the number
        // of the draws that are used is a multiple of the bound.  The
        // draws of the tail are therefore thrown away and the generator is
        // asked again.  A reduction that keeps the tail would give the
        // first values of the range a larger probability than the last
        // ones, and the shards of a split PIR query would not be drawn
        // uniformly.
        let mut scripted = ScriptedRng {
            values: vec![u64::MAX, u64::MAX, 5],
            taken: 0,
        };
        let value = draw_below(&mut scripted, 3);
        assert_eq!(value, 5 % 3, "the value of the accepted draw is used");
        assert_eq!(
            scripted.taken, 3,
            "the draws of the tail of the generator must be rejected"
        );
    }

    #[test]
    fn the_limit_of_the_rejection_holds_whole_blocks() {
        for bound in [1u64, 2, 3, 7, 16, 1000, u64::MAX] {
            let limit = unbiased_limit(bound);
            assert_eq!(
                limit % bound,
                0,
                "the limit must hold whole blocks of the bound"
            );
            assert!(limit > 0, "the limit must not be empty");
        }
    }

    #[test]
    fn a_bounded_draw_stays_inside_its_range() {
        let mut rng = SeededRng::from_seed([9u8; 32]);
        for bound in [1usize, 2, 3, 7, 16, 100, 1000] {
            for _ in 0..200 {
                let value = rng.below(bound);
                assert!(
                    value < bound,
                    "the value {} is outside of 0..{}",
                    value,
                    bound
                );
            }
        }
    }

    #[test]
    fn every_value_of_a_range_can_be_drawn() {
        let mut rng = SeededRng::from_seed([3u8; 32]);
        let mut seen = [false; 8];
        for _ in 0..1000 {
            seen[rng.below(8)] = true;
        }
        assert!(
            seen.iter().all(|drawn| *drawn),
            "a value of the range cannot be drawn"
        );
    }

    #[test]
    fn dropped_keys_leave_no_key_material_behind() {
        // The secret of a pair is wiped when the pair is dropped, the key
        // of a cipher when the cipher is dropped, and the seed of a
        // generated pair as soon as the pair has copied it.  The observer
        // sees the material after the wipe and before the free.
        WIPED_KEYS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        drop(KeyPair::from_secret([9u8; KEY_LEN]));
        drop(Aead::new([7u8; KEY_LEN]));
        drop(KeyPair::generate().expect("the pair is generated"));
        let wiped = WIPED_KEYS.with(|watch| watch.borrow_mut().take().unwrap());
        // The secret of the first pair, the key of the cipher, and for the
        // generated pair its seed and its secret.
        assert_eq!(wiped.len(), 4);
        assert!(wiped.iter().flatten().all(|byte| *byte == 0));
    }

    #[test]
    fn deriving_a_key_wipes_the_material_it_is_built_from() {
        // A key derivation hashes with the master secret and with the pseudo
        // random key that the first hash produces, and it builds the message
        // of every following block out of the previous block.  Every one of
        // these values is wiped before the derived key is returned, and none
        // of them is counted as a key: the intermediates have their own
        // observer, the keys of the protocol keep their own count.
        WIPED_MATERIAL.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        WIPED_KEYS.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let derived = derive_key(b"the master secret of a content", b"blackbox-test-v1");
        let material = WIPED_MATERIAL.with(|watch| watch.borrow_mut().take().unwrap());
        let keys = WIPED_KEYS.with(|watch| watch.borrow_mut().take().unwrap());
        assert!(keys.is_empty(), "a derivation hands its key to the caller");
        // A single block derivation hashes twice - the extract and the one
        // block that the stream needs - and every hash wipes three buffers
        // of the block length: the padded key, the inner and the outer
        // block.  The block and the pseudo random key are one digest long.
        let padded = material.iter().filter(|buffer| buffer.len() == 128).count();
        let digests = material.iter().filter(|buffer| buffer.len() == 64).count();
        assert_eq!(padded, 3 * 2, "every hash wipes its three prepared blocks");
        assert_eq!(digests, 1 + 1, "the derived block and the pseudo random key");
        assert!(material.iter().flatten().all(|byte| *byte == 0));
        // The derived key is still the key that a fresh derivation produces.
        assert_eq!(
            derived,
            derive_key(b"the master secret of a content", b"blackbox-test-v1")
        );

        // A stream of 200 bytes needs four blocks of 64 bytes.  Every block
        // is derived from the pseudo random key, and both the block and the
        // pseudo random key are wiped once per round; the final copy of the
        // pseudo random key closes the derivation.
        WIPED_MATERIAL.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let stream = hkdf_sha3_512(b"master", b"salt", b"a long label", 200);
        let material = WIPED_MATERIAL.with(|watch| watch.borrow_mut().take().unwrap());
        assert_eq!(stream.len(), 200, "only the requested bytes are returned");
        let blocks = material.iter().filter(|buffer| buffer.len() == 64).count();
        let padded = material.iter().filter(|buffer| buffer.len() == 128).count();
        // The stream needs four rounds, and the derivation hashes five times:
        // once for the extract and once per round.  Every round wipes the
        // block it derived, and the derivation wipes the pseudo random key
        // once at its end - so five digest sized buffers.
        assert_eq!(blocks, 4 + 1, "every derived block and the pseudo random key");
        assert_eq!(padded, 3 * 5, "every hash wipes its three prepared blocks");
        assert!(material.iter().flatten().all(|byte| *byte == 0));
    }

    #[test]
    fn a_keystream_block_wipes_the_key_material_of_its_hash() {
        // The keystream of a chunk is a keyed hash per block: every block
        // wipes the padded key that its hash built, together with the inner
        // and the outer block that the hash prepared.
        WIPED_MATERIAL.with(|watch| *watch.borrow_mut() = Some(Vec::new()));
        let block = hmac_sha3_512(b"the key of a content", b"the material of one block");
        let material = WIPED_MATERIAL.with(|watch| watch.borrow_mut().take().unwrap());
        // The padded key, the inner block and the outer block.
        assert_eq!(material.len(), 3, "one hash wipes its three prepared blocks");
        assert!(
            material.iter().all(|buffer| buffer.len() == 128),
            "every prepared block is as long as the hash block"
        );
        assert!(material.iter().flatten().all(|byte| *byte == 0));
        // The digest itself is the answer: it is not wiped and it is the
        // digest of the same key and the same material.
        assert_eq!(
            block,
            hmac_sha3_512(b"the key of a content", b"the material of one block")
        );
    }
}
