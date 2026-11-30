//! SHA-1, the hash that the format of BitTorrent names.
//!
//! The identifier of a torrent is the SHA-1 of the bytes of its `info`
//! dictionary and the integrity of a piece is the SHA-1 of its bytes.
//! The format demands SHA-1 and nothing else: every client of the
//! protocol computes the identifiers and the hashes the same way, and a
//! client that computed them differently would not find a single peer.
//!
//! SHA-1 is **not** used for anything that has to resist an adversary
//! here: the identifier of a content inside BlackBox is the SHA3-512 of
//! the plan of the content (see [`crate::torrent`]), and a piece of the
//! private overlay is proved with the SHA3-512 of the plan.  SHA-1 is
//! used only where the format of BitTorrent leaves no other choice, and
//! only so that a standard client can find and verify the same content.
//!
//! The implementation is written here and not taken from a library
//! because the crate has to keep its dependencies closed and the algorithm
//! is fixed by the protocol: the tests check it against the vectors that
//! the standard of the algorithm publishes.

/// The length of a SHA-1 digest in bytes.
pub const DIGEST_LEN: usize = 20;

/// The length of the block of the compression function in bytes.
const BLOCK_LEN: usize = 64;

/// The hash of the bytes of a message.
#[derive(Clone, Debug)]
pub struct Sha1 {
    state: [u32; 5],
    buffer: [u8; BLOCK_LEN],
    buffered: usize,
    length: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1 {
    /// A hash that has seen nothing.
    pub fn new() -> Self {
        Sha1 {
            state: [
                0x6745_2301,
                0xefcd_ab89,
                0x98ba_dcfe,
                0x1032_5476,
                0xc3d2_e1f0,
            ],
            buffer: [0u8; BLOCK_LEN],
            buffered: 0,
            length: 0,
        }
    }

    /// Add bytes to the hash.
    pub fn update(&mut self, mut data: &[u8]) {
        self.length = self.length.wrapping_add(data.len() as u64);
        if self.buffered > 0 {
            let wanted = BLOCK_LEN - self.buffered;
            let taken = wanted.min(data.len());
            self.buffer[self.buffered..self.buffered + taken].copy_from_slice(&data[..taken]);
            self.buffered += taken;
            data = &data[taken..];
            if self.buffered == BLOCK_LEN {
                let block = self.buffer;
                self.compress(&block);
                self.buffered = 0;
            }
        }
        while data.len() >= BLOCK_LEN {
            let (block, rest) = data.split_at(BLOCK_LEN);
            let mut chunk = [0u8; BLOCK_LEN];
            chunk.copy_from_slice(block);
            self.compress(&chunk);
            data = rest;
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffered = data.len();
        }
    }

    /// The hash of the bytes that were added.
    pub fn finalize(mut self) -> [u8; DIGEST_LEN] {
        let bits = self.length.wrapping_mul(8);
        // The padding is a single bit of one, then zeros, then the length
        // of the message in bits, written as eight bytes.
        self.update_no_count(&[0x80]);
        while self.buffered != BLOCK_LEN - 8 {
            self.update_no_count(&[0x00]);
        }
        self.update_no_count(&bits.to_be_bytes());
        let mut digest = [0u8; DIGEST_LEN];
        for (index, word) in self.state.iter().enumerate() {
            digest[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        digest
    }

    /// Add bytes to the hash without counting them.
    fn update_no_count(&mut self, data: &[u8]) {
        let saved = self.length;
        self.update(data);
        self.length = saved;
    }

    /// The compression function of one block of 64 bytes.
    fn compress(&mut self, block: &[u8; BLOCK_LEN]) {
        let mut words = [0u32; 80];
        for (index, word) in words.iter_mut().take(16).enumerate() {
            let start = index * 4;
            *word = u32::from_be_bytes([
                block[start],
                block[start + 1],
                block[start + 2],
                block[start + 3],
            ]);
        }
        for index in 16..80 {
            words[index] = (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                .rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (index, word) in words.iter().enumerate() {
            let (f, k) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }
}

/// The hash of the bytes of a message.
pub fn digest(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut hash = Sha1::new();
    hash.update(data);
    hash.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hash of the bytes, written as hexadecimal.
    fn hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    #[test]
    fn the_hash_of_the_empty_message_is_the_one_of_the_standard() {
        assert_eq!(
            hex(&digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
    }

    #[test]
    fn the_hash_of_a_short_message_is_the_one_of_the_standard() {
        assert_eq!(
            hex(&digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn the_hash_of_a_long_message_is_the_one_of_the_standard() {
        // A million times the letter "a" is the long vector of the standard.
        let mut hash = Sha1::new();
        let block = [b'a'; 1000];
        for _ in 0..1000 {
            hash.update(&block);
        }
        assert_eq!(
            hex(&hash.finalize()),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
    }

    #[test]
    fn the_hash_does_not_depend_on_the_way_the_bytes_are_added() {
        let data: Vec<u8> = (0u16..1000).map(|value| (value % 251) as u8).collect();
        let whole = digest(&data);
        let mut split = Sha1::new();
        for chunk in data.chunks(7) {
            split.update(chunk);
        }
        assert_eq!(whole, split.finalize());
        let mut split = Sha1::new();
        for chunk in data.chunks(64) {
            split.update(chunk);
        }
        assert_eq!(whole, split.finalize());
        let mut split = Sha1::new();
        for byte in &data {
            split.update(&[*byte]);
        }
        assert_eq!(whole, split.finalize());
    }

    #[test]
    fn the_hash_changes_when_a_byte_changes() {
        let first = digest(b"the content of the torrent");
        let second = digest(b"the content of the torrent.");
        assert_ne!(first, second);
    }
}
