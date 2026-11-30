//! The pieces and the blocks of a torrent.
//!
//! A torrent is cut into **pieces** of a fixed length (256 KiB by
//! convention) and every piece is cut into **blocks** of 16 KiB.  A peer
//! asks for a block and not for a piece: a block is small enough to travel
//! in one message of the peer protocol and large enough to keep the number
//! of the messages small.
//!
//! The last piece of a content is shorter than the others and the last
//! block of a piece is shorter than the others.  Every function of this
//! module answers the question "how long is this block" without trusting
//! the peer that asks: the length comes from the metainfo, not from the
//! network.

use crate::error::{Error, Result};

/// The length of a block: the unit that a peer asks for.
pub const BLOCK_SIZE: u32 = 16 * 1024;

/// The longest block that a peer may ask for.
///
/// The specification allows a block of at most 2^17 bytes.  A request for
/// more is refused instead of being answered with a block that nobody
/// asked for.
pub const MAX_BLOCK_LEN: u32 = 128 * 1024;

/// The longest piece that a torrent may declare.
///
/// A torrent that declares a piece of a gigabyte would make the client
/// reserve a gigabyte for every piece it verifies.
pub const MAX_PIECE_LEN: u32 = 32 * 1024 * 1024;

/// The number of pieces of a content.
///
/// A content of zero bytes has no piece at all.
pub fn piece_count(piece_length: u32, total_length: u64) -> Result<u64> {
    check_piece_length(piece_length)?;
    if total_length == 0 {
        return Ok(0);
    }
    let pieces = total_length.div_ceil(piece_length as u64);
    Ok(pieces)
}

/// The length of the piece with the given index.
///
/// The last piece of a content is the only one that can be shorter.
pub fn piece_length_of(piece_length: u32, index: u64, total_length: u64) -> Result<u32> {
    check_piece_length(piece_length)?;
    let start = index
        .checked_mul(piece_length as u64)
        .ok_or_else(|| Error::Protocol("the index of the piece overflows".into()))?;
    if start >= total_length {
        return Err(Error::Protocol("the piece is outside of the content".into()));
    }
    let rest = total_length - start;
    let length = rest.min(piece_length as u64);
    Ok(length as u32)
}

/// The length of the block that starts at `offset` inside the piece.
///
/// The offset is the one of the block, not the one of a byte: a peer asks
/// for a block that starts at a multiple of [`BLOCK_SIZE`].
pub fn block_length(
    piece_length: u32,
    index: u64,
    total_length: u64,
    offset: u32,
) -> Result<u32> {
    let piece = piece_length_of(piece_length, index, total_length)?;
    if offset % BLOCK_SIZE != 0 {
        return Err(Error::Protocol(
            "the offset of the block is not a multiple of the size of a block".into(),
        ));
    }
    if offset >= piece {
        return Err(Error::Protocol("the block is outside of the piece".into()));
    }
    let rest = piece - offset;
    Ok(rest.min(BLOCK_SIZE))
}

/// Check that the length of a piece is one that the client can work with.
fn check_piece_length(piece_length: u32) -> Result<()> {
    if piece_length == 0 {
        return Err(Error::Protocol("the torrent has no piece length".into()));
    }
    if piece_length > MAX_PIECE_LEN {
        return Err(Error::Protocol(
            "the piece length of the torrent is longer than the bound".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_content_is_cut_into_pieces() {
        // A content of 1 MiB with pieces of 256 KiB has four pieces.
        assert_eq!(piece_count(256 * 1024, 1024 * 1024).unwrap(), 4);
        // The last piece is the one that is not full.
        assert_eq!(
            piece_length_of(256 * 1024, 0, 1024 * 1024).unwrap(),
            256 * 1024
        );
        assert_eq!(
            piece_length_of(256 * 1024, 3, 1024 * 1024).unwrap(),
            256 * 1024
        );
    }

    #[test]
    fn the_last_piece_is_shorter() {
        // A content of 300 KiB with pieces of 256 KiB has two pieces: the
        // first one is full, the second one holds the rest.
        assert_eq!(piece_count(256 * 1024, 300 * 1024).unwrap(), 2);
        assert_eq!(
            piece_length_of(256 * 1024, 0, 300 * 1024).unwrap(),
            256 * 1024
        );
        assert_eq!(
            piece_length_of(256 * 1024, 1, 300 * 1024).unwrap(),
            44 * 1024
        );
    }

    #[test]
    fn the_last_block_of_a_piece_is_shorter() {
        // A piece of 256 KiB holds sixteen blocks of 16 KiB.
        assert_eq!(
            block_length(256 * 1024, 0, 1024 * 1024, 0).unwrap(),
            16 * 1024
        );
        assert_eq!(
            block_length(256 * 1024, 0, 1024 * 1024, 15 * 16 * 1024).unwrap(),
            16 * 1024
        );
        // The last piece of the content of 300 KiB holds two blocks and a
        // half: the last one is 12 KiB.
        assert_eq!(
            block_length(256 * 1024, 1, 300 * 1024, 2 * 16 * 1024).unwrap(),
            12 * 1024
        );
    }

    #[test]
    fn a_block_outside_of_the_piece_is_refused() {
        assert!(block_length(256 * 1024, 0, 1024 * 1024, 16 * 16 * 1024).is_err());
        // The offset of a block is the offset of a block, not the offset of
        // a byte.
        assert!(block_length(256 * 1024, 0, 1024 * 1024, 1).is_err());
        assert!(block_length(256 * 1024, 4, 1024 * 1024, 0).is_err());
    }

    #[test]
    fn a_content_without_bytes_has_no_piece() {
        assert_eq!(piece_count(256 * 1024, 0).unwrap(), 0);
        assert!(piece_length_of(256 * 1024, 0, 0).is_err());
    }

    #[test]
    fn a_piece_length_that_cannot_be_worked_with_is_refused() {
        assert!(piece_count(0, 1024).is_err());
        assert!(piece_count(MAX_PIECE_LEN + 1, 1024).is_err());
    }
}
