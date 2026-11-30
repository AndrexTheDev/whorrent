//! Bencode: the encoding of the metainfo of a torrent and of the extended
//! handshake of the peer protocol.
//!
//! Bencode is a small format with four types: an integer, a byte string, a
//! list and a dictionary.  A dictionary is a list of key/value pairs whose
//! keys are byte strings, sorted by their bytes.
//!
//! Two properties of the format matter for the client:
//!
//! * The **bytes** of a document are part of its identity.  The identifier
//!   of a torrent is the hash of the bytes of its `info` dictionary, so a
//!   document that is decoded and encoded again can produce a different
//!   identifier when it was not written in the canonical order.  The
//!   decoder therefore keeps the span of every value in the document it
//!   read, and the identifier is computed over the bytes of the document
//!   and not over the value that was decoded.
//! * A document comes from a peer and is therefore hostile.  The decoder
//!   bounds the depth of the nesting, the length of a string and the number
//!   of the digits of a number, and it refuses a document with trailing
//!   bytes.

use crate::error::{Error, Result};

/// The deepest nesting that a bencoded document may have.
///
/// A document that nests deeper than this is refused before it can make the
/// reader of the document run out of stack.
pub const MAX_DEPTH: usize = 32;

/// The longest string that a bencoded document may hold.
pub const MAX_STRING_LEN: usize = 16 * 1024 * 1024;

/// The longest number that may be written in a bencoded document.
///
/// An integer of the format fits into 20 digits; a number with more digits
/// is refused without being parsed.
pub const MAX_INT_DIGITS: usize = 20;

/// A value of a bencoded document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// An integer.
    Int(i64),
    /// A byte string.
    Bytes(Vec<u8>),
    /// A list of values.
    List(Vec<Value>),
    /// A dictionary.
    ///
    /// The entries keep the order of the document they were read from: the
    /// order is part of the bytes of the document.
    Dict(Vec<Entry>),
}

/// One entry of a bencoded dictionary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The key of the entry.
    pub key: Vec<u8>,
    /// The value of the entry.
    pub value: Value,
    /// The bytes of the value inside the document the entry was read from.
    ///
    /// The range is empty for a value that was built and not decoded.
    pub span: std::ops::Range<usize>,
}

impl Entry {
    /// Whether the key of the entry is the given one.
    pub fn has_key(&self, key: &[u8]) -> bool {
        self.key == key
    }
}

impl Value {
    /// The integer of the value, if it is one.
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(value) => Some(*value),
            _ => None,
        }
    }

    /// The bytes of the value, if it is a byte string.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// The values of the list, if the value is a list.
    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Value::List(items) => Some(items),
            _ => None,
        }
    }

    /// The entries of the dictionary, if the value is a dictionary.
    pub fn as_dict(&self) -> Option<&[Entry]> {
        match self {
            Value::Dict(entries) => Some(entries),
            _ => None,
        }
    }

    /// The value of the key of a dictionary.
    pub fn get(&self, key: &[u8]) -> Option<&Value> {
        self.as_dict()?
            .iter()
            .find(|entry| entry.has_key(key))
            .map(|entry| &entry.value)
    }
}

/// The reader of a bencoded document.
struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Decoder<'a> {
    /// A reader at the beginning of the document.
    fn new(data: &'a [u8]) -> Self {
        Decoder {
            data,
            pos: 0,
            depth: 0,
        }
    }

    /// The byte at the current position.
    fn peek(&self) -> Result<u8> {
        self.data
            .get(self.pos)
            .copied()
            .ok_or_else(|| Error::Protocol("the bencoded document ends too early".into()))
    }

    /// The byte at the current position, and the next position.
    fn take(&mut self) -> Result<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Ok(byte)
    }

    /// Read the value at the current position.
    fn decode_value(&mut self) -> Result<Value> {
        match self.peek()? {
            b'i' => self.decode_int(),
            b'l' => self.decode_list(),
            b'd' => Ok(Value::Dict(self.decode_dict()?)),
            b'0'..=b'9' => Ok(Value::Bytes(self.decode_byte_string()?)),
            other => Err(Error::Protocol(format!(
                "the bencoded document holds the unknown marker {other}"
            ))),
        }
    }

    /// Read an integer at the current position.
    fn decode_int(&mut self) -> Result<Value> {
        self.take()?;
        let start = self.pos;
        while self.pos < self.data.len() && self.data[self.pos] != b'e' {
            self.pos += 1;
        }
        if self.pos >= self.data.len() {
            return Err(Error::Protocol("the bencoded integer is not closed".into()));
        }
        let digits = &self.data[start..self.pos];
        self.pos += 1;
        if digits.is_empty() {
            return Err(Error::Protocol("the bencoded integer is empty".into()));
        }
        if digits.len() > MAX_INT_DIGITS {
            return Err(Error::Protocol(
                "the bencoded integer has too many digits".into(),
            ));
        }
        let text = std::str::from_utf8(digits)
            .map_err(|_| Error::Protocol("the bencoded integer is not text".into()))?;
        // The canonical form of an integer has no leading zero and no
        // negative zero.  A document that writes another form is refused
        // instead of being read as a number that nobody else reads the
        // same way.
        let body = text.strip_prefix('-').unwrap_or(text);
        if body.len() > 1 && body.starts_with('0') {
            return Err(Error::Protocol(
                "the bencoded integer has a leading zero".into(),
            ));
        }
        if body == "0" && text.starts_with('-') {
            return Err(Error::Protocol(
                "the bencoded integer is a negative zero".into(),
            ));
        }
        let value = text
            .parse::<i64>()
            .map_err(|_| Error::Protocol("the bencoded integer is out of range".into()))?;
        Ok(Value::Int(value))
    }

    /// Read a byte string at the current position.
    fn decode_byte_string(&mut self) -> Result<Vec<u8>> {
        let start = self.pos;
        while self.pos < self.data.len() && self.data[self.pos] != b':' {
            self.pos += 1;
        }
        if self.pos >= self.data.len() {
            return Err(Error::Protocol(
                "the bencoded string has no length".into(),
            ));
        }
        let digits = &self.data[start..self.pos];
        self.pos += 1;
        if digits.is_empty() {
            return Err(Error::Protocol("the bencoded string has no length".into()));
        }
        if digits.len() > MAX_INT_DIGITS {
            return Err(Error::Protocol(
                "the bencoded string has a length with too many digits".into(),
            ));
        }
        if digits.len() > 1 && digits[0] == b'0' {
            return Err(Error::Protocol(
                "the bencoded string has a length with a leading zero".into(),
            ));
        }
        let length = std::str::from_utf8(digits)
            .ok()
            .and_then(|text| text.parse::<usize>().ok())
            .ok_or_else(|| Error::Protocol("the length of the bencoded string is not a number".into()))?;
        if length > MAX_STRING_LEN {
            return Err(Error::Protocol(
                "the bencoded string is longer than the bound".into(),
            ));
        }
        let end = self
            .pos
            .checked_add(length)
            .ok_or_else(|| Error::Protocol("the length of the bencoded string overflows".into()))?;
        if end > self.data.len() {
            return Err(Error::Protocol(
                "the bencoded string is cut off by the end of the document".into(),
            ));
        }
        let bytes = self.data[self.pos..end].to_vec();
        self.pos = end;
        Ok(bytes)
    }

    /// Read a list at the current position.
    fn decode_list(&mut self) -> Result<Value> {
        self.take()?;
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Error::Protocol(
                "the bencoded document is nested too deeply".into(),
            ));
        }
        let mut items = Vec::new();
        loop {
            if self.peek()? == b'e' {
                self.pos += 1;
                break;
            }
            items.push(self.decode_value()?);
        }
        self.depth -= 1;
        Ok(Value::List(items))
    }

    /// Read a dictionary at the current position.
    fn decode_dict(&mut self) -> Result<Vec<Entry>> {
        self.take()?;
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Error::Protocol(
                "the bencoded document is nested too deeply".into(),
            ));
        }
        let mut entries = Vec::new();
        loop {
            if self.peek()? == b'e' {
                self.pos += 1;
                break;
            }
            let key = self.decode_byte_string()?;
            let start = self.pos;
            let value = self.decode_value()?;
            entries.push(Entry {
                key,
                value,
                span: start..self.pos,
            });
        }
        self.depth -= 1;
        Ok(entries)
    }
}

/// Read a bencoded document.
///
/// The document must hold exactly one value: a document with trailing bytes
/// is refused, because the bytes that follow the value are part of the
/// identity of a document and nobody can say what they mean.
pub fn decode(data: &[u8]) -> Result<Value> {
    let mut decoder = Decoder::new(data);
    let value = decoder.decode_value()?;
    if decoder.pos != data.len() {
        return Err(Error::Protocol(
            "the bencoded document has trailing bytes".into(),
        ));
    }
    Ok(value)
}

/// Write a value as bencode.
///
/// The keys of a dictionary are written in the order of their bytes: the
/// format asks for it, and a dictionary that is written in another order
/// is read by the other clients as a different document.
pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, &mut out);
    out
}

/// Write a value as bencode into the given buffer.
fn encode_into(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Int(number) => {
            out.push(b'i');
            out.extend_from_slice(number.to_string().as_bytes());
            out.push(b'e');
        }
        Value::Bytes(bytes) => {
            out.extend_from_slice(bytes.len().to_string().as_bytes());
            out.push(b':');
            out.extend_from_slice(bytes);
        }
        Value::List(items) => {
            out.push(b'l');
            for item in items {
                encode_into(item, out);
            }
            out.push(b'e');
        }
        Value::Dict(entries) => {
            out.push(b'd');
            let mut sorted: Vec<&Entry> = entries.iter().collect();
            sorted.sort_by(|left, right| left.key.cmp(&right.key));
            for entry in sorted {
                out.extend_from_slice(entry.key.len().to_string().as_bytes());
                out.push(b':');
                out.extend_from_slice(&entry.key);
                encode_into(&entry.value, out);
            }
            out.push(b'e');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build an entry without a span: the value was not read from a document.
    fn entry(key: &str, value: Value) -> Entry {
        Entry {
            key: key.as_bytes().to_vec(),
            value,
            span: 0..0,
        }
    }

    #[test]
    fn every_type_of_the_format_is_read() {
        // A document holds exactly one value: the document of the test
        // is a list that holds a number, a string, another string and a
        // list of numbers.
        let value = decode(b"li42e4:spam6:abcdefli1ei2eee").unwrap();
        assert_eq!(
            value,
            Value::List(vec![
                Value::Int(42),
                Value::Bytes(b"spam".to_vec()),
                Value::Bytes(b"abcdef".to_vec()),
                Value::List(vec![Value::Int(1), Value::Int(2)]),
            ])
        );
    }

    #[test]
    fn a_dictionary_is_read_with_its_entries() {
        let value = decode(b"d3:key5:valuee").unwrap();
        let entries = value.as_dict().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key, b"key");
        assert_eq!(entries[0].value, Value::Bytes(b"value".to_vec()));
    }

    #[test]
    fn the_span_of_a_value_points_at_its_bytes() {
        // The bytes of the `info` dictionary are the identity of a torrent,
        // therefore the decoder has to say where they are.
        let data = b"d8:announce4:test4:infod4:name1:xee";
        let value = decode(data).unwrap();
        let entries = value.as_dict().unwrap();
        let info = entries.iter().find(|entry| entry.has_key(b"info")).unwrap();
        assert_eq!(&data[info.span.clone()], b"d4:name1:xe");
    }

    #[test]
    fn a_value_is_written_the_way_it_is_read() {
        let value = Value::Dict(vec![
            entry("b", Value::Int(2)),
            entry("a", Value::Bytes(b"x".to_vec())),
        ]);
        // The keys are written in the order of their bytes.
        assert_eq!(encode(&value), b"d1:a1:x1:bi2ee".to_vec());
    }

    #[test]
    fn a_document_with_trailing_bytes_is_refused() {
        assert!(decode(b"i1ei2e").is_err());
        assert!(decode(b"4:spam").is_ok());
    }

    #[test]
    fn a_number_that_is_not_canonical_is_refused() {
        // A leading zero and a negative zero are read by other clients as
        // something else, so they are refused here.
        assert!(decode(b"i007e").is_err());
        assert!(decode(b"i-0e").is_err());
        assert!(decode(b"i+e").is_err());
        assert!(decode(b"i42").is_err());
        assert!(decode(b"ie").is_err());
    }

    #[test]
    fn a_string_with_a_broken_length_is_refused() {
        assert!(decode(b"04:spam").is_err());
        assert!(decode(b"999999999999999999999:spam").is_err());
        // The string is cut off by the end of the document.
        assert!(decode(b"10:spam").is_err());
    }

    #[test]
    fn a_document_that_is_nested_too_deeply_is_refused() {
        // A list that holds a list that holds a list: the depth of the
        // nesting is bounded.
        let deep = format!("{}{}", "l".repeat(MAX_DEPTH + 2), "e".repeat(MAX_DEPTH + 2));
        assert!(decode(deep.as_bytes()).is_err());
        let shallow = format!("{}{}", "l".repeat(8), "e".repeat(8));
        assert!(decode(shallow.as_bytes()).is_ok());
    }

    #[test]
    fn an_unknown_marker_is_refused() {
        assert!(decode(b"x").is_err());
        assert!(decode(b"d3:keyx").is_err());
    }

    #[test]
    fn a_string_that_is_too_long_is_refused() {
        // The length is checked before the bytes are read, so the reader
        // does not wait for a gigabyte that will never arrive.
        let header = format!("{}:x", MAX_STRING_LEN + 1);
        assert!(decode(header.as_bytes()).is_err());
    }
}
