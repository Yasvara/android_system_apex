// Copyright (C) 2026 The Android Open Source Project / Yasvara OS
//
// Zero-dependency protobuf wire-format reader and writer for pure-Rust `apexd`.
// Pure `std`/`core`, Rust 2021, zero external crates.

use crate::constants::{ApexError, ApexResult};

/// Protobuf binary wire types (proto3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WireType {
    Varint = 0,
    Fixed64 = 1,
    LengthDelimited = 2,
    Fixed32 = 5,
}

impl WireType {
    #[inline]
    pub fn from_u8(v: u8) -> ApexResult<Self> {
        match v {
            0 => Ok(WireType::Varint),
            1 => Ok(WireType::Fixed64),
            2 => Ok(WireType::LengthDelimited),
            5 => Ok(WireType::Fixed32),
            other => Err(ApexError::new(format!(
                "invalid protobuf wire type: {}",
                other
            ))),
        }
    }
}

/// Zero-copy protobuf wire-format decoder over an immutable byte slice.
#[derive(Debug, Clone)]
pub struct ProtoReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    #[inline]
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[inline]
    pub fn is_eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    #[inline]
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    #[inline]
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Reads the next `(field_number, wire_type)` tag, or `Ok(None)` at EOF.
    #[inline]
    pub fn read_tag(&mut self) -> ApexResult<Option<(u32, WireType)>> {
        if self.is_eof() {
            return Ok(None);
        }
        let raw = self.read_varint()?;
        let field_u64 = raw >> 3;
        if field_u64 == 0 || field_u64 > (u32::MAX as u64) {
            return Err(ApexError::new(format!(
                "invalid protobuf field number: {}",
                field_u64
            )));
        }
        let wt = WireType::from_u8((raw & 0x07) as u8)?;
        Ok(Some((field_u64 as u32, wt)))
    }

    /// Decodes a base-128 varint (up to 64 bits / 10 bytes).
    #[inline(always)]
    pub fn read_varint(&mut self) -> ApexResult<u64> {
        if self.pos >= self.data.len() {
            return Err(ApexError::new("unexpected EOF reading protobuf varint"));
        }
        let b0 = self.data[self.pos];
        if b0 < 0x80 {
            self.pos += 1;
            return Ok(b0 as u64);
        }
        self.read_varint_multi()
    }

    #[inline]
    fn read_varint_multi(&mut self) -> ApexResult<u64> {
        let mut p = self.pos;
        let len = self.data.len();
        let mut value: u64 = 0;
        let mut shift: u32 = 0;

        while p < len {
            let b = self.data[p];
            p += 1;

            if shift == 63 {
                if b > 0x01 {
                    return Err(ApexError::new("protobuf varint overflow (>64 bits)"));
                }
                value |= ((b & 0x01) as u64) << 63;
                self.pos = p;
                return Ok(value);
            }

            value |= ((b & 0x7F) as u64) << shift;
            if b < 0x80 {
                self.pos = p;
                return Ok(value);
            }
            shift += 7;
        }

        Err(ApexError::new("truncated protobuf varint at EOF"))
    }

    #[inline]
    pub fn read_i64(&mut self) -> ApexResult<i64> {
        self.read_varint().map(|v| v as i64)
    }

    #[inline]
    pub fn read_i32(&mut self) -> ApexResult<i32> {
        self.read_varint().map(|v| v as i32)
    }

    #[inline]
    pub fn read_u32(&mut self) -> ApexResult<u32> {
        self.read_varint().map(|v| v as u32)
    }

    #[inline]
    pub fn read_bool(&mut self) -> ApexResult<bool> {
        self.read_varint().map(|v| v != 0)
    }

    #[inline]
    pub fn read_fixed32(&mut self) -> ApexResult<u32> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| ApexError::new("protobuf fixed32 offset overflow"))?;
        if end > self.data.len() {
            return Err(ApexError::new("unexpected EOF reading protobuf fixed32"));
        }
        let bytes: [u8; 4] = [
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ];
        self.pos = end;
        Ok(u32::from_le_bytes(bytes))
    }

    #[inline]
    pub fn read_fixed64(&mut self) -> ApexResult<u64> {
        let end = self
            .pos
            .checked_add(8)
            .ok_or_else(|| ApexError::new("protobuf fixed64 offset overflow"))?;
        if end > self.data.len() {
            return Err(ApexError::new("unexpected EOF reading protobuf fixed64"));
        }
        let bytes: [u8; 8] = [
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
            self.data[self.pos + 4],
            self.data[self.pos + 5],
            self.data[self.pos + 6],
            self.data[self.pos + 7],
        ];
        self.pos = end;
        Ok(u64::from_le_bytes(bytes))
    }

    #[inline]
    pub fn read_bytes(&mut self) -> ApexResult<&'a [u8]> {
        let len_u64 = self.read_varint()?;
        let len = usize::try_from(len_u64)
            .map_err(|_| ApexError::new("protobuf length-delimited size exceeds usize"))?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| ApexError::new("protobuf length-delimited offset overflow"))?;
        if end > self.data.len() {
            return Err(ApexError::new(format!(
                "truncated protobuf length-delimited field: need {} bytes, have {}",
                len,
                self.remaining()
            )));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    #[inline]
    pub fn read_string(&mut self) -> ApexResult<String> {
        let bytes = self.read_bytes()?;
        let s = std::str::from_utf8(bytes)
            .map_err(|e| ApexError::new(format!("invalid UTF-8 in protobuf string: {}", e)))?;
        Ok(s.to_owned())
    }

    /// Skips a single field payload of the given wire type.
    #[inline]
    pub fn skip_field(&mut self, wire_type: WireType) -> ApexResult<()> {
        match wire_type {
            WireType::Varint => {
                let _ = self.read_varint()?;
                Ok(())
            }
            WireType::Fixed64 => {
                let _ = self.read_fixed64()?;
                Ok(())
            }
            WireType::LengthDelimited => {
                let _ = self.read_bytes()?;
                Ok(())
            }
            WireType::Fixed32 => {
                let _ = self.read_fixed32()?;
                Ok(())
            }
        }
    }
}

/// Protobuf binary wire-format encoder backed by a `Vec<u8>`.
#[derive(Debug, Default, Clone)]
pub struct ProtoWriter {
    buf: Vec<u8>,
}

impl ProtoWriter {
    #[inline]
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    #[inline]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    #[inline]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    #[inline]
    pub fn write_varint(&mut self, mut value: u64) {
        while value >= 0x80 {
            self.buf.push(((value as u8) & 0x7F) | 0x80);
            value >>= 7;
        }
        self.buf.push(value as u8);
    }

    #[inline]
    pub fn write_tag(&mut self, field: u32, wt: WireType) {
        let tag = ((field as u64) << 3) | (wt as u64);
        self.write_varint(tag);
    }

    #[inline]
    pub fn write_string(&mut self, field: u32, s: &str) {
        self.write_bytes(field, s.as_bytes());
    }

    #[inline]
    pub fn write_bytes(&mut self, field: u32, b: &[u8]) {
        self.write_tag(field, WireType::LengthDelimited);
        self.write_varint(b.len() as u64);
        self.buf.extend_from_slice(b);
    }

    #[inline]
    pub fn write_i64(&mut self, field: u32, v: i64) {
        self.write_tag(field, WireType::Varint);
        self.write_varint(v as u64);
    }

    #[inline]
    pub fn write_i32(&mut self, field: u32, v: i32) {
        // Proto3 int32 sign-extends negative values to 64 bits (10-byte varint).
        self.write_tag(field, WireType::Varint);
        self.write_varint((v as i64) as u64);
    }

    #[inline]
    pub fn write_u32(&mut self, field: u32, v: u32) {
        self.write_tag(field, WireType::Varint);
        self.write_varint(v as u64);
    }

    #[inline]
    pub fn write_u64(&mut self, field: u32, v: u64) {
        self.write_tag(field, WireType::Varint);
        self.write_varint(v);
    }

    #[inline]
    pub fn write_bool(&mut self, field: u32, v: bool) {
        self.write_tag(field, WireType::Varint);
        self.buf.push(if v { 1 } else { 0 });
    }

    #[inline]
    pub fn write_fixed32(&mut self, field: u32, v: u32) {
        self.write_tag(field, WireType::Fixed32);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_fixed64(&mut self, field: u32, v: u64) {
        self.write_tag(field, WireType::Fixed64);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_message(&mut self, field: u32, payload: &[u8]) {
        self.write_bytes(field, payload);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_varint_roundtrip_edge_cases() {
        let values = [
            0u64,
            1,
            127,
            128,
            300,
            16384,
            u32::MAX as u64,
            i64::MAX as u64,
            u64::MAX,
        ];
        let mut w = ProtoWriter::new();
        for &v in &values {
            w.write_varint(v);
        }
        let bytes = w.into_bytes();
        let mut r = ProtoReader::new(&bytes);
        for &expected in &values {
            assert_eq!(r.read_varint().unwrap(), expected);
        }
        assert!(r.is_eof());
    }

    #[test]
    fn test_all_field_types_roundtrip() {
        let mut w = ProtoWriter::new();
        w.write_string(1, "com.android.art");
        w.write_i64(2, -42);
        w.write_i32(3, -7);
        w.write_u32(4, 999);
        w.write_u64(5, 123_456_789_012);
        w.write_bool(6, true);
        w.write_fixed32(7, 0xDEAD_BEEF);
        w.write_fixed64(8, 0x0123_4567_89AB_CDEF);
        w.write_bytes(9, &[0xDE, 0xAD, 0x00, 0xFF]);
        w.write_message(10, &[0x08, 0x01]);

        let buf = w.into_bytes();
        let mut r = ProtoReader::new(&buf);

        assert_eq!(r.read_tag().unwrap(), Some((1, WireType::LengthDelimited)));
        assert_eq!(r.read_string().unwrap(), "com.android.art");

        assert_eq!(r.read_tag().unwrap(), Some((2, WireType::Varint)));
        assert_eq!(r.read_i64().unwrap(), -42);

        assert_eq!(r.read_tag().unwrap(), Some((3, WireType::Varint)));
        assert_eq!(r.read_i32().unwrap(), -7);

        assert_eq!(r.read_tag().unwrap(), Some((4, WireType::Varint)));
        assert_eq!(r.read_u32().unwrap(), 999);

        assert_eq!(r.read_tag().unwrap(), Some((5, WireType::Varint)));
        assert_eq!(r.read_varint().unwrap(), 123_456_789_012);

        assert_eq!(r.read_tag().unwrap(), Some((6, WireType::Varint)));
        assert!(r.read_bool().unwrap());

        assert_eq!(r.read_tag().unwrap(), Some((7, WireType::Fixed32)));
        assert_eq!(r.read_fixed32().unwrap(), 0xDEAD_BEEF);

        assert_eq!(r.read_tag().unwrap(), Some((8, WireType::Fixed64)));
        assert_eq!(r.read_fixed64().unwrap(), 0x0123_4567_89AB_CDEF);

        assert_eq!(r.read_tag().unwrap(), Some((9, WireType::LengthDelimited)));
        assert_eq!(r.read_bytes().unwrap(), &[0xDE, 0xAD, 0x00, 0xFF]);

        assert_eq!(r.read_tag().unwrap(), Some((10, WireType::LengthDelimited)));
        assert_eq!(r.read_bytes().unwrap(), &[0x08, 0x01]);

        assert_eq!(r.read_tag().unwrap(), None);
        assert!(r.is_eof());
    }

    #[test]
    fn test_skip_fields_and_error_handling() {
        let mut w = ProtoWriter::new();
        w.write_u64(1, 55);
        w.write_fixed64(2, 99);
        w.write_string(3, "skip_me");
        w.write_fixed32(4, 77);
        let buf = w.into_bytes();

        let mut r = ProtoReader::new(&buf);
        while let Some((_field, wt)) = r.read_tag().unwrap() {
            r.skip_field(wt).unwrap();
        }
        assert!(r.is_eof());

        // Overlong varint (> 64 bits)
        let bad_varint = [0x80u8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
        assert!(ProtoReader::new(&bad_varint).read_varint().is_err());

        // Truncated varint
        let trunc_varint = [0x80u8, 0x80];
        assert!(ProtoReader::new(&trunc_varint).read_varint().is_err());

        // Invalid wire type 3
        let bad_wt = [0x0Bu8]; // field 1, wire type 3
        assert!(ProtoReader::new(&bad_wt).read_tag().is_err());

        // Zero field number
        let zero_field = [0x00u8];
        assert!(ProtoReader::new(&zero_field).read_tag().is_err());

        // Truncated length-delimited
        let trunc_bytes = [0x0Au8, 0x05, b'a', b'b'];
        let mut r2 = ProtoReader::new(&trunc_bytes);
        let _ = r2.read_tag().unwrap();
        assert!(r2.read_bytes().is_err());
    }
}
