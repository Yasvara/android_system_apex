// Copyright (C) 2026 The Android Open Source Project / Yasvara OS
//
// Brand-new APEX blocklist JSON parser and version matcher matching
// `apex_blocklist.proto`, `apex_blocklist.cpp`, and
// `apexd_brand_new_verifier.cpp`.
// Pure `std`, zero external crates.

use std::fs;

use crate::constants::{ApexError, ApexResult};

/// Single blocked APEX entry (`apex.proto.ApexBlocklist.ApexItem`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedApex {
    pub name: String,
    pub version: i64,
}

/// Parsed brand-new APEX blocklist (`apex.proto.ApexBlocklist`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApexBlocklist {
    pub blocked_apex: Vec<BlockedApex>,
}

impl ApexBlocklist {
    /// Returns `true` if `(name, version)` is blocked.
    ///
    /// Matches AOSP `apex_blocklist.proto` and `apexd_brand_new_verifier.cpp`:
    /// any version equal to or lower than the blocklisted version is blocked.
    #[inline]
    pub fn is_blocked(&self, name: &str, version: i64) -> bool {
        self.blocked_apex
            .iter()
            .any(|b| b.name == name && version <= b.version)
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, expected: u8) -> ApexResult<()> {
        self.skip_ws();
        match self.bytes.get(self.pos).copied() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(ApexError::new(format!(
                "Can't parse APEX blocklist: expected '{}', found '{}' at byte {}",
                expected as char, b as char, self.pos
            ))),
            None => Err(ApexError::new(format!(
                "Can't parse APEX blocklist: unexpected EOF expecting '{}'",
                expected as char
            ))),
        }
    }

    fn parse_hex4(&mut self) -> ApexResult<u16> {
        if self.pos + 4 > self.bytes.len() {
            return Err(ApexError::new(
                "Can't parse APEX blocklist: truncated \\u escape",
            ));
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| ApexError::new("Can't parse APEX blocklist: non-ASCII \\u escape"))?;
        self.pos += 4;
        u16::from_str_radix(hex, 16).map_err(|_| {
            ApexError::new(format!(
                "Can't parse APEX blocklist: invalid hex '{}'",
                hex
            ))
        })
    }

    fn parse_string(&mut self) -> ApexResult<String> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err(ApexError::new(
                            "Can't parse APEX blocklist: truncated escape",
                        ));
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.pos + 2 <= self.bytes.len()
                                    && self.bytes[self.pos] == b'\\'
                                    && self.bytes[self.pos + 1] == b'u'
                                {
                                    self.pos += 2;
                                    let low = self.parse_hex4()?;
                                    if (0xDC00..=0xDFFF).contains(&low) {
                                        let cp = 0x10000
                                            + (((code as u32 - 0xD800) << 10)
                                                | (low as u32 - 0xDC00));
                                        if let Some(ch) = char::from_u32(cp) {
                                            out.push(ch);
                                            continue;
                                        }
                                    }
                                }
                                return Err(ApexError::new(
                                    "Can't parse APEX blocklist: invalid UTF-16 surrogate pair",
                                ));
                            }
                            let ch = char::from_u32(code as u32).ok_or_else(|| {
                                ApexError::new("Can't parse APEX blocklist: invalid unicode")
                            })?;
                            out.push(ch);
                        }
                        other => {
                            return Err(ApexError::new(format!(
                                "Can't parse APEX blocklist: invalid escape '\\{}'",
                                other as char
                            )));
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(ApexError::new(
                        "Can't parse APEX blocklist: unescaped control character",
                    ));
                }
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len()
                        && self.bytes[self.pos] != b'"'
                        && self.bytes[self.pos] != b'\\'
                        && self.bytes[self.pos] >= 0x20
                    {
                        self.pos += 1;
                    }
                    let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| {
                        ApexError::new(format!("Can't parse APEX blocklist: invalid UTF-8: {}", e))
                    })?;
                    out.push_str(slice);
                }
            }
        }
        Err(ApexError::new(
            "Can't parse APEX blocklist: unterminated string",
        ))
    }

    fn parse_i64(&mut self) -> ApexResult<i64> {
        self.skip_ws();
        // Protobuf JSON permits int64 encoded as either JSON string or number.
        if self.peek() == Some(b'"') {
            let s = self.parse_string()?;
            return s.parse::<i64>().map_err(|_| {
                ApexError::new(format!(
                    "Can't parse APEX blocklist: invalid integer '{}'",
                    s
                ))
            });
        }
        let start = self.pos;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(ApexError::new(
                "Can't parse APEX blocklist: expected integer for version",
            ));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| ApexError::new("Can't parse APEX blocklist: invalid number"))?;
        s.parse::<i64>().map_err(|_| {
            ApexError::new(format!("Can't parse APEX blocklist: i64 overflow '{}'", s))
        })
    }

    fn skip_value(&mut self) -> ApexResult<()> {
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    let _ = self.parse_string()?;
                    self.expect(b':')?;
                    self.skip_value()?;
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => {
                            return Err(ApexError::new(
                                "Can't parse APEX blocklist: expected ',' or '}'",
                            ));
                        }
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value()?;
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => {
                            return Err(ApexError::new(
                                "Can't parse APEX blocklist: expected ',' or ']'",
                            ));
                        }
                    }
                }
            }
            Some(b't') if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(())
            }
            Some(b'f') if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(())
            }
            Some(b'n') if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(())
            }
            Some(b'-') | Some(b'0'..=b'9') => {
                if self.bytes[self.pos] == b'-' {
                    self.pos += 1;
                }
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
                    self.pos += 1;
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                }
                if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'e' | b'E') {
                    self.pos += 1;
                    if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
                        self.pos += 1;
                    }
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                }
                Ok(())
            }
            _ => Err(ApexError::new(
                "Can't parse APEX blocklist: unexpected JSON token",
            )),
        }
    }

    fn parse_blocked_item(&mut self) -> ApexResult<BlockedApex> {
        self.expect(b'{')?;
        let mut name = String::new();
        let mut version: i64 = 0;

        if self.peek() == Some(b'}') {
            self.pos += 1;
        } else {
            loop {
                let key = self.parse_string()?;
                self.expect(b':')?;
                match key.as_str() {
                    "name" => name = self.parse_string()?,
                    "version" => version = self.parse_i64()?,
                    _ => self.skip_value()?,
                }
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => {
                        self.pos += 1;
                        break;
                    }
                    _ => {
                        return Err(ApexError::new(
                            "Can't parse APEX blocklist: expected ',' or '}' in item",
                        ));
                    }
                }
            }
        }

        if name.is_empty() {
            return Err(ApexError::new(
                "Missing required field \"name\" from APEX blocklist.",
            ));
        }
        if version <= 0 {
            return Err(ApexError::new(
                "Missing positive value for field \"version\" from APEX blocklist.",
            ));
        }
        Ok(BlockedApex { name, version })
    }
}

/// Parses an `ApexBlocklist` from JSON (e.g. `{"blocked_apex": [{"name": "...", "version": 1}]}`).
///
/// Mirrors AOSP `ParseBlocklist`: ignores unknown fields and validates that
/// every entry has a non-empty `name` and positive `version`.
pub fn parse_blocklist_json(json_str: &str) -> ApexResult<ApexBlocklist> {
    let mut p = JsonParser::new(json_str);
    p.expect(b'{')?;
    let mut list = ApexBlocklist::default();

    if p.peek() == Some(b'}') {
        p.pos += 1;
    } else {
        loop {
            let key = p.parse_string()?;
            p.expect(b':')?;
            match key.as_str() {
                "blocked_apex" | "blockedApex" => {
                    p.expect(b'[')?;
                    if p.peek() == Some(b']') {
                        p.pos += 1;
                    } else {
                        loop {
                            list.blocked_apex.push(p.parse_blocked_item()?);
                            match p.peek() {
                                Some(b',') => p.pos += 1,
                                Some(b']') => {
                                    p.pos += 1;
                                    break;
                                }
                                _ => {
                                    return Err(ApexError::new(
                                        "Can't parse APEX blocklist: expected ',' or ']' in array",
                                    ));
                                }
                            }
                        }
                    }
                }
                _ => p.skip_value()?,
            }
            match p.peek() {
                Some(b',') => p.pos += 1,
                Some(b'}') => {
                    p.pos += 1;
                    break;
                }
                _ => {
                    return Err(ApexError::new(
                        "Can't parse APEX blocklist: expected ',' or '}' at top level",
                    ));
                }
            }
        }
    }

    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(ApexError::new(
            "Can't parse APEX blocklist: trailing characters after JSON object",
        ));
    }
    Ok(list)
}

/// Reads and parses an `ApexBlocklist` JSON file from disk.
pub fn load_blocklist(path: &str) -> ApexResult<ApexBlocklist> {
    let content = fs::read_to_string(path)
        .map_err(|e| ApexError::new(format!("Failed to read blocklist file {}: {}", path, e)))?;
    parse_blocklist_json(&content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_valid_blocklist_and_semantics() {
        let json = r#"{
            "blocked_apex": [
                {
                    "name": "com.android.apex.brand.new",
                    "version": 5,
                    "ignoredField": { "nested": [1, true, null] }
                },
                {
                    "name": "com.example.string_ver",
                    "version": "10"
                }
            ],
            "unknownTopLevel": "ignored"
        }"#;
        let bl = parse_blocklist_json(json).unwrap();
        assert_eq!(bl.blocked_apex.len(), 2);
        assert_eq!(bl.blocked_apex[0].name, "com.android.apex.brand.new");
        assert_eq!(bl.blocked_apex[0].version, 5);
        assert_eq!(bl.blocked_apex[1].version, 10);

        // Exact AOSP semantics: version <= blocked_version is blocked.
        assert!(bl.is_blocked("com.android.apex.brand.new", 1));
        assert!(bl.is_blocked("com.android.apex.brand.new", 5));
        assert!(!bl.is_blocked("com.android.apex.brand.new", 6));
        assert!(!bl.is_blocked("com.android.other", 1));
    }

    #[test]
    fn test_parse_empty_blocklist() {
        let bl = parse_blocklist_json(r#"{}"#).unwrap();
        assert!(bl.blocked_apex.is_empty());

        let bl2 = parse_blocklist_json(r#"{"blocked_apex": []}"#).unwrap();
        assert!(bl2.blocked_apex.is_empty());
    }

    #[test]
    fn test_parse_invalid_blocklist_entries() {
        // Missing name
        assert!(parse_blocklist_json(r#"{"blocked_apex": [{"version": 1}]}"#).is_err());
        // Non-positive version
        assert!(parse_blocklist_json(r#"{"blocked_apex": [{"name": "a", "version": 0}]}"#).is_err());
        assert!(
            parse_blocklist_json(r#"{"blocked_apex": [{"name": "a", "version": -3}]}"#).is_err()
        );
        // Trailing garbage
        assert!(parse_blocklist_json(r#"{"blocked_apex": []} junk"#).is_err());
    }

    #[test]
    fn test_load_blocklist_from_file() {
        let dir = std::env::temp_dir().join(format!("apexd_bl_test_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blocklist.json");
        fs::write(
            &path,
            r#"{"blocked_apex": [{"name": "com.android.apex.brand.new", "version": 1}]}"#,
        )
        .unwrap();

        let bl = load_blocklist(path.to_str().unwrap()).unwrap();
        assert!(bl.is_blocked("com.android.apex.brand.new", 1));
        assert!(!bl.is_blocked("com.android.apex.brand.new", 2));

        let _ = fs::remove_dir_all(&dir);
    }
}
