// Copyright (C) 2026 The Android Open Source Project / Yasvara OS
//
// Android 17 APEX protobuf message definitions, codecs, and JSON manifest
// fallback (`apex_manifest.proto`, `session_state.proto`,
// `apex_image_list.proto`, `apex_storage_metadata.proto`).
// Zero external crates; pure `std` + `proto_wire`.

use crate::constants::{ApexError, ApexResult};
use crate::proto_wire::{ProtoReader, ProtoWriter, WireType};

// ============================================================================
// apex_manifest.proto
// ============================================================================

/// `apex.proto.ApexManifest.CompressedApexMetadata`
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompressedApexMetadata {
    /// Field 1: `string originalApexDigest`
    pub original_apex_digest: String,
}

/// `apex.proto.ApexManifest` (field tags 1..=16 matching `apex_manifest.proto`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApexManifest {
    /// Field 1: `string name`
    pub name: String,
    /// Field 2: `int64 version`
    pub version: i64,
    /// Field 3: `string preInstallHook`
    pub pre_install_hook: String,
    /// Field 4: `string postInstallHook` (deprecated)
    pub post_install_hook: String,
    /// Field 5: `string versionName`
    pub version_name: String,
    /// Field 6: `bool noCode`
    pub no_code: bool,
    /// Field 7: `repeated string provideNativeLibs`
    pub provide_native_libs: Vec<String>,
    /// Field 8: `repeated string requireNativeLibs`
    pub require_native_libs: Vec<String>,
    /// Field 9: `repeated string jniLibs`
    pub jni_libs: Vec<String>,
    /// Field 10: `repeated string requireSharedApexLibs` (deprecated)
    pub require_shared_apex_libs: Vec<String>,
    /// Field 11: `bool provideSharedApexLibs` (deprecated)
    pub provide_shared_apex_libs: bool,
    /// Field 12: `CompressedApexMetadata capexMetadata`
    pub capex_metadata: Option<CompressedApexMetadata>,
    /// Field 13: `bool supportsRebootlessUpdate`
    pub supports_rebootless_update: bool,
    /// Field 14: `string vndkVersion`
    pub vndk_version: String,
    /// Field 15: `bool vendorBootstrap` (deprecated)
    pub vendor_bootstrap: bool,
    /// Field 16: `bool bootstrap`
    pub bootstrap: bool,
}

/// Validates an APEX package name according to AOSP `ValidateApexName`.
pub fn validate_apex_name(name: &str) -> ApexResult<()> {
    if name.is_empty() {
        return Err(ApexError::new(
            "Missing required field \"name\" from APEX manifest.",
        ));
    }
    if name == "." || name == ".." {
        return Err(ApexError::new("APEX name can't be \".\" or \"..\""));
    }
    for c in name.chars() {
        if !c.is_ascii_alphanumeric() && c != '_' && c != '.' {
            return Err(ApexError::new(format!(
                "APEX name {} contains invalid character: {}",
                name, c
            )));
        }
    }
    Ok(())
}

fn parse_capex_metadata(data: &[u8]) -> ApexResult<CompressedApexMetadata> {
    let mut r = ProtoReader::new(data);
    let mut meta = CompressedApexMetadata::default();
    while let Some((field, wt)) = r.read_tag()? {
        match (field, wt) {
            (1, WireType::LengthDelimited) => {
                meta.original_apex_digest = r.read_string()?;
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(meta)
}

fn encode_capex_metadata(meta: &CompressedApexMetadata) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    if !meta.original_apex_digest.is_empty() {
        w.write_string(1, &meta.original_apex_digest);
    }
    w.into_bytes()
}

/// Parses an `ApexManifest` from binary protobuf (`apex_manifest.pb`) or JSON
/// fallback (`apex_manifest.json` when starting with `{`).
pub fn parse_apex_manifest(data: &[u8]) -> ApexResult<ApexManifest> {
    let trimmed_start = data
        .iter()
        .position(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'));

    let manifest = match trimmed_start {
        Some(idx) if data[idx] == b'{' => {
            let text = std::str::from_utf8(data).map_err(|e| {
                ApexError::new(format!("Invalid UTF-8 in JSON APEX manifest: {}", e))
            })?;
            parse_apex_manifest_json(text)?
        }
        _ => parse_apex_manifest_pb(data)?,
    };

    validate_apex_name(&manifest.name)?;
    if manifest.version == 0 {
        return Err(ApexError::new(
            "Missing required field \"version\" from APEX manifest.",
        ));
    }
    Ok(manifest)
}

fn parse_apex_manifest_pb(data: &[u8]) -> ApexResult<ApexManifest> {
    let mut r = ProtoReader::new(data);
    let mut m = ApexManifest::default();

    while let Some((field, wt)) = r.read_tag()? {
        match (field, wt) {
            (1, WireType::LengthDelimited) => m.name = r.read_string()?,
            (2, WireType::Varint) => m.version = r.read_i64()?,
            (3, WireType::LengthDelimited) => m.pre_install_hook = r.read_string()?,
            (4, WireType::LengthDelimited) => m.post_install_hook = r.read_string()?,
            (5, WireType::LengthDelimited) => m.version_name = r.read_string()?,
            (6, WireType::Varint) => m.no_code = r.read_bool()?,
            (7, WireType::LengthDelimited) => m.provide_native_libs.push(r.read_string()?),
            (8, WireType::LengthDelimited) => m.require_native_libs.push(r.read_string()?),
            (9, WireType::LengthDelimited) => m.jni_libs.push(r.read_string()?),
            (10, WireType::LengthDelimited) => m.require_shared_apex_libs.push(r.read_string()?),
            (11, WireType::Varint) => m.provide_shared_apex_libs = r.read_bool()?,
            (12, WireType::LengthDelimited) => {
                let sub = r.read_bytes()?;
                m.capex_metadata = Some(parse_capex_metadata(sub)?);
            }
            (13, WireType::Varint) => m.supports_rebootless_update = r.read_bool()?,
            (14, WireType::LengthDelimited) => m.vndk_version = r.read_string()?,
            (15, WireType::Varint) => m.vendor_bootstrap = r.read_bool()?,
            (16, WireType::Varint) => m.bootstrap = r.read_bool()?,
            _ => r.skip_field(wt)?,
        }
    }
    Ok(m)
}

/// Encodes an `ApexManifest` into canonical proto3 binary wire format.
pub fn encode_apex_manifest(m: &ApexManifest) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    if !m.name.is_empty() {
        w.write_string(1, &m.name);
    }
    if m.version != 0 {
        w.write_i64(2, m.version);
    }
    if !m.pre_install_hook.is_empty() {
        w.write_string(3, &m.pre_install_hook);
    }
    if !m.post_install_hook.is_empty() {
        w.write_string(4, &m.post_install_hook);
    }
    if !m.version_name.is_empty() {
        w.write_string(5, &m.version_name);
    }
    if m.no_code {
        w.write_bool(6, true);
    }
    for lib in &m.provide_native_libs {
        w.write_string(7, lib);
    }
    for lib in &m.require_native_libs {
        w.write_string(8, lib);
    }
    for lib in &m.jni_libs {
        w.write_string(9, lib);
    }
    for lib in &m.require_shared_apex_libs {
        w.write_string(10, lib);
    }
    if m.provide_shared_apex_libs {
        w.write_bool(11, true);
    }
    if let Some(ref capex) = m.capex_metadata {
        let payload = encode_capex_metadata(capex);
        w.write_message(12, &payload);
    }
    if m.supports_rebootless_update {
        w.write_bool(13, true);
    }
    if !m.vndk_version.is_empty() {
        w.write_string(14, &m.vndk_version);
    }
    if m.vendor_bootstrap {
        w.write_bool(15, true);
    }
    if m.bootstrap {
        w.write_bool(16, true);
    }
    w.into_bytes()
}

// ============================================================================
// Minimal zero-dep JSON parser for legacy `apex_manifest.json` fallback
// ============================================================================

struct JsonScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonScanner<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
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
                "JSON manifest: expected '{}', found '{}' at byte {}",
                expected as char, b as char, self.pos
            ))),
            None => Err(ApexError::new(format!(
                "JSON manifest: unexpected EOF expecting '{}'",
                expected as char
            ))),
        }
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
                        return Err(ApexError::new("JSON manifest: truncated escape"));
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
                                // High surrogate: expect trailing \uXXXX low surrogate.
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
                                    "JSON manifest: invalid UTF-16 surrogate pair",
                                ));
                            }
                            let ch = char::from_u32(code as u32).ok_or_else(|| {
                                ApexError::new("JSON manifest: invalid unicode scalar")
                            })?;
                            out.push(ch);
                        }
                        other => {
                            return Err(ApexError::new(format!(
                                "JSON manifest: invalid escape '\\{}'",
                                other as char
                            )));
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(ApexError::new(
                        "JSON manifest: unescaped control character in string",
                    ));
                }
                _ => {
                    // Advance over UTF-8 sequence starting at pos - 1.
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len()
                        && self.bytes[self.pos] != b'"'
                        && self.bytes[self.pos] != b'\\'
                        && self.bytes[self.pos] >= 0x20
                    {
                        self.pos += 1;
                    }
                    let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| {
                        ApexError::new(format!("JSON manifest: invalid UTF-8: {}", e))
                    })?;
                    out.push_str(slice);
                }
            }
        }
        Err(ApexError::new("JSON manifest: unterminated string"))
    }

    fn parse_hex4(&mut self) -> ApexResult<u16> {
        if self.pos + 4 > self.bytes.len() {
            return Err(ApexError::new("JSON manifest: truncated \\u escape"));
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| ApexError::new("JSON manifest: non-ASCII \\u escape"))?;
        self.pos += 4;
        u16::from_str_radix(hex, 16)
            .map_err(|_| ApexError::new(format!("JSON manifest: invalid hex '{}'", hex)))
    }

    fn parse_i64(&mut self) -> ApexResult<i64> {
        self.skip_ws();
        if self.peek() == Some(b'"') {
            let s = self.parse_string()?;
            return s.parse::<i64>().map_err(|_| {
                ApexError::new(format!("JSON manifest: invalid integer string '{}'", s))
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
            return Err(ApexError::new("JSON manifest: expected integer"));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| ApexError::new("JSON manifest: invalid number"))?;
        s.parse::<i64>()
            .map_err(|_| ApexError::new(format!("JSON manifest: i64 overflow '{}'", s)))
    }

    fn parse_bool(&mut self) -> ApexResult<bool> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(ApexError::new("JSON manifest: expected boolean"))
        }
    }

    fn parse_string_array(&mut self) -> ApexResult<Vec<String>> {
        self.expect(b'[')?;
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(out);
        }
        loop {
            out.push(self.parse_string()?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(out);
                }
                _ => {
                    return Err(ApexError::new(
                        "JSON manifest: expected ',' or ']' in string array",
                    ));
                }
            }
        }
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
                                "JSON manifest: expected ',' or '}' skipping object",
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
                                "JSON manifest: expected ',' or ']' skipping array",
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
            _ => Err(ApexError::new("JSON manifest: unexpected token")),
        }
    }
}

fn parse_capex_metadata_json(sc: &mut JsonScanner<'_>) -> ApexResult<CompressedApexMetadata> {
    sc.expect(b'{')?;
    let mut meta = CompressedApexMetadata::default();
    if sc.peek() == Some(b'}') {
        sc.pos += 1;
        return Ok(meta);
    }
    loop {
        let key = sc.parse_string()?;
        sc.expect(b':')?;
        match key.as_str() {
            "originalApexDigest" | "original_apex_digest" => {
                meta.original_apex_digest = sc.parse_string()?;
            }
            _ => sc.skip_value()?,
        }
        match sc.peek() {
            Some(b',') => sc.pos += 1,
            Some(b'}') => {
                sc.pos += 1;
                return Ok(meta);
            }
            _ => {
                return Err(ApexError::new(
                    "JSON manifest: expected ',' or '}' in capexMetadata",
                ));
            }
        }
    }
}

fn parse_apex_manifest_json(text: &str) -> ApexResult<ApexManifest> {
    let mut sc = JsonScanner::new(text);
    sc.expect(b'{')?;
    let mut m = ApexManifest::default();

    if sc.peek() == Some(b'}') {
        sc.pos += 1;
    } else {
        loop {
            let key = sc.parse_string()?;
            sc.expect(b':')?;
            match key.as_str() {
                "name" => m.name = sc.parse_string()?,
                "version" => m.version = sc.parse_i64()?,
                "preInstallHook" | "pre_install_hook" => m.pre_install_hook = sc.parse_string()?,
                "postInstallHook" | "post_install_hook" => m.post_install_hook = sc.parse_string()?,
                "versionName" | "version_name" => m.version_name = sc.parse_string()?,
                "noCode" | "no_code" => m.no_code = sc.parse_bool()?,
                "provideNativeLibs" | "provide_native_libs" => {
                    m.provide_native_libs = sc.parse_string_array()?;
                }
                "requireNativeLibs" | "require_native_libs" => {
                    m.require_native_libs = sc.parse_string_array()?;
                }
                "jniLibs" | "jni_libs" => {
                    m.jni_libs = sc.parse_string_array()?;
                }
                "requireSharedApexLibs" | "require_shared_apex_libs" => {
                    m.require_shared_apex_libs = sc.parse_string_array()?;
                }
                "provideSharedApexLibs" | "provide_shared_apex_libs" => {
                    m.provide_shared_apex_libs = sc.parse_bool()?;
                }
                "capexMetadata" | "capex_metadata" => {
                    if sc.peek() == Some(b'n') {
                        sc.skip_value()?;
                        m.capex_metadata = None;
                    } else {
                        m.capex_metadata = Some(parse_capex_metadata_json(&mut sc)?);
                    }
                }
                "supportsRebootlessUpdate" | "supports_rebootless_update" => {
                    m.supports_rebootless_update = sc.parse_bool()?;
                }
                "vndkVersion" | "vndk_version" => m.vndk_version = sc.parse_string()?,
                "vendorBootstrap" | "vendor_bootstrap" => m.vendor_bootstrap = sc.parse_bool()?,
                "bootstrap" => m.bootstrap = sc.parse_bool()?,
                _ => sc.skip_value()?,
            }
            match sc.peek() {
                Some(b',') => sc.pos += 1,
                Some(b'}') => {
                    sc.pos += 1;
                    break;
                }
                _ => {
                    return Err(ApexError::new(
                        "JSON manifest: expected ',' or '}' at top level",
                    ));
                }
            }
        }
    }

    sc.skip_ws();
    if sc.pos != sc.bytes.len() {
        return Err(ApexError::new("JSON manifest: trailing data after '}'"));
    }
    Ok(m)
}

// ============================================================================
// session_state.proto
// ============================================================================

/// `apex.proto.SessionState.State` (values 0..=8 matching `session_state.proto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum SessionStateEnum {
    #[default]
    Unknown = 0,
    Verified = 1,
    Staged = 2,
    Activated = 3,
    ActivationFailed = 4,
    Success = 5,
    RevertInProgress = 6,
    Reverted = 7,
    RevertFailed = 8,
}

impl SessionStateEnum {
    #[inline]
    pub fn from_i32(v: i32) -> Self {
        match v {
            0 => SessionStateEnum::Unknown,
            1 => SessionStateEnum::Verified,
            2 => SessionStateEnum::Staged,
            3 => SessionStateEnum::Activated,
            4 => SessionStateEnum::ActivationFailed,
            5 => SessionStateEnum::Success,
            6 => SessionStateEnum::RevertInProgress,
            7 => SessionStateEnum::Reverted,
            8 => SessionStateEnum::RevertFailed,
            _ => SessionStateEnum::Unknown,
        }
    }

    #[inline]
    pub fn as_i32(self) -> i32 {
        self as i32
    }

    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            SessionStateEnum::Unknown => "UNKNOWN",
            SessionStateEnum::Verified => "VERIFIED",
            SessionStateEnum::Staged => "STAGED",
            SessionStateEnum::Activated => "ACTIVATED",
            SessionStateEnum::ActivationFailed => "ACTIVATION_FAILED",
            SessionStateEnum::Success => "SUCCESS",
            SessionStateEnum::RevertInProgress => "REVERT_IN_PROGRESS",
            SessionStateEnum::Reverted => "REVERTED",
            SessionStateEnum::RevertFailed => "REVERT_FAILED",
        }
    }
}

/// `apex.proto.SessionState` (field tags 1..=12 matching `session_state.proto`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionStateProto {
    /// Field 1: `int32 id`
    pub id: i32,
    /// Field 2: `State state`
    pub state: SessionStateEnum,
    /// Field 3: `repeated int32 child_session_ids`
    pub child_session_ids: Vec<i32>,
    /// Field 4: `string expected_build_fingerprint`
    pub build_fingerprint: String,
    /// Field 5: `bool rollback_enabled`
    pub rollback_enabled: bool,
    /// Field 6: `bool is_rollback`
    pub is_rollback: bool,
    /// Field 7: `int32 rollback_id`
    pub rollback_id: i32,
    /// Field 8: `string crashing_native_process`
    pub crashing_native_process: String,
    /// Field 9: `repeated string apex_names`
    pub apex_names: Vec<String>,
    /// Field 10: `string error_message`
    pub error_message: String,
    /// Field 11: `repeated string apex_file_hashes`
    pub apex_file_hashes: Vec<String>,
    /// Field 12: `repeated string apex_images`
    pub apex_images: Vec<String>,
}

/// Parses a binary protobuf `SessionState` message.
pub fn parse_session_state(data: &[u8]) -> ApexResult<SessionStateProto> {
    let mut r = ProtoReader::new(data);
    let mut s = SessionStateProto::default();

    while let Some((field, wt)) = r.read_tag()? {
        match (field, wt) {
            (1, WireType::Varint) => s.id = r.read_i32()?,
            (2, WireType::Varint) => s.state = SessionStateEnum::from_i32(r.read_i32()?),
            (3, WireType::Varint) => s.child_session_ids.push(r.read_i32()?),
            (3, WireType::LengthDelimited) => {
                // Proto3 packed repeated int32
                let packed = r.read_bytes()?;
                let mut pr = ProtoReader::new(packed);
                while !pr.is_eof() {
                    s.child_session_ids.push(pr.read_i32()?);
                }
            }
            (4, WireType::LengthDelimited) => s.build_fingerprint = r.read_string()?,
            (5, WireType::Varint) => s.rollback_enabled = r.read_bool()?,
            (6, WireType::Varint) => s.is_rollback = r.read_bool()?,
            (7, WireType::Varint) => s.rollback_id = r.read_i32()?,
            (8, WireType::LengthDelimited) => s.crashing_native_process = r.read_string()?,
            (9, WireType::LengthDelimited) => s.apex_names.push(r.read_string()?),
            (10, WireType::LengthDelimited) => s.error_message = r.read_string()?,
            (11, WireType::LengthDelimited) => s.apex_file_hashes.push(r.read_string()?),
            (12, WireType::LengthDelimited) => s.apex_images.push(r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    Ok(s)
}

/// Encodes a `SessionStateProto` into canonical proto3 binary wire format.
pub fn encode_session_state(s: &SessionStateProto) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    if s.id != 0 {
        w.write_i32(1, s.id);
    }
    if s.state != SessionStateEnum::Unknown {
        w.write_i32(2, s.state.as_i32());
    }
    if !s.child_session_ids.is_empty() {
        // Proto3 packs repeated scalar numeric fields by default.
        let mut packed = ProtoWriter::with_capacity(s.child_session_ids.len() * 4);
        for &cid in &s.child_session_ids {
            packed.write_varint((cid as i64) as u64);
        }
        w.write_bytes(3, packed.as_bytes());
    }
    if !s.build_fingerprint.is_empty() {
        w.write_string(4, &s.build_fingerprint);
    }
    if s.rollback_enabled {
        w.write_bool(5, true);
    }
    if s.is_rollback {
        w.write_bool(6, true);
    }
    if s.rollback_id != 0 {
        w.write_i32(7, s.rollback_id);
    }
    if !s.crashing_native_process.is_empty() {
        w.write_string(8, &s.crashing_native_process);
    }
    for name in &s.apex_names {
        w.write_string(9, name);
    }
    if !s.error_message.is_empty() {
        w.write_string(10, &s.error_message);
    }
    for hash in &s.apex_file_hashes {
        w.write_string(11, hash);
    }
    for img in &s.apex_images {
        w.write_string(12, img);
    }
    w.into_bytes()
}

// ============================================================================
// apex_image_list.proto
// ============================================================================

/// `apex.proto.ApexImageList.Entry`
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApexImageListEntry {
    /// Field 1: `string image_name`
    pub image_name: String,
    /// Field 2: `string apex_name`
    pub apex_name: String,
}

/// `apex.proto.ApexImageList`
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApexImageListProto {
    /// Field 1: `repeated Entry entries`
    pub entries: Vec<ApexImageListEntry>,
}

fn parse_image_list_entry(data: &[u8]) -> ApexResult<ApexImageListEntry> {
    let mut r = ProtoReader::new(data);
    let mut entry = ApexImageListEntry::default();
    while let Some((field, wt)) = r.read_tag()? {
        match (field, wt) {
            (1, WireType::LengthDelimited) => entry.image_name = r.read_string()?,
            (2, WireType::LengthDelimited) => entry.apex_name = r.read_string()?,
            _ => r.skip_field(wt)?,
        }
    }
    Ok(entry)
}

/// Parses a binary protobuf `ApexImageList` message.
pub fn parse_apex_image_list(data: &[u8]) -> ApexResult<ApexImageListProto> {
    let mut r = ProtoReader::new(data);
    let mut list = ApexImageListProto::default();
    while let Some((field, wt)) = r.read_tag()? {
        match (field, wt) {
            (1, WireType::LengthDelimited) => {
                let sub = r.read_bytes()?;
                list.entries.push(parse_image_list_entry(sub)?);
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(list)
}

/// Encodes an `ApexImageListProto` into binary protobuf wire format.
pub fn encode_apex_image_list(list: &ApexImageListProto) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    for entry in &list.entries {
        let mut ew = ProtoWriter::new();
        if !entry.image_name.is_empty() {
            ew.write_string(1, &entry.image_name);
        }
        if !entry.apex_name.is_empty() {
            ew.write_string(2, &entry.apex_name);
        }
        w.write_message(1, ew.as_bytes());
    }
    w.into_bytes()
}

// ============================================================================
// apex_storage_metadata.proto
// ============================================================================

/// `apex.proto.ApexStorageMetadata.Extent`
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StorageExtent {
    /// Field 1: `fixed64 offset`
    pub offset: u64,
    /// Field 2: `fixed64 length`
    pub length: u64,
}

/// `apex.proto.ApexStorageMetadata.ApexImageInfo`
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApexStorageImageInfo {
    /// Field 1: `string image_name`
    pub image_name: String,
    /// Field 2: `repeated Extent extents`
    pub extents: Vec<StorageExtent>,
    /// Field 3: `fixed64 mtime`
    pub mtime: u64,
}

/// `apex.proto.ApexStorageMetadata`
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApexStorageMetadataProto {
    /// Field 1: `repeated ApexImageInfo images`
    pub images: Vec<ApexStorageImageInfo>,
    /// Field 2: `fixed64 allocation_alignment`
    pub allocation_alignment: u64,
    /// Field 3: `repeated string deleted_images`
    pub deleted_images: Vec<String>,
    /// Field 4: `string data_bdev`
    pub data_bdev: String,
}

fn parse_storage_extent(data: &[u8]) -> ApexResult<StorageExtent> {
    let mut r = ProtoReader::new(data);
    let mut ext = StorageExtent::default();
    while let Some((field, wt)) = r.read_tag()? {
        match (field, wt) {
            (1, WireType::Fixed64) => ext.offset = r.read_fixed64()?,
            (2, WireType::Fixed64) => ext.length = r.read_fixed64()?,
            _ => r.skip_field(wt)?,
        }
    }
    Ok(ext)
}

fn parse_storage_image_info(data: &[u8]) -> ApexResult<ApexStorageImageInfo> {
    let mut r = ProtoReader::new(data);
    let mut info = ApexStorageImageInfo::default();
    while let Some((field, wt)) = r.read_tag()? {
        match (field, wt) {
            (1, WireType::LengthDelimited) => info.image_name = r.read_string()?,
            (2, WireType::LengthDelimited) => {
                let sub = r.read_bytes()?;
                info.extents.push(parse_storage_extent(sub)?);
            }
            (3, WireType::Fixed64) => info.mtime = r.read_fixed64()?,
            _ => r.skip_field(wt)?,
        }
    }
    Ok(info)
}

/// Parses a binary protobuf `ApexStorageMetadata` message.
pub fn parse_storage_metadata(data: &[u8]) -> ApexResult<ApexStorageMetadataProto> {
    let mut r = ProtoReader::new(data);
    let mut meta = ApexStorageMetadataProto::default();
    while let Some((field, wt)) = r.read_tag()? {
        match (field, wt) {
            (1, WireType::LengthDelimited) => {
                let sub = r.read_bytes()?;
                meta.images.push(parse_storage_image_info(sub)?);
            }
            (2, WireType::Fixed64) => meta.allocation_alignment = r.read_fixed64()?,
            (3, WireType::LengthDelimited) => meta.deleted_images.push(r.read_string()?),
            (4, WireType::LengthDelimited) => meta.data_bdev = r.read_string()?,
            _ => r.skip_field(wt)?,
        }
    }
    Ok(meta)
}

/// Encodes an `ApexStorageMetadataProto` into binary protobuf wire format.
pub fn encode_storage_metadata(meta: &ApexStorageMetadataProto) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    for img in &meta.images {
        let mut iw = ProtoWriter::new();
        if !img.image_name.is_empty() {
            iw.write_string(1, &img.image_name);
        }
        for ext in &img.extents {
            let mut ew = ProtoWriter::with_capacity(18);
            if ext.offset != 0 {
                ew.write_fixed64(1, ext.offset);
            }
            if ext.length != 0 {
                ew.write_fixed64(2, ext.length);
            }
            iw.write_message(2, ew.as_bytes());
        }
        if img.mtime != 0 {
            iw.write_fixed64(3, img.mtime);
        }
        w.write_message(1, iw.as_bytes());
    }
    if meta.allocation_alignment != 0 {
        w.write_fixed64(2, meta.allocation_alignment);
    }
    for del in &meta.deleted_images {
        w.write_string(3, del);
    }
    if !meta.data_bdev.is_empty() {
        w.write_string(4, &meta.data_bdev);
    }
    w.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_apex_manifest_pb_roundtrip() {
        let m = ApexManifest {
            name: "com.android.art".to_string(),
            version: 370_000_000,
            pre_install_hook: "bin/pre".to_string(),
            post_install_hook: "bin/post".to_string(),
            version_name: "37.0.0".to_string(),
            no_code: false,
            provide_native_libs: vec!["libart.so".to_string(), "libdexfile.so".to_string()],
            require_native_libs: vec!["libc.so".to_string()],
            jni_libs: vec!["libjavacore.so".to_string()],
            require_shared_apex_libs: vec!["libshared.so".to_string()],
            provide_shared_apex_libs: true,
            capex_metadata: Some(CompressedApexMetadata {
                original_apex_digest: "deadbeef01234567".to_string(),
            }),
            supports_rebootless_update: true,
            vndk_version: "37".to_string(),
            vendor_bootstrap: false,
            bootstrap: true,
        };
        let encoded = encode_apex_manifest(&m);
        let decoded = parse_apex_manifest(&encoded).unwrap();
        assert_eq!(decoded, m);
    }

    #[test]
    fn test_apex_manifest_json_fallback() {
        let json = br#"{
            "name": "com.android.tzdata",
            "version": 1700,
            "versionName": "17.0",
            "noCode": true,
            "provideNativeLibs": ["libfoo.so"],
            "supportsRebootlessUpdate": true,
            "capexMetadata": { "originalApexDigest": "abcdef" },
            "bootstrap": true,
            "unknownFutureField": [1, 2, {"a": true}]
        }"#;
        let m = parse_apex_manifest(json).unwrap();
        assert_eq!(m.name, "com.android.tzdata");
        assert_eq!(m.version, 1700);
        assert_eq!(m.version_name, "17.0");
        assert!(m.no_code);
        assert_eq!(m.provide_native_libs, vec!["libfoo.so"]);
        assert!(m.supports_rebootless_update);
        assert_eq!(
            m.capex_metadata,
            Some(CompressedApexMetadata {
                original_apex_digest: "abcdef".to_string()
            })
        );
        assert!(m.bootstrap);
    }

    #[test]
    fn test_apex_manifest_validation() {
        // Missing name
        let bad_no_name = encode_apex_manifest(&ApexManifest {
            version: 1,
            ..Default::default()
        });
        assert!(parse_apex_manifest(&bad_no_name).is_err());

        // Missing version
        let bad_no_ver = encode_apex_manifest(&ApexManifest {
            name: "com.android.ok".to_string(),
            version: 0,
            ..Default::default()
        });
        assert!(parse_apex_manifest(&bad_no_ver).is_err());

        // Invalid path traversal name
        let bad_dot = encode_apex_manifest(&ApexManifest {
            name: "..".to_string(),
            version: 1,
            ..Default::default()
        });
        assert!(parse_apex_manifest(&bad_dot).is_err());
    }

    #[test]
    fn test_session_state_roundtrip_and_enum() {
        assert_eq!(SessionStateEnum::from_i32(0), SessionStateEnum::Unknown);
        assert_eq!(SessionStateEnum::from_i32(1), SessionStateEnum::Verified);
        assert_eq!(SessionStateEnum::from_i32(2), SessionStateEnum::Staged);
        assert_eq!(SessionStateEnum::from_i32(3), SessionStateEnum::Activated);
        assert_eq!(
            SessionStateEnum::from_i32(4),
            SessionStateEnum::ActivationFailed
        );
        assert_eq!(SessionStateEnum::from_i32(5), SessionStateEnum::Success);
        assert_eq!(
            SessionStateEnum::from_i32(6),
            SessionStateEnum::RevertInProgress
        );
        assert_eq!(SessionStateEnum::from_i32(7), SessionStateEnum::Reverted);
        assert_eq!(
            SessionStateEnum::from_i32(8),
            SessionStateEnum::RevertFailed
        );
        assert_eq!(SessionStateEnum::from_i32(99), SessionStateEnum::Unknown);
        assert_eq!(SessionStateEnum::Staged.as_str(), "STAGED");
        assert_eq!(SessionStateEnum::Verified.as_i32(), 1);

        let state = SessionStateProto {
            id: 1042,
            state: SessionStateEnum::Staged,
            child_session_ids: vec![1043, 1044],
            build_fingerprint: "yasvara/onyx/onyx:17/BP3A/1:user/release-keys".to_string(),
            rollback_enabled: true,
            is_rollback: false,
            rollback_id: 77,
            crashing_native_process: String::new(),
            apex_names: vec!["com.android.art".to_string()],
            error_message: String::new(),
            apex_file_hashes: vec!["0123abcd".to_string()],
            apex_images: vec!["com.android.art@1.apex".to_string()],
        };
        let encoded = encode_session_state(&state);
        let decoded = parse_session_state(&encoded).unwrap();
        assert_eq!(decoded, state);
    }

    #[test]
    fn test_apex_image_list_roundtrip() {
        let list = ApexImageListProto {
            entries: vec![
                ApexImageListEntry {
                    image_name: "img_001.apex".to_string(),
                    apex_name: "com.android.art".to_string(),
                },
                ApexImageListEntry {
                    image_name: "img_002.apex".to_string(),
                    apex_name: "com.android.runtime".to_string(),
                },
            ],
        };
        let encoded = encode_apex_image_list(&list);
        let decoded = parse_apex_image_list(&encoded).unwrap();
        assert_eq!(decoded, list);
    }

    #[test]
    fn test_storage_metadata_roundtrip() {
        let meta = ApexStorageMetadataProto {
            images: vec![ApexStorageImageInfo {
                image_name: "img_001.apex".to_string(),
                extents: vec![
                    StorageExtent {
                        offset: 4096,
                        length: 65536,
                    },
                    StorageExtent {
                        offset: 131072,
                        length: 4096,
                    },
                ],
                mtime: 1_760_000_000,
            }],
            allocation_alignment: 4096,
            deleted_images: vec!["old_img.apex".to_string()],
            data_bdev: "/dev/block/by-name/userdata".to_string(),
        };
        let encoded = encode_storage_metadata(&meta);
        let decoded = parse_storage_metadata(&encoded).unwrap();
        assert_eq!(decoded, meta);
    }
}
