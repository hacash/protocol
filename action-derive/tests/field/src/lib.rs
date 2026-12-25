//! Mock `field` for the action-derive integration tests. Mirrors the pinned
//! API surface the real (c1-ported) field crate provides: the old-trait
//! `Encode`/`Decode` pair with consumed-length `Decode`, the `Reader` cursor,
//! `ToJSON`/`FromJSON` with `JSONFormater`, the `Json` writer the generated
//! `to_json` targets, and the JSON engine entry points the macros emit
//! (`json_object_entries`, `json_split_array`, `json_expect_uint_text`).
//!
//! Simplified against the real crate where the macros cannot see it: the
//! engine validates structure and duplicates but not full JSON number
//! grammar, and the type set is limited to what the mock actions use.

use std::borrow::Cow;

use sys::{Error, ErrorKind, Ret};

// ---------------------------------------------------------------------------
// Wire traits (old shape, pinned by spec 3)
// ---------------------------------------------------------------------------

pub trait Encode {
    fn size(&self) -> usize;
    fn encode_to(&self, out: &mut Vec<u8>);
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.size());
        self.encode_to(&mut out);
        out
    }
}

pub trait Decode: Sized {
    /// Decode a prefix of `buf`; returns the value and the consumed length.
    fn decode(buf: &[u8]) -> Ret<(Self, usize)>;
}

/// Byte cursor over a borrowed buffer.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn read<T: Decode>(&mut self) -> Ret<T> {
        let (v, used) = T::decode(&self.buf[self.pos..])?;
        self.pos += used;
        Ok(v)
    }

    pub fn skip(&mut self, n: usize) -> Ret<()> {
        if self.pos + n > self.buf.len() {
            return Err(Error::new(
                ErrorKind::Fault,
                format!("buffer too short: need {} got {}", n, self.buf.len() - self.pos),
            ));
        }
        self.pos += n;
        Ok(())
    }

    pub fn read_bytes(&mut self, n: usize) -> Ret<&'a [u8]> {
        let start = self.pos;
        self.skip(n)?;
        Ok(&self.buf[start..self.pos])
    }

    /// Decode from the remaining slice, then advance by the reported length.
    pub fn read_with<T, F>(&mut self, decode: F) -> Ret<T>
    where
        F: FnOnce(&[u8]) -> Ret<(T, usize)>,
    {
        let (value, used) = decode(&self.buf[self.pos..])?;
        self.skip(used)?;
        Ok(value)
    }

    pub fn used(&self) -> usize {
        self.pos
    }

    /// Byte count left (the REAL field Reader returns `usize`, not a
    /// slice; the emitted code bounds-checks with it and reads through
    /// `read_bytes`).
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
}

// ---------------------------------------------------------------------------
// JSON formater / writer / engine
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JSONBinaryFormat {
    Hex,
    Base64,
}

#[derive(Clone, Debug)]
pub struct JSONFormater {
    pub binary: JSONBinaryFormat,
    pub unit: String,
    /// Diamond lists render as comma-joined CSV when true.
    pub diamond_list_csv: bool,
}

impl Default for JSONFormater {
    fn default() -> Self {
        Self {
            binary: JSONBinaryFormat::Hex,
            unit: String::new(),
            diamond_list_csv: true,
        }
    }
}

pub trait ToJSON {
    fn to_json(&self) -> String {
        self.to_json_fmt(&JSONFormater::default())
    }

    fn to_json_fmt(&self, fmt: &JSONFormater) -> String;
}

/// In-place deserialization convention carried over from the old field crate.
#[allow(clippy::wrong_self_convention)]
pub trait FromJSON {
    fn from_json(&mut self, json: &str) -> Ret<()>;
}

/// Incremental JSON object writer mirroring the REAL (c1-ported) `field::Json`
/// the generated `to_json(&self, out: &mut Json)` targets: `new()` opens the
/// object, `field`/`raw_field`/`object_field` append comma-separated members
/// with escaped keys, `finish()` closes it exactly once, `into_string()`
/// yields the text. (The macros emit ONLY this field/raw_field/object_field/
/// finish/with_formater/formater surface — never raw buffer pushes.)
pub struct Json {
    fmt: JSONFormater,
    buf: String,
    closed: bool,
}

impl Default for Json {
    fn default() -> Self {
        Self::new()
    }
}

impl Json {
    pub fn new() -> Self {
        Self {
            fmt: JSONFormater::default(),
            buf: "{".to_owned(),
            closed: false,
        }
    }

    pub fn with_formater(fmt: JSONFormater) -> Self {
        Self {
            fmt,
            buf: "{".to_owned(),
            closed: false,
        }
    }

    pub fn formater(&self) -> &JSONFormater {
        &self.fmt
    }

    /// Append `"key":<to_json_fmt>`.
    pub fn field<T: ToJSON + ?Sized>(&mut self, key: &str, value: &T) -> &mut Self {
        self.key_sep(key);
        self.buf.push_str(&value.to_json_fmt(&self.fmt));
        self
    }

    /// Append `"key":<raw>` where `raw` is already a complete JSON value.
    pub fn raw_field(&mut self, key: &str, raw: &str) -> &mut Self {
        self.key_sep(key);
        self.buf.push_str(raw);
        self
    }

    /// Append `"key":{...}` built by `f` in a child writer sharing this
    /// writer's formatter.
    pub fn object_field(&mut self, key: &str, f: impl FnOnce(&mut Json)) -> &mut Self {
        let mut child = Json::with_formater(self.fmt.clone());
        f(&mut child);
        child.finish();
        let text = child.buf;
        self.raw_field(key, &text)
    }

    fn key_sep(&mut self, key: &str) {
        let content = &self.buf[1..];
        if !content.is_empty() && !self.closed {
            self.buf.push(',');
        }
        self.buf.push('"');
        for ch in key.chars() {
            if ch == '"' || ch == '\\' {
                self.buf.push('\\');
            }
            self.buf.push(ch);
        }
        self.buf.push_str("\":");
    }

    /// Close the object exactly once (drops the trailing comma if any).
    /// Idempotent.
    pub fn finish(&mut self) -> &mut Self {
        if self.closed {
            return self;
        }
        if self.buf.ends_with(',') {
            self.buf.pop();
        }
        self.buf.push('}');
        self.closed = true;
        self
    }

    pub fn into_string(mut self) -> String {
        self.finish();
        self.buf
    }
}

/// serde_json-default recursion limit, mirrored from the old engine.
const MAX_DEPTH: i32 = 128;

/// Split `json` into top-level `(key, raw value)` pairs in document order and
/// reject duplicate keys (the strict part of spec 10 the engine keeps; the
/// macro-generated decoders skip unknown keys themselves).
pub fn json_object_entries(json: &str) -> Ret<Vec<(&str, &str)>> {
    let items = split_bracketed(json, '{', '}')?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let (key, value) = split_entry(item)?;
        if out.iter().any(|(k, _): &(&str, &str)| *k == key) {
            return Err(Error::new(
                ErrorKind::Fault,
                format!("JSON field {key} is duplicated"),
            ));
        }
        out.push((key, value));
    }
    Ok(out)
}

/// Split a top-level JSON array into raw element slices (duplicates kept).
pub fn json_split_array(json: &str) -> Ret<Vec<&str>> {
    split_bracketed(json, '[', ']')
}

/// Unsigned decimal from a JSON number or a quoted string (integer text).
pub fn json_expect_uint_text(s: &str) -> Ret<Cow<'_, str>> {
    let s = s.trim();
    let (text, quoted) = if s.starts_with('"') {
        (Cow::Owned(json_expect_quoted_decoded(s)?), true)
    } else {
        (Cow::Borrowed(s), false)
    };
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(Error::new(
            ErrorKind::Fault,
            "json value must be an unsigned decimal integer",
        ));
    }
    if !quoted && bytes.len() > 1 && bytes[0] == b'0' {
        return Err(Error::new(ErrorKind::Fault, "json number has leading zeros"));
    }
    Ok(text)
}

/// Inner text of exactly one JSON string with basic escapes decoded.
pub fn json_expect_quoted_decoded(s: &str) -> Ret<String> {
    let s = s.trim();
    if !(s.starts_with('"') && s.ends_with('"') && s.len() >= 2) {
        return Err(Error::new(ErrorKind::Fault, "json string must be quoted"));
    }
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            if (c as u32) < 0x20 {
                return Err(Error::new(
                    ErrorKind::Fault,
                    "json string has unescaped control character",
                ));
            }
            out.push(c);
            continue;
        }
        let Some(esc) = chars.next() else {
            return Err(Error::new(ErrorKind::Fault, "json string ends with incomplete escape"));
        };
        match esc {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            '/' => out.push('/'),
            'b' => out.push('\u{0008}'),
            'f' => out.push('\u{000c}'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            _ => {
                return Err(Error::new(
                    ErrorKind::Fault,
                    format!("json string has invalid escape \\{esc}"),
                ))
            }
        }
    }
    Ok(out)
}

/// Split bracketed content by top-level commas (quote aware, depth capped).
fn split_bracketed(json: &str, start: char, end: char) -> Ret<Vec<&str>> {
    let s = json.trim();
    if !s.starts_with(start) || !s.ends_with(end) {
        return Err(Error::new(
            ErrorKind::Fault,
            format!("json root must be wrapped by '{start}' and '{end}'"),
        ));
    }
    let content = &s[1..s.len() - 1];
    let mut items = Vec::new();
    let mut depth = 0i32;
    let mut last = 0usize;
    let mut saw_top_comma = false;
    let mut in_quote = false;
    let mut escaped = false;
    for (i, c) in content.char_indices() {
        if in_quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_quote = false;
            }
            continue;
        }
        match c {
            '"' => in_quote = true,
            '{' | '[' => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(Error::new(ErrorKind::Fault, "json nesting is too deep"));
                }
            }
            '}' | ']' => {
                depth -= 1;
                if depth < 0 {
                    return Err(Error::new(ErrorKind::Fault, "json brackets are unbalanced"));
                }
            }
            ',' if depth == 0 => {
                let item = content[last..i].trim();
                if item.is_empty() {
                    return Err(Error::new(ErrorKind::Fault, "json has an empty item"));
                }
                items.push(item);
                last = i + 1;
                saw_top_comma = true;
            }
            _ => {}
        }
    }
    if in_quote {
        return Err(Error::new(ErrorKind::Fault, "json string is not closed"));
    }
    if depth != 0 {
        return Err(Error::new(ErrorKind::Fault, "json brackets are unbalanced"));
    }
    let tail = content[last..].trim();
    if !tail.is_empty() {
        items.push(tail);
    } else if saw_top_comma {
        return Err(Error::new(ErrorKind::Fault, "json has a trailing comma"));
    }
    Ok(items)
}

/// Split one `"key":value` object entry (key unescaped ASCII).
fn split_entry(item: &str) -> Ret<(&str, &str)> {
    let bytes = item.as_bytes();
    if bytes.first() != Some(&b'"') {
        return Err(Error::new(ErrorKind::Fault, "json object key must be quoted"));
    }
    let mut in_escape = false;
    let mut end = None;
    for (i, c) in item.char_indices().skip(1) {
        if in_escape {
            in_escape = false;
            continue;
        }
        match c {
            '\\' => in_escape = true,
            '"' => {
                end = Some(i);
                break;
            }
            _ => {}
        }
    }
    let Some(end) = end else {
        return Err(Error::new(ErrorKind::Fault, "json object key is not closed"));
    };
    let key = json_expect_quoted_decoded(&item[..=end])?;
    let rest = item[end + 1..].trim();
    let value = rest
        .strip_prefix(':')
        .map(|v| v.trim())
        .ok_or_else(|| Error::new(ErrorKind::Fault, "json object entry has no colon"))?;
    // The key borrows from the decoded string only when no escapes exist;
    // field names in this codec are plain identifiers, so a fast path keeps
    // the borrowed slice when possible.
    let key_static: &str = if item[1..end].contains('\\') {
        // Leaked keys are not supported: escaped keys never occur in this
        // codec, and the engine rejects them rather than leaking.
        return Err(Error::new(
            ErrorKind::Fault,
            "json object key has unsupported escapes",
        ));
    } else {
        &item[1..end]
    };
    let _ = key;
    Ok((key_static, value))
}

// ---------------------------------------------------------------------------
// Concrete field types used by the mock actions
// ---------------------------------------------------------------------------

/// One byte unsigned integer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Uint1(pub u8);

impl Encode for Uint1 {
    fn size(&self) -> usize {
        1
    }
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.push(self.0);
    }
}

impl Decode for Uint1 {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let b = *buf
            .first()
            .ok_or_else(|| Error::new(ErrorKind::Fault, "Uint1 needs one byte"))?;
        Ok((Uint1(b), 1))
    }
}

impl ToJSON for Uint1 {
    fn to_json_fmt(&self, _fmt: &JSONFormater) -> String {
        self.0.to_string()
    }
}

impl FromJSON for Uint1 {
    fn from_json(&mut self, json: &str) -> Ret<()> {
        self.0 = json_expect_uint_text(json)?.parse().map_err(|_| {
            Error::new(ErrorKind::Fault, "Uint1 value out of range")
        })?;
        Ok(())
    }
}

/// Two byte big-endian unsigned integer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Uint2(pub u16);

impl From<u16> for Uint2 {
    fn from(v: u16) -> Self {
        Uint2(v)
    }
}

impl Encode for Uint2 {
    fn size(&self) -> usize {
        2
    }
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_be_bytes());
    }
}

impl Decode for Uint2 {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        if buf.len() < 2 {
            return Err(Error::new(ErrorKind::Fault, "Uint2 needs two bytes"));
        }
        Ok((Uint2(u16::from_be_bytes([buf[0], buf[1]])), 2))
    }
}

impl ToJSON for Uint2 {
    fn to_json_fmt(&self, _fmt: &JSONFormater) -> String {
        self.0.to_string()
    }
}

impl FromJSON for Uint2 {
    fn from_json(&mut self, json: &str) -> Ret<()> {
        self.0 = json_expect_uint_text(json)?.parse().map_err(|_| {
            Error::new(ErrorKind::Fault, "Uint2 value out of range")
        })?;
        Ok(())
    }
}

/// Hac address: one version byte plus 20 body bytes (spec 3 width).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Address([u8; 21]);

impl Address {
    pub const fn from_bytes(bytes: [u8; 21]) -> Self {
        Address(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 21] {
        &self.0
    }

    /// Version 0 addresses stand in for private-key holders in the mock.
    pub fn is_privkey(&self) -> bool {
        self.0[0] == 0
    }
}

impl Encode for Address {
    fn size(&self) -> usize {
        21
    }
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

impl Decode for Address {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        if buf.len() < 21 {
            return Err(Error::new(ErrorKind::Fault, "Address needs 21 bytes"));
        }
        let mut bytes = [0u8; 21];
        bytes.copy_from_slice(&buf[..21]);
        Ok((Address(bytes), 21))
    }
}

impl ToJSON for Address {
    fn to_json_fmt(&self, _fmt: &JSONFormater) -> String {
        // Strict out: quoted hex string with the 0x prefix.
        let mut s = String::with_capacity(45);
        s.push('"');
        s.push_str("0x");
        for b in &self.0 {
            s.push_str(&format!("{b:02x}"));
        }
        s.push('"');
        s
    }
}

impl FromJSON for Address {
    fn from_json(&mut self, json: &str) -> Ret<()> {
        let text = json_expect_quoted_decoded(json)?;
        let hex = text
            .strip_prefix("0x")
            .ok_or_else(|| Error::new(ErrorKind::Fault, "address hex must carry the 0x prefix"))?;
        if hex.len() != 42 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::new(
                ErrorKind::Fault,
                "address hex must be 21 bytes",
            ));
        }
        let mut bytes = [0u8; 21];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|_| Error::new(ErrorKind::Fault, "address hex is invalid"))?;
        }
        self.0 = bytes;
        Ok(())
    }
}

/// Hac amount: u64 carried as 8 big-endian bytes in the mock (the real crate
/// ports the variable-length wire; the macros never look at it).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Amount(pub u64);

impl Amount {
    pub fn mei(n: u64) -> Self {
        Amount(n)
    }
}

impl Encode for Amount {
    fn size(&self) -> usize {
        8
    }
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_be_bytes());
    }
}

impl Decode for Amount {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        if buf.len() < 8 {
            return Err(Error::new(ErrorKind::Fault, "Amount needs 8 bytes"));
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&buf[..8]);
        Ok((Amount(u64::from_be_bytes(bytes)), 8))
    }
}

impl ToJSON for Amount {
    fn to_json_fmt(&self, fmt: &JSONFormater) -> String {
        // Strict out: quoted decimal text, unit suffix when configured.
        if fmt.unit.is_empty() {
            format!("\"{}\"", self.0)
        } else {
            format!("\"{}{}\"", self.0, fmt.unit)
        }
    }
}

impl FromJSON for Amount {
    fn from_json(&mut self, json: &str) -> Ret<()> {
        // Lax in: quoted or unquoted decimal text (spec 10).
        let s = json.trim();
        let text = if s.starts_with('"') {
            Cow::Owned(json_expect_quoted_decoded(s)?)
        } else {
            Cow::Borrowed(s)
        };
        let text = text.trim_end_matches(|c: char| c.is_ascii_alphabetic());
        self.0 = text
            .parse()
            .map_err(|_| Error::new(ErrorKind::Fault, "Amount is not a decimal number"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uint_roundtrips() {
        let u = Uint2(0x0102);
        let bytes = u.encode();
        assert_eq!(bytes, vec![1, 2]);
        let (back, used) = Uint2::decode(&bytes).unwrap();
        assert_eq!(back, u);
        assert_eq!(used, 2);
    }

    #[test]
    fn object_entries_reject_duplicates_and_keep_order() {
        let pairs = json_object_entries(r#"{"a":1,"b":2}"#).unwrap();
        assert_eq!(pairs, vec![("a", "1"), ("b", "2")]);
        assert!(json_object_entries(r#"{"a":1,"a":2}"#).is_err());
        assert!(json_object_entries(r#"{"a":1,}"#).is_err());
    }

    #[test]
    fn array_split_is_quote_aware() {
        let items = json_split_array(r#"[{"k":1},[2,3],"a,b"]"#).unwrap();
        assert_eq!(items, vec![r#"{"k":1}"#, "[2,3]", "\"a,b\""]);
    }

    #[test]
    fn uint_text_lax_forms() {
        assert_eq!(json_expect_uint_text("12").unwrap(), "12");
        assert_eq!(json_expect_uint_text("\"12\"").unwrap(), "12");
        assert_eq!(json_expect_uint_text("\"012\"").unwrap(), "012");
        assert!(json_expect_uint_text("012").is_err());
        assert!(json_expect_uint_text("-1").is_err());
    }
}

// C7 seam additions: the attribute macro emits the field paths for the
// cursor and the schema return type (the real field names both).
pub type Cursor<'a> = Reader<'a>;

/// Minimal mirror of the real `field::Hash` (Fixed<32>): default is the
/// zero hash; the mock fixtures never hash.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hash(pub [u8; 32]);

/// Schema placeholder (real: the field ActionSchema shape).
#[derive(Clone, Debug, Default)]
pub struct ActionSchema {
    pub name: &'static str,
}

/// Address-or-pointer wire type (the real field shape the transfer intent
/// endpoints address; mock carried no copy before the C7 seam change).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrOrPtr {
    Addr(Address),
    Ptr(u8),
}

impl Default for AddrOrPtr {
    fn default() -> Self {
        AddrOrPtr::Addr(Address::default())
    }
}

impl AddrOrPtr {
    pub const MAX_INDEX: u8 = u8::MAX - 20;

    pub fn from_addr(addr: Address) -> Self {
        AddrOrPtr::Addr(addr)
    }


    pub fn from_ptr(index: u8) -> Self {
        AddrOrPtr::Ptr(index)
    }

    pub fn real(&self, addrs: &[Address]) -> Ret<Address> {
        match self {
            AddrOrPtr::Addr(addr) => Ok(*addr),
            AddrOrPtr::Ptr(index) => addrs
                .get(*index as usize)
                .copied()
                .ok_or_else(|| Error::new(ErrorKind::Fault, "addr ptr index out of range")),
        }
    }
}

impl Encode for AddrOrPtr {
    fn size(&self) -> usize {
        match self {
            AddrOrPtr::Addr(addr) => addr.size(),
            AddrOrPtr::Ptr(_) => 1,
        }
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        match self {
            AddrOrPtr::Addr(addr) => addr.encode_to(out),
            AddrOrPtr::Ptr(index) => out.push(index + 20),
        }
    }
}

impl Decode for AddrOrPtr {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let Some(&first) = buf.first() else {
            return Err(Error::new(ErrorKind::Fault, "buffer too short for AddrOrPtr"));
        };
        if first < 20 {
            let (addr, used) = Address::decode(buf)?;
            return Ok((AddrOrPtr::Addr(addr), used));
        }
        Ok((AddrOrPtr::Ptr(first - 20), 1))
    }
}

impl ToJSON for AddrOrPtr {
    fn to_json_fmt(&self, _fmt: &JSONFormater) -> String {
        match self {
            AddrOrPtr::Addr(addr) => addr.to_json_fmt(_fmt),
            AddrOrPtr::Ptr(index) => index.to_string(),
        }
    }
}

impl FromJSON for AddrOrPtr {
    fn from_json(&mut self, json: &str) -> Ret<()> {
        let raw = json.trim();
        if raw.starts_with('"') {
            let mut addr = Address::from_bytes([0u8; 21]);
            addr.from_json(raw)?;
            *self = AddrOrPtr::Addr(addr);
            return Ok(());
        }
        let index: u16 = raw
            .parse()
            .map_err(|_| Error::new(ErrorKind::Fault, "cannot parse AddrOrPtr"))?;
        *self = AddrOrPtr::Ptr(index as u8);
        Ok(())
    }
}
