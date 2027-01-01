//! `sockopt.dialMode`, ported from Patterniha's
//! `transport/internet/dialmode.go` and `transport/internet/decoy/decoy.go`
//! (`Parse`, `freshSpans`, `validName`). Parsing only; applying a mode to a
//! dialed connection lives in the transport.
//!
//! A dialMode is a `;`-separated list of options applied to the first writes
//! of a dialed TCP connection. The `oob` options append one byte to each of
//! the first writes and flag that write as urgent (TCP out-of-band) data,
//! using the i-th listed byte (0..=255) for the i-th write. The `ttl`
//! options send each of the first writes with its own IP TTL (1..=255). In
//! either list `_` leaves that write untouched while still counting as one
//! of the leading writes. `oob`/`ttl` apply to any remote IP family;
//! `oob4`/`ttl4` only to IPv4 and `oob6`/`ttl6` only to IPv6, and the
//! unfiltered form can't be combined with the family forms. An `oob` and a
//! `ttl` option can be used together.
//!
//! `Decoy222.[strict.][transmitfile.][hello|swap|hex|get|post|embed.]
//! [1..255|ipopt|md5|auto.]<name or hex>` sends the first bytes of a TLS
//! ClientHello as a decoy that reaches the middlebox but dies before the
//! server, then the rest. It can't be combined with `oob` or `ttl`. The
//! `transmitfile` word is accepted as in Go but not stored: it only turns
//! off the Windows WinDivert driver, which this port does not carry.

use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialMode {
    Steps {
        oob: Vec<DialModeOption>,
        ttl: Vec<DialModeOption>,
    },
    Decoy(Box<DecoyOption>),
}

/// One parsed `oob`/`ttl` option: an IP-family filter plus the per-write
/// steps, where `None` is the `_` passthrough that leaves that write as is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialModeOption {
    pub only_ipv4: bool,
    pub only_ipv6: bool,
    pub steps: Vec<Option<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoyMethod {
    Hello,
    Swap,
    Hex,
    Get,
    Post,
    Embed,
}

/// How the decoy dies before the server: `Auto` tries the other kinds,
/// `Ttl(n)` expires after `n` hops, `Md5` carries a bad TCP MD5 option and
/// `IpOpt` carries IP options many networks drop at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoyDrop {
    Auto,
    Ttl(u8),
    Md5,
    IpOpt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoyOption {
    pub method: DecoyMethod,
    pub drop: DecoyDrop,
    pub strict: bool,
    /// The decoy server name, lowercased; empty for `hex`.
    pub decoy: String,
    /// The decoded decoy bytes for `hex`; empty otherwise.
    pub raw: Vec<u8>,
    /// Spans of `raw` to refresh with random bytes before sending (the
    /// ClientHello random, session ID and key shares), as Go's
    /// `freshSpans` finds them.
    pub fresh: Vec<(usize, usize)>,
}

impl DecoyOption {
    pub fn embedded(&self) -> bool {
        self.method == DecoyMethod::Embed
    }

    /// The TTL an embedded decoy begins with: the configured one, else 1.
    pub fn embed_ttl(&self) -> u8 {
        match self.drop {
            DecoyDrop::Ttl(ttl) => ttl,
            _ => 1,
        }
    }

    /// What the user should know about a valid dialMode, if anything.
    pub fn warning(&self) -> Option<&'static str> {
        // Go's firstCut: a TLS record header plus 6 bytes.
        if self.method == DecoyMethod::Hex && self.raw.len() < 11 {
            Some(
                "with a hex decoy under 11 bytes the packet after it can't begin \
                 with a TLS record, some firewalls may block that",
            )
        } else {
            None
        }
    }
}

/// Parse a `sockopt.dialMode` value, with Go's `parseDialMode` semantics
/// and error strings. The empty string is an error here, as in Go; callers
/// treat an absent or empty `dialMode` as no mode before calling this.
pub fn parse_dial_mode(dial_mode: &str) -> Result<DialMode, String> {
    let mut oob: Vec<DialModeOption> = Vec::new();
    let mut ttl: Vec<DialModeOption> = Vec::new();
    let mut decoy: Option<DecoyOption> = None;
    // Option name plus family, e.g. "oob", "ttl4", "Decoy222".
    let mut seen: Vec<String> = Vec::new();
    for entry in dial_mode.split(';') {
        if let Some(value) = entry.strip_prefix("Decoy222.") {
            match parse_decoy(value) {
                Some(option) if !seen.iter().any(|name| name == "Decoy222") => {
                    decoy = Some(option);
                    seen.push("Decoy222".to_owned());
                    continue;
                }
                _ => {
                    return Err(format!(
                        "invalid dialMode, want \"Decoy222.[strict.][transmitfile.]\
                         [hello|swap|hex|get|post|embed.][1..255|ipopt|md5.]\
                         <name or hex>\" once: {dial_mode}"
                    ));
                }
            }
        }
        let Some((name, family, list)) = split_option(entry) else {
            return Err(format!("unsupported dialMode: {dial_mode}"));
        };
        let key = format!("{name}{family}");
        if seen.contains(&key) {
            return Err(format!("duplicate {key} option in dialMode: {dial_mode}"));
        }
        seen.push(key);
        let min_value: i64 = if name == "ttl" { 1 } else { 0 };
        let steps = parse_list(list, min_value, dial_mode)?;
        let option = DialModeOption {
            only_ipv4: family == "4",
            only_ipv6: family == "6",
            steps,
        };
        if name == "oob" {
            oob.push(option);
        } else {
            ttl.push(option);
        }
    }
    for name in ["oob", "ttl"] {
        let has = |key: &str| seen.iter().any(|seen| seen == key);
        if has(name) && (has(&format!("{name}4")) || has(&format!("{name}6"))) {
            return Err(format!(
                "dialMode: \"{name}\" can't be combined with \"{name}4\"/\"{name}6\": {dial_mode}"
            ));
        }
    }
    if let Some(decoy) = decoy {
        if seen.len() > 1 {
            return Err(format!(
                "dialMode: \"Decoy222\" can't be combined with \"oob\" or \"ttl\": {dial_mode}"
            ));
        }
        return Ok(DialMode::Decoy(Box::new(decoy)));
    }
    Ok(DialMode::Steps { oob, ttl })
}

/// Split `<name>[4|6].<list>` into its name, IP family ("", "4" or "6") and
/// list.
fn split_option(entry: &str) -> Option<(&str, &str, &str)> {
    let (head, list) = entry.split_once('.')?;
    for name in ["oob", "ttl"] {
        match head {
            _ if head == name => return Some((name, "", list)),
            _ if head == format!("{name}4") => return Some((name, "4", list)),
            _ if head == format!("{name}6") => return Some((name, "6", list)),
            _ => {}
        }
    }
    None
}

/// Parse a `<v1>,<v2>,...` list, one entry per leading write: a value
/// `min_value..=255`, or `_` to leave that write untouched. Values parse as
/// Go's `strconv.Atoi` does, so `+5` and `05` are accepted.
fn parse_list(list: &str, min_value: i64, dial_mode: &str) -> Result<Vec<Option<u8>>, String> {
    if list.is_empty() {
        return Err(format!("invalid dialMode: {dial_mode}"));
    }
    let mut steps = Vec::new();
    for part in list.split(',') {
        if part == "_" {
            steps.push(None);
            continue;
        }
        match part.parse::<i64>() {
            Ok(value) if (min_value..=255).contains(&value) => {
                steps.push(Some(value as u8));
            }
            _ => return Err(format!("invalid dialMode: {dial_mode}")),
        }
    }
    Ok(steps)
}

/// Go decoy's `Parse`: the part after `Decoy222.`, or `None` when invalid.
fn parse_decoy(spec: &str) -> Option<DecoyOption> {
    let mut option = DecoyOption {
        method: DecoyMethod::Hello,
        drop: DecoyDrop::Auto,
        strict: false,
        decoy: String::new(),
        raw: Vec::new(),
        fresh: Vec::new(),
    };
    let (mut word, mut rest) = cut(spec);
    if word == "strict" {
        option.strict = true;
        (word, rest) = cut(rest);
    }
    if word == "transmitfile" && rest.contains('.') {
        // Accepted, not stored; see the module docs.
        (word, rest) = cut(rest);
    }
    match word {
        // Words of older versions, not the start of a name. With no further
        // dot they still read as one, e.g. `Decoy222.cut1.com`.
        "cut1" | "cut2" | "cut3" | "cut4" | "hellostart" | "hostname" => {
            if rest.contains('.') {
                return None;
            }
        }
        _ => {}
    }
    // A method word is one only when a name follows it (`hello.com` is a
    // decoy named hello.com), except `hex`, whose value may be dotless.
    if let Some(method) = method_by_word(word) {
        if method == DecoyMethod::Hex || rest.contains('.') {
            option.method = method;
            (word, rest) = cut(rest);
        }
    }
    let mut name = word.to_owned();
    let mut explicit_drop = false;
    if !rest.is_empty() {
        name = format!("{word}.{rest}");
        if word == "auto-ipopt" {
            return None;
        }
        if let Some(drop) = parse_drop(word) {
            if let DropWord::Ttl(ttl) = drop {
                // A TTL is written canonically: `05` and `+5` are rejected.
                if !(1..=255).contains(&ttl) || ttl.to_string() != word {
                    return None;
                }
            }
            option.drop = drop.into();
            name = rest.to_owned();
            explicit_drop = true;
        }
    }
    if option.method == DecoyMethod::Embed
        && !matches!(option.drop, DecoyDrop::Auto | DecoyDrop::Ttl(_))
    {
        return None;
    }
    if option.method == DecoyMethod::Hex {
        let raw = decode_hex(name.strip_prefix("0x").unwrap_or(&name))?;
        if parse_drop(&name).is_some() && raw.len() == 1 && !explicit_drop {
            // `hex.17` is a TTL without a decoy, `hex.0x17` is a decoy.
            return None;
        }
        if raw.is_empty() {
            return None;
        }
        option.fresh = fresh_spans(&raw);
        option.raw = raw;
        return Some(option);
    }
    if !valid_name(&name) || (!explicit_drop && !name.contains('.')) {
        return None;
    }
    option.decoy = name.to_ascii_lowercase();
    Some(option)
}

/// `strings.Cut(s, ".")`: the first dot splits, and without one the rest is
/// empty.
fn cut(spec: &str) -> (&str, &str) {
    spec.split_once('.').unwrap_or((spec, ""))
}

fn method_by_word(word: &str) -> Option<DecoyMethod> {
    // `clienthello` and `fullhello` are the older words for hello and swap.
    match word {
        "hello" | "clienthello" => Some(DecoyMethod::Hello),
        "swap" | "fullhello" => Some(DecoyMethod::Swap),
        "hex" => Some(DecoyMethod::Hex),
        "get" => Some(DecoyMethod::Get),
        "post" => Some(DecoyMethod::Post),
        "embed" => Some(DecoyMethod::Embed),
        _ => None,
    }
}

/// A drop word before its TTL range and spelling are checked.
enum DropWord {
    Auto,
    Ttl(i64),
    Md5,
    IpOpt,
}

impl From<DropWord> for DecoyDrop {
    fn from(word: DropWord) -> Self {
        match word {
            DropWord::Auto => DecoyDrop::Auto,
            // The caller has checked 1..=255.
            DropWord::Ttl(ttl) => DecoyDrop::Ttl(ttl as u8),
            DropWord::Md5 => DecoyDrop::Md5,
            DropWord::IpOpt => DecoyDrop::IpOpt,
        }
    }
}

fn parse_drop(word: &str) -> Option<DropWord> {
    match word {
        "auto" => Some(DropWord::Auto),
        "ipopt" => Some(DropWord::IpOpt),
        "md5" => Some(DropWord::Md5),
        // Go's strconv.Atoi, so `+5` and `05` parse here and are rejected
        // by the caller's canonical-spelling check.
        _ => word.parse::<i64>().ok().map(DropWord::Ttl),
    }
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| Some(digit(pair[0])? << 4 | digit(pair[1])?))
        .collect()
}

/// Go's `validName`: a hostname of labels of letters, digits and hyphens,
/// at most 253 bytes, and not an IP address. A label may start or end with
/// a hyphen, as in Go.
fn valid_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || name.parse::<IpAddr>().is_ok() {
        return false;
    }
    if name
        .split('.')
        .any(|label| label.is_empty() || label.len() > 63)
    {
        return false;
    }
    name.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
}

const TLS_RECORD_HEADER: usize = 5;
const TLS_HANDSHAKE_HEADER: usize = 4;
/// Record header, handshake header, client version and the 32-byte random:
/// the session ID length sits here.
const TLS_SESSION_ID_AT: usize = TLS_RECORD_HEADER + TLS_HANDSHAKE_HEADER + 2 + 32;
const TLS_EXTENSION_HEADER: usize = 4;

/// Go's `freshSpans`: the ClientHello random, session ID and key-share
/// spans of a raw decoy. Anything malformed enough that Go's indexing
/// panics (and its recover returns no spans) yields no spans here.
fn fresh_spans(hello: &[u8]) -> Vec<(usize, usize)> {
    checked_fresh_spans(hello).unwrap_or_default()
}

fn checked_fresh_spans(hello: &[u8]) -> Option<Vec<(usize, usize)>> {
    if hello.len() <= TLS_SESSION_ID_AT || hello[0] != 0x16 || hello[TLS_RECORD_HEADER] != 0x01 {
        return Some(Vec::new());
    }
    let mut spans = Vec::new();
    let mut add = |from: usize, to: usize| -> Option<()> {
        // Go slices hello[from:to] to check the span, panicking out of range.
        hello.get(from..to)?;
        spans.push((from, to));
        Some(())
    };
    add(
        TLS_RECORD_HEADER + TLS_HANDSHAKE_HEADER + 2,
        TLS_SESSION_ID_AT,
    )?;
    add(
        TLS_SESSION_ID_AT + 1,
        TLS_SESSION_ID_AT + 1 + usize::from(hello[TLS_SESSION_ID_AT]),
    )?;
    let (extensions_at, extensions_end) = hello_extensions(hello)?;
    let mut at = extensions_at + 2;
    while at + TLS_EXTENSION_HEADER <= extensions_end {
        if u16_at(hello, at)? == 51 {
            // key_share: a list of group, length, key entries.
            let list = at + TLS_EXTENSION_HEADER + 2;
            let list_end = list + u16_at(hello, list - 2)?;
            let mut entry = list;
            while entry + 4 <= list_end {
                let key_len = u16_at(hello, entry + 2)?;
                add(entry + 4, entry + 4 + key_len)?;
                entry += 4 + key_len;
            }
        }
        at += TLS_EXTENSION_HEADER + u16_at(hello, at + 2)?;
    }
    Some(spans)
}

/// Go's `helloExtensions`: where the extensions length sits and where the
/// extensions end, walking past the session ID, cipher suites and
/// compression methods without checking the lengths against the buffer.
fn hello_extensions(hello: &[u8]) -> Option<(usize, usize)> {
    let mut at = TLS_SESSION_ID_AT;
    at += 1 + usize::from(hello[at]);
    at += 2 + u16_at(hello, at)?;
    at += 1 + usize::from(*hello.get(at)?);
    Some((at, at + 2 + u16_at(hello, at)?))
}

fn u16_at(bytes: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes([
        *bytes.get(at)?,
        *bytes.get(at + 1)?,
    ])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoy(spec: &str) -> DecoyOption {
        match parse_dial_mode(spec) {
            Ok(DialMode::Decoy(option)) => *option,
            other => panic!("{spec}: {other:?}"),
        }
    }

    fn steps(spec: &str) -> (Vec<DialModeOption>, Vec<DialModeOption>) {
        match parse_dial_mode(spec) {
            Ok(DialMode::Steps { oob, ttl }) => (oob, ttl),
            other => panic!("{spec}: {other:?}"),
        }
    }

    #[test]
    fn real_decoy_shapes() {
        // The twelve shapes real configs use; embed with ipopt/md5 is the
        // pair Go's Parse rejects, embed taking only auto or a TTL.
        let hex = "00112233445566778899aabbccddeeff";
        for (spec, method, drop) in [
            (
                "Decoy222.auto.chatgpt.com",
                DecoyMethod::Hello,
                DecoyDrop::Auto,
            ),
            (
                "Decoy222.ipopt.chatgpt.com",
                DecoyMethod::Hello,
                DecoyDrop::IpOpt,
            ),
            (
                "Decoy222.md5.chatgpt.com",
                DecoyMethod::Hello,
                DecoyDrop::Md5,
            ),
            (
                "Decoy222.swap.auto.chatgpt.com",
                DecoyMethod::Swap,
                DecoyDrop::Auto,
            ),
            (
                "Decoy222.swap.ipopt.chatgpt.com",
                DecoyMethod::Swap,
                DecoyDrop::IpOpt,
            ),
            (
                "Decoy222.swap.md5.chatgpt.com",
                DecoyMethod::Swap,
                DecoyDrop::Md5,
            ),
            (
                "Decoy222.embed.auto.chatgpt.com",
                DecoyMethod::Embed,
                DecoyDrop::Auto,
            ),
        ] {
            let option = decoy(spec);
            assert_eq!(option.method, method, "{spec}");
            assert_eq!(option.drop, drop, "{spec}");
            assert_eq!(option.decoy, "chatgpt.com", "{spec}");
            assert!(!option.strict, "{spec}");
            assert!(option.raw.is_empty() && option.fresh.is_empty(), "{spec}");
            assert_eq!(option.embedded(), method == DecoyMethod::Embed, "{spec}");
        }
        for (spec, drop) in [
            (format!("Decoy222.hex.auto.{hex}"), DecoyDrop::Auto),
            (format!("Decoy222.hex.ipopt.{hex}"), DecoyDrop::IpOpt),
            (format!("Decoy222.hex.md5.{hex}"), DecoyDrop::Md5),
        ] {
            let option = decoy(&spec);
            assert_eq!(option.method, DecoyMethod::Hex, "{spec}");
            assert_eq!(option.drop, drop, "{spec}");
            assert_eq!(option.raw.len(), 16, "{spec}");
            assert_eq!(option.raw[..4], [0x00, 0x11, 0x22, 0x33], "{spec}");
            assert_eq!(option.warning(), None, "{spec}");
        }
        for spec in [
            "Decoy222.embed.ipopt.chatgpt.com",
            "Decoy222.embed.md5.chatgpt.com",
        ] {
            assert!(parse_dial_mode(spec).is_err(), "{spec}");
        }
    }

    #[test]
    fn decoy_defaults_and_words() {
        let option = decoy("Decoy222.chatgpt.com");
        assert_eq!(option.method, DecoyMethod::Hello);
        assert_eq!(option.drop, DecoyDrop::Auto);
        assert_eq!(decoy("Decoy222.17.chatgpt.com").drop, DecoyDrop::Ttl(17));
        assert_eq!(
            decoy("Decoy222.swap.17.chatgpt.com").drop,
            DecoyDrop::Ttl(17)
        );
        assert_eq!(decoy("Decoy222.get.chatgpt.com").method, DecoyMethod::Get);
        assert_eq!(
            decoy("Decoy222.post.md5.chatgpt.com").method,
            DecoyMethod::Post
        );
        // The older method words.
        assert_eq!(
            decoy("Decoy222.clienthello.chatgpt.com").method,
            DecoyMethod::Hello
        );
        assert_eq!(
            decoy("Decoy222.fullhello.chatgpt.com").method,
            DecoyMethod::Swap
        );
        let option = decoy("Decoy222.strict.transmitfile.swap.9.ChatGPT.com");
        assert!(option.strict);
        assert_eq!(option.method, DecoyMethod::Swap);
        assert_eq!(option.drop, DecoyDrop::Ttl(9));
        assert_eq!(option.decoy, "chatgpt.com");
        // A method word with no dotted name after it is part of the name.
        let option = decoy("Decoy222.hello.com");
        assert_eq!(option.method, DecoyMethod::Hello);
        assert_eq!(option.decoy, "hello.com");
        assert_eq!(decoy("Decoy222.embed.com").decoy, "embed.com");
        assert!(!decoy("Decoy222.embed.com").embedded());
        // An explicit drop lets a dotless name through.
        assert_eq!(decoy("Decoy222.auto.localhost").decoy, "localhost");
        // Embed TTL: the configured one, else 1.
        assert_eq!(decoy("Decoy222.embed.chatgpt.com").embed_ttl(), 1);
        assert_eq!(decoy("Decoy222.embed.9.chatgpt.com").embed_ttl(), 9);
        assert_eq!(decoy("Decoy222.embed.auto.chatgpt.com").embed_ttl(), 1);
    }

    #[test]
    fn decoy_rejections() {
        for spec in [
            "Decoy222.localhost",    // dotless, no explicit drop
            "Decoy222.auto.1.2.3.4", // an IP, not a name (a bare 1.2.3.4
            // reads as TTL 1 and the name 2.3.4)
            "Decoy222.bad_name.com",    // underscore
            "Decoy222.-bad-.com.",      // empty trailing label
            "Decoy222.0.chatgpt.com",   // TTL below 1
            "Decoy222.256.chatgpt.com", // TTL above 255
            "Decoy222.05.chatgpt.com",  // TTL not canonical
            "Decoy222.+5.chatgpt.com",  // TTL not canonical
            "Decoy222.auto-ipopt.chatgpt.com",
            "Decoy222.swap.auto-ipopt.chatgpt.com",
            "Decoy222.cut1.chatgpt.com", // old words
            "Decoy222.cut4.chatgpt.com",
            "Decoy222.hellostart.chatgpt.com",
            "Decoy222.hostname.chatgpt.com",
            "Decoy222.strict.com", // strict, then a dotless name
            "Decoy222.",           // nothing after the prefix
            "Decoy222.chatgpt.com;Decoy222.example.com", // twice
            "Decoy222.chatgpt.com;oob.0", // combined with oob
            "ttl.1;Decoy222.chatgpt.com", // combined with ttl
        ] {
            assert!(parse_dial_mode(spec).is_err(), "{spec}");
        }
        // An old word with no further dot still reads as a name, as in Go.
        assert_eq!(decoy("Decoy222.cut1.com").decoy, "cut1.com");
    }

    #[test]
    fn hex_decoys() {
        assert_eq!(decoy("Decoy222.hex.0x17").raw, [0x17]);
        assert_eq!(decoy("Decoy222.hex.auto.17").raw, [0x17]);
        assert_eq!(decoy("Decoy222.hex.AABB").raw, [0xaa, 0xbb]);
        assert!(parse_dial_mode("Decoy222.hex.17").is_err()); // a TTL, no decoy
        assert!(parse_dial_mode("Decoy222.hex.").is_err());
        assert!(parse_dial_mode("Decoy222.hex.abc").is_err()); // odd length
        assert!(parse_dial_mode("Decoy222.hex.zz").is_err());
        assert!(parse_dial_mode("Decoy222.hex.ab.cd").is_err());
        let short = decoy("Decoy222.hex.auto.aabbcc");
        assert_eq!(
            short.warning(),
            Some(
                "with a hex decoy under 11 bytes the packet after it can't begin \
                 with a TLS record, some firewalls may block that"
            )
        );
        assert_eq!(
            decoy("Decoy222.hex.auto.00112233445566778899aa").warning(),
            None
        );
    }

    #[test]
    fn hex_fresh_spans_on_a_synthetic_hello() {
        // Record header, handshake header, version, random, a 4-byte
        // session ID, cipher suites, compression, then one key_share
        // extension with a 4-byte key.
        let mut hello = vec![0x16, 0x03, 0x01, 0x00, 0x00];
        hello.extend([0x01, 0x00, 0x00, 0x00, 0x03, 0x03]);
        hello.extend([0xaa; 32]); // random, 11..43
        hello.push(4);
        hello.extend([0xbb; 4]); // session ID, 44..48
        hello.extend([0x00, 0x02, 0x13, 0x01]); // cipher suites
        hello.extend([0x01, 0x00]); // compression methods
        let extensions_at = hello.len();
        hello.extend([0x00, 0x0c]); // extensions length
        hello.extend([0x00, 51, 0x00, 0x08]); // key_share, 8 bytes
        hello.extend([0x00, 0x06]); // list length
        hello.extend([0x00, 0x1d, 0x00, 0x04]); // group, key length
        let key_at = hello.len();
        hello.extend([0xcc; 4]);
        assert_eq!(extensions_at, 54);

        let hex: String = hello.iter().map(|byte| format!("{byte:02x}")).collect();
        let option = decoy(&format!("Decoy222.hex.auto.{hex}"));
        assert_eq!(option.raw, hello);
        assert_eq!(option.fresh, vec![(11, 43), (44, 48), (key_at, key_at + 4)]);

        // Not a ClientHello: no spans. A session ID running past the end
        // is Go's panic-and-recover case: no spans at all.
        assert!(decoy("Decoy222.hex.auto.00112233445566778899aabbccddeeff")
            .fresh
            .is_empty());
        let mut truncated = hello[..48].to_vec();
        truncated[43] = 32;
        let hex: String = truncated.iter().map(|byte| format!("{byte:02x}")).collect();
        assert!(decoy(&format!("Decoy222.hex.auto.{hex}")).fresh.is_empty());
    }

    #[test]
    fn oob_and_ttl_steps() {
        let (oob, ttl) = steps("oob.9,8;ttl.1,10");
        assert_eq!(
            oob,
            [DialModeOption {
                only_ipv4: false,
                only_ipv6: false,
                steps: vec![Some(9), Some(8)],
            }]
        );
        assert_eq!(ttl[0].steps, [Some(1), Some(10)]);

        // `_` passthrough, and the family forms together.
        let (oob, ttl) = steps("oob4.0,0;oob6.5,_,8;ttl4._;ttl6.255");
        assert_eq!(oob.len(), 2);
        assert!(oob[0].only_ipv4 && !oob[0].only_ipv6);
        assert_eq!(oob[1].steps, [Some(5), None, Some(8)]);
        assert!(oob[1].only_ipv6);
        assert_eq!(ttl[0].steps, [None]);
        assert_eq!(ttl[1].steps, [Some(255)]);

        // Go's Atoi spellings.
        let (oob, _) = steps("oob.+5,05");
        assert_eq!(oob[0].steps, [Some(5), Some(5)]);
    }

    #[test]
    fn step_rejections() {
        for spec in [
            "",
            "oob",
            "oob.",
            "oob.256",
            "oob.-1",
            "oob.1,,2",
            "oob.1;",
            ";oob.1",
            "ttl.0",
            "ttl.256",
            "OOB.1",
            "custom",
            "oob.1;oob.2",          // duplicate
            "ttl4.1;ttl4.2",        // duplicate family
            "oob.1;oob4.1",         // unfiltered with a family form
            "ttl6.1;ttl.1",         // unfiltered with a family form
            "decoy222.chatgpt.com", // the prefix is case-sensitive
        ] {
            assert!(parse_dial_mode(spec).is_err(), "{spec}");
        }
        assert_eq!(
            parse_dial_mode("oob.1;oob4.1").unwrap_err(),
            "dialMode: \"oob\" can't be combined with \"oob4\"/\"oob6\": oob.1;oob4.1"
        );
        assert_eq!(
            parse_dial_mode("custom").unwrap_err(),
            "unsupported dialMode: custom"
        );
    }
}
