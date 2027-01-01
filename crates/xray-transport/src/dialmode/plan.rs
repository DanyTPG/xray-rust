//! Decoy plan construction: a faithful port of Patterniha's
//! `transport/internet/decoy/decoy.go` plan half (everything except config
//! parsing, which lives in xray-config / core-rs conversion).
//!
//! A plan splits the real ClientHello write into `real` (the first bytes,
//! queued in the kernel under the decoy's pages so a retransmission carries
//! them), `decoy` (same length, sent first with a drop applied so a
//! middlebox sees it but the server does not) and `tail` (sent normally
//! after). `real.len() == decoy.len()` always holds for a usable plan.

use rand::RngCore;

use super::{DecoyMethod, DecoyOption};

pub(crate) const TLS_HANDSHAKE_RECORD: u8 = 0x16;
pub(crate) const TLS_CLIENT_HELLO: u8 = 0x01;
pub(crate) const TLS_RECORD_HEADER: usize = 5;
pub(crate) const TLS_HANDSHAKE_HEADER: usize = 4;
pub(crate) const TLS_SESSION_ID_AT: usize = TLS_RECORD_HEADER + TLS_HANDSHAKE_HEADER + 2 + 32;
const TLS_EXTENSION_HEADER: usize = 4;
const SNI_NAME_AT: usize = 9;
const SNI_LENGTH_AT: usize = 2;
const SNI_LIST_LENGTH_AT: usize = 4;
const SNI_NAME_LENGTH_AT: usize = 7;
const SESSION_TICKET: usize = 35;
/// Windows and old OpenSSL servers refuse a first record under 6 bytes.
pub(crate) const FIRST_CUT: usize = TLS_RECORD_HEADER + 6;
/// A name that begins before this is in the first packet. Some firewalls
/// want an allowed one there.
pub(crate) const FIRST_PACKET: usize = 1000;
/// What every path carries in one packet.
const ONE_PACKET: usize = 1200;
/// Longer than any ClientHello with Chrome's padding. Chrome pads only
/// short ones, never one with a ticket as long as `fill_ticket`'s.
const UNPADDED: usize = 522;
/// How many bytes of its ClientHello a probe keeps back.
pub(crate) const PROBE_BYTES: usize = 25;

#[derive(Debug, Default)]
pub(crate) struct DecoyPlan {
    pub(crate) real: Vec<u8>,
    pub(crate) decoy: Vec<u8>,
    pub(crate) tail: Vec<u8>,
    pub(crate) how: &'static str,
    pub(crate) why: String,
}

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]) as usize)
}

fn put_u16(b: &mut [u8], at: usize, v: usize) {
    b[at..at + 2].copy_from_slice(&(v as u16).to_be_bytes());
}

fn add_u16(b: &mut [u8], at: usize, delta: isize) {
    let v = (u16_at(b, at).unwrap_or(0) as isize + delta) as usize;
    put_u16(b, at, v);
}

pub(crate) fn tls_record_end(b: &[u8]) -> Option<usize> {
    Some(TLS_RECORD_HEADER + u16_at(b, 3)?)
}

fn tls_hello_end(b: &[u8]) -> Option<usize> {
    Some(
        TLS_RECORD_HEADER
            + TLS_HANDSHAKE_HEADER
            + ((*b.get(6)? as usize) << 16 | (*b.get(7)? as usize) << 8 | *b.get(8)? as usize),
    )
}

pub(crate) fn hello_session_id(b: &[u8]) -> Option<&[u8]> {
    if b.len() <= TLS_SESSION_ID_AT || b[0] != TLS_HANDSHAKE_RECORD {
        return None;
    }
    let n = b[TLS_SESSION_ID_AT] as usize;
    if n == 0 || b.len() < TLS_SESSION_ID_AT + 1 + n {
        return None;
    }
    Some(&b[TLS_SESSION_ID_AT + 1..TLS_SESSION_ID_AT + 1 + n])
}

/// (extensions length field offset, extensions end offset)
fn hello_extensions(b: &[u8]) -> Option<(usize, usize)> {
    let mut p = TLS_SESSION_ID_AT;
    p += 1 + *b.get(p)? as usize;
    p += 2 + u16_at(b, p)?;
    p += 1 + *b.get(p)? as usize;
    Some((p, p + 2 + u16_at(b, p)?))
}

/// The span of the server name in a ClientHello record, if it has one.
pub(crate) fn sni_span(b: &[u8]) -> Option<(usize, usize)> {
    if b.len() <= TLS_RECORD_HEADER
        || b[0] != TLS_HANDSHAKE_RECORD
        || b[TLS_RECORD_HEADER] != TLS_CLIENT_HELLO
    {
        return None;
    }
    let limit = b.len().min(tls_record_end(b)?);
    let (mut p, ext_end) = hello_extensions(b)?;
    p += 2;
    while p + TLS_EXTENSION_HEADER <= ext_end.min(limit) {
        if u16_at(b, p)? == 0 {
            let start = p + SNI_NAME_AT;
            let n = u16_at(b, p + SNI_NAME_LENGTH_AT)?;
            if n > 0 && start + n <= limit {
                return Some((start, start + n));
            }
            return None;
        }
        p += TLS_EXTENSION_HEADER + u16_at(b, p + 2)?;
    }
    None
}

fn extension_types(b: &[u8], p: usize, end: usize) -> (Vec<u16>, usize) {
    let mut seen = Vec::new();
    let mut q = p + 2;
    while q + TLS_EXTENSION_HEADER <= end.min(b.len()) {
        match (u16_at(b, q), u16_at(b, q + 2)) {
            (Some(t), Some(l)) => {
                seen.push(t as u16);
                q += TLS_EXTENSION_HEADER + l;
            }
            _ => break,
        }
    }
    (seen, q)
}

fn spare_type(seen: &[u16]) -> Option<[u8; 2]> {
    let mut v = 0x0au16;
    while v < 0x100 {
        if !seen.contains(&((v << 8) | v)) {
            return Some([v as u8, v as u8]);
        }
        v += 0x10;
    }
    None
}

/// Keeps the length: a shorter name is padded with a spare extension, a
/// longer one takes its bytes from the session ID. Returns the hello up to
/// the end of the (new) name plus filler; the caller appends the rest.
fn fake_sni_decoy(
    hello: &[u8],
    start: usize,
    end: usize,
    name: &str,
) -> Result<Vec<u8>, &'static str> {
    let white = name.as_bytes();
    let shrink = (end - start) as isize - white.len() as isize;
    let sid_len = *hello
        .get(TLS_SESSION_ID_AT)
        .ok_or("malformed ClientHello")? as usize;
    let (ext_len_at, ext_end) = hello_extensions(hello).ok_or("malformed ClientHello")?;
    let ext_at = start - SNI_NAME_AT;
    let mut filler: Vec<u8> = Vec::new();
    let mut cut = 0usize;
    if shrink < 0 {
        cut = (-shrink) as usize;
    } else if shrink > 0 {
        let shrink = shrink as usize;
        cut = TLS_EXTENSION_HEADER.saturating_sub(shrink);
        let (seen, _) = extension_types(hello, ext_len_at, ext_end);
        let spare = spare_type(&seen).ok_or("no spare extension type")?;
        let body = shrink.saturating_sub(TLS_EXTENSION_HEADER);
        filler.extend_from_slice(&spare);
        filler.push((body >> 8) as u8);
        filler.push(body as u8);
        filler.resize(filler.len() + body, 0);
    }
    if cut > sid_len {
        return Err("the session ID is too short for the longer name");
    }
    if start > hello.len() {
        return Err("malformed ClientHello");
    }
    let mut d = hello[..start].to_vec();
    add_u16(&mut d, ext_len_at, cut as isize);
    for at in [SNI_LENGTH_AT, SNI_LIST_LENGTH_AT, SNI_NAME_LENGTH_AT] {
        add_u16(&mut d, ext_at + at, -shrink);
    }
    d.extend_from_slice(white);
    d.extend_from_slice(&filler);
    d[TLS_SESSION_ID_AT] = (sid_len - cut) as u8;
    let from = TLS_SESSION_ID_AT + 1 + sid_len - cut;
    if from + cut > d.len() {
        return Err("malformed ClientHello");
    }
    d.drain(from..from + cut);
    Ok(d)
}

/// Moves a server name that is not in the first packet to the front of the
/// extensions, behind a GREASE one: Chrome sends them in a random order.
fn name_first(hello: &mut [u8]) {
    let Some((start, _)) = sni_span(hello) else {
        return;
    };
    if start < FIRST_PACKET {
        return;
    }
    let at = start - SNI_NAME_AT;
    let Some(ext_len) = u16_at(hello, at + 2) else {
        return;
    };
    let end = at + TLS_EXTENSION_HEADER + ext_len;
    let Some((mut to, _)) = hello_extensions(hello) else {
        return;
    };
    to += 2;
    if let Some(t) = u16_at(hello, to) {
        if t & 0x0f0f == 0x0a0a {
            if let Some(l) = u16_at(hello, to + 2) {
                to += TLS_EXTENSION_HEADER + l;
            }
        }
    }
    if end > hello.len() || to > at {
        return;
    }
    let name: Vec<u8> = hello[at..end].to_vec();
    hello.copy_within(to..at, to + name.len());
    hello[to..to + name.len()].copy_from_slice(&name);
}

pub(crate) fn tls_record_split(data: &[u8], cuts: &[usize]) -> Option<Vec<u8>> {
    if data.len() <= TLS_RECORD_HEADER || data[0] != TLS_HANDSHAKE_RECORD {
        return None;
    }
    let end = tls_record_end(data)?;
    if end > data.len() {
        return None;
    }
    let body = &data[TLS_RECORD_HEADER..end];
    let mut bounds = vec![0usize];
    for &c in cuts {
        let c = c.checked_sub(TLS_RECORD_HEADER)?;
        if c <= *bounds.last().unwrap() || c >= body.len() {
            return None;
        }
        bounds.push(c);
    }
    bounds.push(body.len());
    let mut out = Vec::with_capacity(data.len() + TLS_RECORD_HEADER * cuts.len());
    for pair in bounds.windows(2) {
        let part = &body[pair[0]..pair[1]];
        out.extend_from_slice(&[
            data[0],
            data[1],
            data[2],
            (part.len() >> 8) as u8,
            part.len() as u8,
        ]);
        out.extend_from_slice(part);
    }
    out.extend_from_slice(&data[end..]);
    Some(out)
}

/// `SplitName` from Go: the hello re-framed with a record cut in the middle
/// of the server name (embed mode).
pub(crate) fn split_name(hello: &[u8]) -> Option<Vec<u8>> {
    let (start, end) = sni_span(hello)?;
    tls_record_split(hello, &[(start + end) / 2])
}

/// Cuts the real ClientHello into TLS records for a decoy of `n` bytes. One
/// cut is where the decoy ends; the name cut is in the middle of the real
/// name. A ClientHello not longer than the decoy gets more cuts before the
/// decoy's end, each makes it a record header longer. A very short hex
/// decoy leaves no room for a record before its end, then only the name is
/// cut. See Go `frame` for the firewall reasoning.
fn frame(data: &[u8], start: usize, end: usize, n: usize) -> Option<Vec<u8>> {
    let name = (start + end) / 2;
    let rec_end = tls_record_end(data)?;
    let mut early = ((n as isize - rec_end as isize + TLS_RECORD_HEADER as isize).max(0) as usize) / TLS_RECORD_HEADER;
    if n < FIRST_CUT {
        return tls_record_split(data, &[name]);
    }
    if early == 0 && name < n {
        early = 1;
    }
    // The headers of the early cuts move the rest on.
    let last = n.checked_sub(early * TLS_RECORD_HEADER)?;
    let mut cuts = Vec::new();
    let mut at = (name.saturating_sub(early / 2))
        .min(last.saturating_sub(early))
        .max(FIRST_CUT);
    while cuts.len() < early {
        cuts.push(at);
        at += 1;
    }
    cuts.push(last);
    if name > last {
        cuts.push(name);
    }
    tls_record_split(data, &cuts)
}

fn swap_plan(data: &[u8], start: usize, end: usize, o: &DecoyOption) -> DecoyPlan {
    let head = match fake_sni_decoy(data, start, end, &o.decoy) {
        Ok(head) => head,
        Err(e) => {
            return DecoyPlan {
                why: format!("swap: {e}"),
                ..Default::default()
            }
        }
    };
    let (Some(rec_end), Some(hello_end)) = (tls_record_end(data), tls_hello_end(data)) else {
        return DecoyPlan {
            why: "swap: the ClientHello is not one whole record".into(),
            ..Default::default()
        };
    };
    if data.len() < rec_end || rec_end < hello_end {
        return DecoyPlan {
            why: "swap: the ClientHello is not one whole record".into(),
            ..Default::default()
        };
    }
    let mut whole = head;
    whole.extend_from_slice(&data[end..rec_end]);
    name_first(&mut whole);
    // The last few bytes go out as a record of their own after the decoy.
    let Some(framed) = frame(data, start, end, rec_end) else {
        return DecoyPlan {
            why: "swap: the ClientHello is not one whole record".into(),
            ..Default::default()
        };
    };
    if framed.len() < rec_end || whole.len() != rec_end {
        return DecoyPlan {
            why: "swap: the ClientHello is not one whole record".into(),
            ..Default::default()
        };
    }
    DecoyPlan {
        real: framed[..rec_end].to_vec(),
        decoy: whole,
        tail: framed[rec_end..].to_vec(),
        how: "swap",
        why: String::new(),
    }
}

/// The decoy is Chrome 120's ClientHello: without a post-quantum key share
/// it fits in one packet. The rest is not longer, so it fits in one too.
fn hello_plan(data: &[u8], start: usize, end: usize, o: &DecoyOption) -> DecoyPlan {
    let decoy = super::decoy_client_hello(&o.decoy, UNPADDED);
    // frame makes two cuts
    let half = match tls_record_end(data) {
        Some(rec_end) => ((rec_end + 1) / 2 + TLS_RECORD_HEADER).min(ONE_PACKET),
        None => 0,
    };
    let decoy = decoy.map(|d| {
        let n = half as isize - d.len() as isize;
        fill_ticket(d, n)
    });
    let framed = decoy
        .as_ref()
        .and_then(|d| frame(data, start, end, d.len()));
    match (decoy, framed) {
        (Some(decoy), Some(framed)) if framed.len() >= decoy.len() => DecoyPlan {
            real: framed[..decoy.len()].to_vec(),
            tail: framed[decoy.len()..].to_vec(),
            decoy,
            how: "hello",
            why: String::new(),
        },
        _ => DecoyPlan {
            why: "hello: the ClientHello is not whole in the write, or too short for the decoy"
                .into(),
            ..Default::default()
        },
    }
}

fn hex_plan(data: &[u8], start: usize, end: usize, o: &DecoyOption) -> DecoyPlan {
    match frame(data, start, end, o.raw.len()) {
        Some(framed) if framed.len() >= o.raw.len() => {
            let n = o.raw.len();
            DecoyPlan {
                real: framed[..n].to_vec(),
                decoy: refreshed(&o.raw, &fresh_or(&o.raw, &o.fresh)),
                tail: framed[n..].to_vec(),
                how: "hex",
                why: String::new(),
            }
        }
        _ => DecoyPlan {
            why: "the ClientHello is not whole in the write, or too short for the hex decoy".into(),
            ..Default::default()
        },
    }
}

fn request_plan(data: &[u8], o: &DecoyOption) -> DecoyPlan {
    let (verb, path, how) = if o.method == DecoyMethod::Post {
        ("POST", "/api", "post")
    } else {
        ("GET", "/", "get")
    };
    if data.is_empty() {
        return DecoyPlan {
            why: "the write is empty".into(),
            ..Default::default()
        };
    }
    let n = (data.len() - 1).min(ONE_PACKET);
    DecoyPlan {
        real: data[..n].to_vec(),
        decoy: request_decoy(verb, path, &o.decoy, n),
        tail: data[n..].to_vec(),
        how,
        why: String::new(),
    }
}

fn request_decoy(verb: &str, path: &str, name: &str, n: usize) -> Vec<u8> {
    let head = format!("{verb} {path} HTTP/1.1\r\nHost: {name}\r\nX-Pad: ");
    let mut d = head.into_bytes();
    let pad = n.saturating_sub(d.len() + 4);
    d.resize(d.len() + pad, b'a');
    d.extend_from_slice(b"\r\n\r\n");
    d.truncate(n);
    d
}

pub(crate) fn build_decoy_plan(data: &[u8], o: &DecoyOption) -> (DecoyPlan, bool) {
    let Some((start, end)) = sni_span(data) else {
        return (
            DecoyPlan {
                why: "the write is no whole ClientHello with a server name (a mask above split or prefixed it?)"
                    .into(),
                ..Default::default()
            },
            false,
        );
    };
    let (plan, fallback): (
        fn(&[u8], usize, usize, &DecoyOption) -> DecoyPlan,
        Option<fn(&[u8], usize, usize, &DecoyOption) -> DecoyPlan>,
    ) = match o.method {
        DecoyMethod::Hello => (hello_plan, Some(swap_plan)),
        DecoyMethod::Swap => (swap_plan, Some(hello_plan)),
        DecoyMethod::Hex => (hex_plan, None),
        DecoyMethod::Get | DecoyMethod::Post => (|d, _, _, o| request_plan(d, o), None),
        DecoyMethod::Embed => {
            return (
                DecoyPlan {
                    why: "embed is not a kernel decoy".into(),
                    ..Default::default()
                },
                false,
            )
        }
    };
    let mut p = plan(data, start, end, o);
    if p.real.is_empty() {
        if let Some(fallback) = fallback {
            let mut why = p.why.clone();
            p = fallback(data, start, end, o);
            if !p.why.is_empty() {
                if !why.is_empty() {
                    why.push_str("; ");
                }
                why.push_str(&p.why);
            }
            p.why = why;
        }
    }
    let ok = !p.real.is_empty() && p.real.len() == p.decoy.len();
    (p, ok)
}

/// Makes `hello` `n` bytes longer with a session ticket, as browsers send
/// one to servers they know.
fn fill_ticket(mut hello: Vec<u8>, n: isize) -> Vec<u8> {
    if n <= 0 {
        return hello;
    }
    let n = n as usize;
    let Some((p, end)) = hello_extensions(&hello) else {
        return hello;
    };
    let mut at = p + 2;
    while at < end {
        let (Some(t), Some(l)) = (u16_at(&hello, at), u16_at(&hello, at + 2)) else {
            return hello;
        };
        if t == SESSION_TICKET {
            // The lengths of the extension, of all of them, of the
            // ClientHello and of its record. (Handshake length is 3 bytes;
            // Go adjusts the u16 at record+2, which is its low half.)
            for length_at in [at + 2, p, TLS_RECORD_HEADER + 2, 3] {
                add_u16(&mut hello, length_at, n as isize);
            }
            let mut ticket = vec![0u8; n];
            rand::thread_rng().fill_bytes(&mut ticket);
            let insert_at = at + TLS_EXTENSION_HEADER;
            let tail: Vec<u8> = hello.drain(insert_at..).collect();
            hello.extend_from_slice(&ticket);
            hello.extend_from_slice(&tail);
            return hello;
        }
        at += TLS_EXTENSION_HEADER + l;
    }
    hello
}

/// A ClientHello like the decoy's, `None` when the decoy is none. Its first
/// packet has to hold the whole name.
pub(crate) fn probe_hello(o: &DecoyOption) -> Option<Vec<u8>> {
    for _ in 0..24 {
        let hello = if o.method == DecoyMethod::Hex {
            Some(refreshed(&o.raw, &fresh_or(&o.raw, &o.fresh)))
        } else {
            super::decoy_client_hello(&o.decoy, 0)
        }?;
        if let Some((_, end)) = sni_span(&hello) {
            if end + PROBE_BYTES <= hello.len() {
                return Some(hello);
            }
        }
    }
    None
}

/// The spans of a hex decoy that are refreshed with random bytes on each
/// use (random, session ID, key shares). Mirrors Go `freshSpans`; the
/// config parser normally fills `DecoyOption::fresh`, this is for tests and
/// as a fallback.
pub(crate) fn fresh_spans(h: &[u8]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    if h.len() <= TLS_SESSION_ID_AT
        || h[0] != TLS_HANDSHAKE_RECORD
        || h[TLS_RECORD_HEADER] != TLS_CLIENT_HELLO
    {
        return spans;
    }
    let sid_len = h[TLS_SESSION_ID_AT] as usize;
    if TLS_SESSION_ID_AT + 1 + sid_len > h.len() {
        return Vec::new();
    }
    spans.push((
        TLS_RECORD_HEADER + TLS_HANDSHAKE_HEADER + 2,
        TLS_SESSION_ID_AT,
    ));
    spans.push((TLS_SESSION_ID_AT + 1, TLS_SESSION_ID_AT + 1 + sid_len));
    let Some((p, end)) = hello_extensions(h) else {
        return Vec::new();
    };
    let mut q = p + 2;
    while q + TLS_EXTENSION_HEADER <= end {
        let (Some(t), Some(l)) = (u16_at(h, q), u16_at(h, q + 2)) else {
            break;
        };
        if t == 51 {
            let list = q + TLS_EXTENSION_HEADER + 2;
            let Some(list_len) = u16_at(h, list - 2) else {
                break;
            };
            let mut k = list;
            while k + 4 <= list + list_len {
                let Some(share_len) = u16_at(h, k + 2) else {
                    break;
                };
                if k + 4 + share_len > h.len() {
                    return Vec::new();
                }
                spans.push((k + 4, k + 4 + share_len));
                k += 4 + share_len;
            }
        }
        q += TLS_EXTENSION_HEADER + l;
    }
    spans
}

fn fresh_or(raw: &[u8], fresh: &[(usize, usize)]) -> Vec<(usize, usize)> {
    if fresh.is_empty() {
        fresh_spans(raw)
    } else {
        fresh.to_vec()
    }
}

pub(crate) fn refreshed(hello: &[u8], spans: &[(usize, usize)]) -> Vec<u8> {
    let mut h = hello.to_vec();
    let mut rng = rand::thread_rng();
    for &(from, to) in spans {
        if from < to && to <= h.len() {
            rng.fill_bytes(&mut h[from..to]);
        }
    }
    h
}

pub(crate) fn is_change_cipher_spec(p: &[u8]) -> bool {
    p.len() == 6 && p[0] == 0x14 && p[3] == 0 && p[4] == 1
}

/// `b` is the start of a ClientHello record, a later write brings the rest.
pub(crate) fn partial_hello(b: &[u8]) -> bool {
    !b.is_empty()
        && b[0] == TLS_HANDSHAKE_RECORD
        && (b.len() == 1 || b[1] == 3)
        && (b.len() <= TLS_RECORD_HEADER
            || (b[TLS_RECORD_HEADER] == TLS_CLIENT_HELLO
                && tls_record_end(b).is_some_and(|end| b.len() < end)))
}

pub(crate) fn second_hello_at(p: &[u8]) -> Option<usize> {
    let mut at = 0;
    if p.len() > 6 && is_change_cipher_spec(&p[..6]) {
        at = 6;
    }
    if p.len() > at + TLS_RECORD_HEADER
        && p[at] == TLS_HANDSHAKE_RECORD
        && p[at + TLS_RECORD_HEADER] == TLS_CLIENT_HELLO
    {
        return Some(at);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialmode::{DecoyDrop, DecoyMethod};

    /// A minimal but well-formed ClientHello record with the given SNI and
    /// a 32-byte session ID, plus a session-ticket extension so
    /// `fill_ticket` has somewhere to go.
    fn test_hello(name: &str) -> Vec<u8> {
        let mut exts = Vec::new();
        // server_name
        let mut sni = Vec::new();
        sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name.as_bytes());
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni);
        // session ticket (empty)
        exts.extend_from_slice(&35u16.to_be_bytes());
        exts.extend_from_slice(&0u16.to_be_bytes());
        // supported_versions-ish filler to make the hello longer
        exts.extend_from_slice(&43u16.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.extend_from_slice(&[2, 0x03, 0x04]);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // version
        body.extend_from_slice(&[7u8; 32]); // random
        body.push(32); // session id len
        body.extend_from_slice(&[9u8; 32]);
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1); // compression methods len
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hello = vec![0x16, 0x03, 0x01];
        hello.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        hello.push(0x01);
        hello.extend_from_slice(&[
            (body.len() >> 16) as u8,
            (body.len() >> 8) as u8,
            body.len() as u8,
        ]);
        hello.extend_from_slice(&body);
        hello
    }

    fn opt(method: DecoyMethod, decoy: &str) -> DecoyOption {
        DecoyOption {
            method,
            drop: DecoyDrop::Auto,
            strict: false,
            decoy: decoy.into(),
            raw: Vec::new(),
            fresh: Vec::new(),
        }
    }

    #[test]
    fn sni_span_finds_name() {
        let hello = test_hello("real.example.com");
        let (start, end) = sni_span(&hello).expect("sni");
        assert_eq!(&hello[start..end], b"real.example.com");
        assert!(sni_span(&hello[..20]).is_none());
        assert!(sni_span(b"GET / HTTP/1.1\r\n\r\n").is_none());
    }

    #[test]
    fn fake_sni_preserves_length() {
        for decoy_name in [
            "a.co",
            "chatgpt.com",
            "a-much-longer-decoy-name.example.org",
        ] {
            let hello = test_hello("real.example.com");
            let (start, end) = sni_span(&hello).unwrap();
            let head = fake_sni_decoy(&hello, start, end, decoy_name).expect("fake sni");
            let mut whole = head;
            whole.extend_from_slice(&hello[end..]);
            assert_eq!(whole.len(), hello.len(), "decoy {decoy_name}");
            let (s, e) = sni_span(&whole).expect("decoy sni");
            assert_eq!(&whole[s..e], decoy_name.as_bytes());
            // Record and handshake lengths still describe the whole record.
            assert_eq!(tls_record_end(&whole), Some(whole.len()));
        }
    }

    #[test]
    fn swap_plan_frames() {
        let hello = test_hello("real.example.com");
        let (plan, ok) = build_decoy_plan(&hello, &opt(DecoyMethod::Swap, "chatgpt.com"));
        assert!(ok, "why: {}", plan.why);
        assert_eq!(plan.how, "swap");
        assert_eq!(plan.real.len(), plan.decoy.len());
        assert_eq!(plan.real.len(), hello.len());
        // real+tail re-frames the hello: stripping record headers gives it back.
        let framed = [plan.real.clone(), plan.tail.clone()].concat();
        let mut stripped = Vec::new();
        let mut at = 0;
        while at < framed.len() {
            let end = tls_record_end(&framed[at..]).unwrap() + at;
            stripped.extend_from_slice(&framed[at + TLS_RECORD_HEADER..end]);
            at = end;
        }
        assert_eq!(stripped, hello[TLS_RECORD_HEADER..]);
        let (s, e) = sni_span(&plan.decoy).unwrap();
        assert_eq!(&plan.decoy[s..e], b"chatgpt.com");
    }

    #[test]
    fn hex_plan_frames() {
        let hello = test_hello("real.example.com");
        let mut o = opt(DecoyMethod::Hex, "");
        o.raw = vec![0x16, 0x03, 0x01, 0x00, 0x20];
        o.raw.resize(64, 0x41);
        let (plan, ok) = build_decoy_plan(&hello, &o);
        assert!(ok, "why: {}", plan.why);
        assert_eq!(plan.real.len(), 64);
        assert_eq!(plan.decoy.len(), 64);
        // A record header follows the decoy's end.
        assert_eq!(plan.tail[0], TLS_HANDSHAKE_RECORD);
    }

    #[test]
    fn request_plan_lengths() {
        let hello = test_hello("real.example.com");
        let (plan, ok) = build_decoy_plan(&hello, &opt(DecoyMethod::Get, "chatgpt.com"));
        assert!(ok);
        assert_eq!(plan.real.len(), plan.decoy.len());
        assert_eq!(plan.tail.len(), 1);
        assert!(plan
            .decoy
            .starts_with(b"GET / HTTP/1.1\r\nHost: chatgpt.com\r\n"));
        assert!(plan.decoy.ends_with(b"\r\n\r\n"));
    }

    #[test]
    fn frame_cuts() {
        let hello = test_hello("real.example.com");
        let (start, end) = sni_span(&hello).unwrap();
        // Decoy longer than the hello: early cuts pad the framing out.
        let n = hello.len() + 40;
        let framed = frame(&hello, start, end, n).expect("frame");
        assert!(framed.len() >= n);
        // The cut at n is a record boundary.
        assert_eq!(framed[n], TLS_HANDSHAKE_RECORD);
        // Tiny decoy: only the name cut.
        let framed = frame(&hello, start, end, 5).expect("frame small");
        assert_eq!(framed.len(), hello.len() + TLS_RECORD_HEADER);
        // A 16-byte hex decoy against a long hello: no early cuts, the
        // last cut is at 16 and the name cut follows it.
        let framed = frame(&hello, start, end, 16).expect("frame hex16");
        assert_eq!(framed[16], TLS_HANDSHAKE_RECORD);
    }

    #[test]
    fn partial_and_second_hello() {
        let hello = test_hello("real.example.com");
        assert!(partial_hello(&hello[..10]));
        assert!(!partial_hello(&hello));
        assert!(!partial_hello(b"GET "));
        let mut ccs = vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
        assert!(is_change_cipher_spec(&ccs));
        ccs.extend_from_slice(&hello);
        assert_eq!(second_hello_at(&ccs), Some(6));
        assert_eq!(second_hello_at(&hello), Some(0));
    }

    #[test]
    fn split_name_cuts_mid_name() {
        let hello = test_hello("real.example.com");
        let split = split_name(&hello).expect("split");
        assert_eq!(split.len(), hello.len() + TLS_RECORD_HEADER);
        assert!(split_name(b"nope").is_none());
    }
}
