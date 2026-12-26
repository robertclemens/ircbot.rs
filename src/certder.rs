//! A small, bounded DER reader for the two things the bot wants out of a
//! server's certificate that rustls does not hand over (2.5.7): the names it
//! carries (DNS subject alternative names, else the common name; C
//! `cert_names`) and whether its subject equals its issuer (to say
//! "self-signed" the way OpenSSL does).  No new crate: X.509 is a few nested
//! SEQUENCEs.  The certificate comes from the network, so every length is
//! checked against what is left of its parent, only definite lengths of at
//! most four bytes and single-byte tags are read, nesting is a fixed number of
//! levels (no recursion), and anything unexpected is "no names" / "unknown".

/// The longest DNS name taken from a SAN entry (C: `dl > 64` is skipped).
const SAN_NAME_MAX: usize = 64;
/// The raw name list's room (C `char raw[512]`, a name needs 70 free).
const RAW_MAX: usize = 512;

/// One TLV: (tag, contents) and the bytes after it.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    if tag & 0x1f == 0x1f {
        return None; // a multi-byte tag: nothing here uses one
    }
    let (&l0, rest) = rest.split_first()?;
    let (len, rest) = if l0 < 0x80 {
        (usize::from(l0), rest)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None; // indefinite, or a length longer than four bytes
        }
        let mut v = 0usize;
        for &c in &rest[..n] {
            v = (v << 8) | usize::from(c);
        }
        (v, &rest[n..])
    };
    if len > rest.len() {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// The contents of a SEQUENCE (0x30) at the start of `b`, and what follows.
fn seq(b: &[u8]) -> Option<(&[u8], &[u8])> {
    match tlv(b)? {
        (0x30, c, r) => Some((c, r)),
        _ => None,
    }
}

/// The pieces of a certificate's TBS part this reader uses.
struct Tbs<'a> {
    issuer: &'a [u8],
    subject: &'a [u8],
    /// the extensions' SEQUENCE OF contents, when there are any
    exts: Option<&'a [u8]>,
}

fn tbs(der: &[u8]) -> Option<Tbs<'_>> {
    let (cert, _) = seq(der)?;
    let (t, _) = seq(cert)?;
    let mut rest = t;
    // [0] version, optional
    if let Some((0xa0, _, r)) = tlv(rest) {
        rest = r;
    }
    let (tag, _, r) = tlv(rest)?; // serialNumber INTEGER
    if tag != 0x02 {
        return None;
    }
    let (tag, _, r) = tlv(r)?; // signature AlgorithmIdentifier
    if tag != 0x30 {
        return None;
    }
    let (tag, issuer_c, r) = tlv(r)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, _, r) = tlv(r)?; // validity
    if tag != 0x30 {
        return None;
    }
    let (tag, subject_c, r) = tlv(r)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, _, mut r) = tlv(r)?; // subjectPublicKeyInfo
    if tag != 0x30 {
        return None;
    }
    let mut exts = None;
    // issuerUniqueID [1], subjectUniqueID [2], extensions [3]
    while let Some((tag, c, next)) = tlv(r) {
        if tag == 0xa3 {
            exts = seq(c).map(|(e, _)| e);
        }
        r = next;
    }
    Some(Tbs {
        issuer: issuer_c,
        subject: subject_c,
        exts,
    })
}

/// Is the certificate's subject the same name as its issuer?  None when the
/// DER is not a certificate this reader follows.
pub fn self_issued(der: &[u8]) -> Option<bool> {
    let t = tbs(der)?;
    Some(t.subject == t.issuer)
}

/// The dNSName entries of the subject alternative name extension.
fn san_dns(exts: &[u8], out: &mut String) {
    let mut e = exts;
    while let Some((0x30, ext, next)) = tlv(e) {
        e = next;
        let Some((0x06, oid, r)) = tlv(ext) else {
            continue;
        };
        if oid != [0x55, 0x1d, 0x11] {
            continue;
        }
        let mut r = r;
        if let Some((0x01, _, after)) = tlv(r) {
            r = after; // critical BOOLEAN
        }
        let Some((0x04, val, _)) = tlv(r) else {
            continue;
        };
        let Some((names, _)) = seq(val) else {
            continue;
        };
        let mut n = names;
        while let Some((tag, c, next)) = tlv(n) {
            n = next;
            if out.len() + 70 >= RAW_MAX {
                return;
            }
            if tag != 0x82 || c.is_empty() || c.len() > SAN_NAME_MAX {
                continue;
            }
            if !out.is_empty() {
                out.push(' ');
            }
            out.extend(
                c.iter()
                    .map(|&b| if b.is_ascii() { b as char } else { '?' }),
            );
        }
    }
}

/// The first commonName of a subject Name.
fn subject_cn(subject: &[u8]) -> Option<String> {
    let mut rdns = subject;
    while let Some((0x31, set, next)) = tlv(rdns) {
        rdns = next;
        let mut atvs = set;
        while let Some((0x30, atv, anext)) = tlv(atvs) {
            atvs = anext;
            let Some((0x06, oid, v)) = tlv(atv) else {
                continue;
            };
            if oid != [0x55, 0x04, 0x03] {
                continue;
            }
            let (tag, c, _) = tlv(v)?;
            // UTF8String, PrintableString, T61String, IA5String
            if !matches!(tag, 0x0c | 0x13 | 0x14 | 0x16) || c.is_empty() || c.len() > 127 {
                return None;
            }
            return Some(
                c.iter()
                    .map(|&b| if b.is_ascii() { b as char } else { '?' })
                    .collect(),
            );
        }
    }
    None
}

/// The names a certificate carries, space separated (the raw list: the caller
/// cleans it with `pool_rec::tls_clean_names`).  Empty when none or when the
/// DER is not understood.  C `cert_names`.
pub fn names(der: &[u8]) -> String {
    let Some(t) = tbs(der) else {
        return String::new();
    };
    let mut raw = String::new();
    if let Some(e) = t.exts {
        san_dns(e, &mut raw);
    }
    if raw.is_empty()
        && let Some(cn) = subject_cn(t.subject)
    {
        raw = cn;
    }
    raw
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(tag: u8, c: &[u8]) -> Vec<u8> {
        let mut o = vec![tag];
        if c.len() < 0x80 {
            o.push(c.len() as u8);
        } else {
            o.extend([0x82, (c.len() >> 8) as u8, c.len() as u8]);
        }
        o.extend_from_slice(c);
        o
    }

    fn name_cn(cn: &str) -> Vec<u8> {
        let atv = enc(
            0x30,
            &[enc(0x06, &[0x55, 4, 3]), enc(0x0c, cn.as_bytes())].concat(),
        );
        enc(0x30, &enc(0x31, &atv))
    }

    fn cert(issuer: &[u8], subject: &[u8], san: &[&str]) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend(enc(0xa0, &enc(0x02, &[2])));
        t.extend(enc(0x02, &[1]));
        t.extend(enc(0x30, &enc(0x06, &[1, 2, 3])));
        t.extend_from_slice(issuer);
        t.extend(enc(0x30, &[]));
        t.extend_from_slice(subject);
        t.extend(enc(0x30, &[]));
        if !san.is_empty() {
            let gn: Vec<u8> = san.iter().flat_map(|n| enc(0x82, n.as_bytes())).collect();
            let ext = enc(
                0x30,
                &[enc(0x06, &[0x55, 0x1d, 0x11]), enc(0x04, &enc(0x30, &gn))].concat(),
            );
            t.extend(enc(0xa3, &enc(0x30, &ext)));
        }
        enc(
            0x30,
            &[enc(0x30, &t), enc(0x30, &[]), enc(0x03, &[0])].concat(),
        )
    }

    #[test]
    fn names_from_san_then_cn() {
        let n = name_cn("ca");
        let c = cert(
            &n,
            &name_cn("cn.example.net"),
            &["a.example.net", "*.b.example.net"],
        );
        assert_eq!(names(&c), "a.example.net *.b.example.net");
        let c = cert(&n, &name_cn("cn.example.net"), &[]);
        assert_eq!(names(&c), "cn.example.net");
        assert_eq!(self_issued(&c), Some(false));
        let me = name_cn("me");
        assert_eq!(self_issued(&cert(&me, &me, &[])), Some(true));
    }

    #[test]
    fn long_and_many_names_are_bounded() {
        let n = name_cn("ca");
        let long = "a".repeat(65);
        let c = cert(&n, &name_cn("cn"), &[&long, "ok.example.net"]);
        assert_eq!(names(&c), "ok.example.net");
        let many: Vec<String> = (0..100).map(|i| format!("host{i}.example.net")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        let c = cert(&n, &name_cn("cn"), &refs);
        assert!(names(&c).len() < RAW_MAX);
    }

    #[test]
    fn hostile_input_is_refused_not_followed() {
        let n = name_cn("ca");
        let good = cert(&n, &name_cn("x.example.net"), &["x.example.net"]);
        // every truncation, every single-byte corruption: no panic
        for i in 0..good.len() {
            let _ = names(&good[..i]);
            let _ = self_issued(&good[..i]);
            let mut bad = good.clone();
            bad[i] ^= 0xff;
            let _ = names(&bad);
            let _ = self_issued(&bad);
        }
        // lengths that run past the data, indefinite, five-byte lengths, a
        // multi-byte tag
        assert!(tlv(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 1]).is_none());
        assert!(tlv(&[0x30, 0x80, 1, 2]).is_none());
        assert!(tlv(&[0x30, 0x85, 0, 0, 0, 0, 1, 1]).is_none());
        assert!(tlv(&[0x1f, 0x01, 0x00]).is_none());
        assert!(tlv(&[0x30, 0x05, 1]).is_none());
        assert_eq!(names(&[]), "");
        assert_eq!(names(&[0x30, 0x84, 0x7f, 0xff, 0xff, 0xff]), "");
        // deeply nested SEQUENCEs: read in a loop, never recursed
        let mut deep = vec![0x05, 0x00];
        for _ in 0..2000 {
            deep = enc(0x30, &deep);
        }
        assert_eq!(names(&deep), "");
        assert!(self_issued(&deep).is_none());
        // non-ASCII bytes in a name become '?'
        let c = cert(&n, &name_cn("x"), &[]);
        assert!(names(&c).is_ascii());
    }
}
