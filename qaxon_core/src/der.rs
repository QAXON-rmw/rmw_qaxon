//! Minimal DER helpers shared by Certificate Transparency and ML-DSA X.509
//! parsing/building. Only definite-length DER is accepted.

#[derive(Clone, Copy, Debug)]
pub(crate) struct DerTlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub raw: &'a [u8],
}

pub(crate) fn read_tlv<'a>(
    data: &'a [u8],
    pos: &mut usize,
    label: &str,
) -> Result<DerTlv<'a>, String> {
    if *pos >= data.len() {
        return Err(format!("truncated DER while reading {label}"));
    }
    let start = *pos;
    let tag = data[*pos];
    *pos += 1;
    if *pos >= data.len() {
        return Err(format!("truncated DER length while reading {label}"));
    }
    let first = data[*pos];
    *pos += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || *pos + count > data.len() {
            return Err(format!("invalid DER length while reading {label}"));
        }
        if data[*pos] == 0 {
            return Err(format!("non-minimal DER length while reading {label}"));
        }
        let mut len = 0usize;
        for _ in 0..count {
            len = (len << 8) | data[*pos] as usize;
            *pos += 1;
        }
        if len < 0x80 {
            return Err(format!("non-minimal DER length while reading {label}"));
        }
        len
    };
    let end = pos
        .checked_add(len)
        .ok_or_else(|| format!("DER length overflow while reading {label}"))?;
    if end > data.len() {
        return Err(format!("truncated DER value while reading {label}"));
    }
    let content = &data[*pos..end];
    *pos = end;
    Ok(DerTlv {
        tag,
        content,
        raw: &data[start..end],
    })
}

pub(crate) fn read_exact_tlv<'a>(
    data: &'a [u8],
    expected_tag: u8,
    label: &str,
) -> Result<DerTlv<'a>, String> {
    let mut pos = 0;
    let tlv = read_tlv(data, &mut pos, label)?;
    if tlv.tag != expected_tag {
        return Err(format!(
            "invalid DER tag 0x{:02x} for {label}, expected 0x{expected_tag:02x}",
            tlv.tag
        ));
    }
    if pos != data.len() {
        return Err(format!("trailing DER bytes after {label}"));
    }
    Ok(tlv)
}

pub(crate) fn encode_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len() - 1);
        let significant = &bytes[first..];
        let mut out = Vec::with_capacity(1 + significant.len());
        out.push(0x80 | significant.len() as u8);
        out.extend_from_slice(significant);
        out
    }
}

pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + content.len());
    out.push(tag);
    out.extend_from_slice(&encode_len(content.len()));
    out.extend_from_slice(content);
    out
}

pub(crate) fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|part| part.len()).sum();
    let mut content = Vec::with_capacity(total);
    for part in parts {
        content.extend_from_slice(part);
    }
    tlv(0x30, &content)
}

pub(crate) fn oid_content(oid: &str) -> Result<Vec<u8>, String> {
    let arcs: Vec<u64> = oid
        .split('.')
        .map(|part| {
            part.parse::<u64>()
                .map_err(|_| format!("invalid OID arc in '{oid}'"))
        })
        .collect::<Result<_, _>>()?;
    if arcs.len() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) {
        return Err(format!("invalid OID '{oid}'"));
    }
    let mut out = Vec::new();
    encode_oid_arc(arcs[0] * 40 + arcs[1], &mut out);
    for arc in &arcs[2..] {
        encode_oid_arc(*arc, &mut out);
    }
    Ok(out)
}

fn encode_oid_arc(mut arc: u64, out: &mut Vec<u8>) {
    let mut buf = [0u8; 10];
    let mut pos = buf.len();
    pos -= 1;
    buf[pos] = (arc & 0x7f) as u8;
    arc >>= 7;
    while arc > 0 {
        pos -= 1;
        buf[pos] = ((arc & 0x7f) as u8) | 0x80;
        arc >>= 7;
    }
    out.extend_from_slice(&buf[pos..]);
}

pub(crate) fn encode_oid(oid: &str) -> Result<Vec<u8>, String> {
    Ok(tlv(0x06, &oid_content(oid)?))
}

pub(crate) fn encode_integer_u64(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut pos = 0;
    while pos < bytes.len() - 1 && bytes[pos] == 0 {
        pos += 1;
    }
    let mut content = bytes[pos..].to_vec();
    if content[0] & 0x80 != 0 {
        content.insert(0, 0);
    }
    tlv(0x02, &content)
}
