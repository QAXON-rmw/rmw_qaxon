const COMPRESSION_THRESHOLD: usize = 1024;
pub(crate) const MAX_DECOMPRESSED_BYTES: usize = 512 * 1024 * 1024;

use std::borrow::Cow;
use std::io::Read;

/// A payload that is either passed through or zstd-compressed. This lets a
/// transport avoid a full-frame copy when compression is disabled or the
/// prefix probe decides the frame is already high-entropy.
pub enum Prepared<'a> {
    Raw(&'a [u8]),
    Compressed(Vec<u8>),
}

fn compression_level() -> i32 {
    static LEVEL: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    *LEVEL.get_or_init(|| {
        std::env::var("QAXON_COMPRESSION_LEVEL")
            .ok()
            .and_then(|v| v.parse::<i32>().ok())
            .unwrap_or(1)
    })
}

/// Cached `QAXON_COMPRESSION` decision. `2` means not read yet.
static COMPRESSION_ENABLED: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(2);

pub fn compression_enabled() -> bool {
    use std::sync::atomic::Ordering;
    let cached = COMPRESSION_ENABLED.load(Ordering::Relaxed);
    if cached != 2 {
        return cached == 1;
    }
    let val = std::env::var("QAXON_COMPRESSION").ok();
    let enabled = match val.as_deref() {
        None | Some("1") | Some("true") | Some("yes") | Some("on") => true,
        Some("0") | Some("false") | Some("no") | Some("off") => false,
        _ => true,
    };
    COMPRESSION_ENABLED.store(enabled as u8, Ordering::Relaxed);
    enabled
}

#[cfg(test)]
fn reset_compression_cache() {
    COMPRESSION_ENABLED.store(2, std::sync::atomic::Ordering::Relaxed);
}

pub fn prepare(data: &[u8]) -> Prepared<'_> {
    if data.len() <= COMPRESSION_THRESHOLD || !compression_enabled() {
        return Prepared::Raw(data);
    }
    let level = compression_level();
    // Large sensor frames are often already high-entropy (raw camera noise,
    // lidar returns). Compressing several MiB only to fall back to the
    // uncompressed path adds tail latency. Probe a small prefix first and skip
    // the full compression when it does not compress.
    const SAMPLE_BYTES: usize = 64 * 1024;
    if data.len() > 4 * SAMPLE_BYTES {
        match zstd::bulk::compress(&data[..SAMPLE_BYTES], level) {
            Ok(sample) if sample.len() + 5 >= SAMPLE_BYTES => {
                return Prepared::Raw(data);
            }
            _ => {}
        }
    }
    match zstd::bulk::compress(data, level) {
        Ok(compressed) if compressed.len() + 5 < data.len() + 1 => Prepared::Compressed(compressed),
        _ => Prepared::Raw(data),
    }
}

/// Cheap probe used by the broker to choose between the TCP control path and
/// the loss-tolerant QUIC bulk path. A compressible camera/gradient frame is
/// small after compression and does better on the lower-latency control link;
/// an incompressible 1 MiB payload needs QUIC to survive Wi-Fi loss.
pub fn is_compressible(data: &[u8]) -> bool {
    let sample = &data[..data.len().min(4096)];
    if sample.len() < 64 {
        return false;
    }
    match zstd::bulk::compress(sample, 1) {
        Ok(compressed) => compressed.len() + 5 < sample.len() / 2,
        Err(_) => false,
    }
}

pub fn compress(data: &[u8]) -> Vec<u8> {
    let original_len = data.len();
    match prepare(data) {
        Prepared::Raw(data) => {
            let mut out = Vec::with_capacity(data.len() + 1);
            out.push(0);
            out.extend_from_slice(data);
            out
        }
        Prepared::Compressed(compressed) => {
            let mut out = Vec::with_capacity(5 + compressed.len());
            out.push(1);
            out.extend_from_slice(&(original_len as u32).to_be_bytes());
            out.extend_from_slice(&compressed);
            out
        }
    }
}

pub fn decompress(data: &[u8]) -> Result<Vec<u8>, &'static str> {
    decompress_cow(data).map(Cow::into_owned)
}

/// Decompress without copying the common uncompressed payload.
pub fn decompress_cow(data: &[u8]) -> Result<Cow<'_, [u8]>, &'static str> {
    if data.is_empty() {
        return Err("decompression failed");
    }
    if data[0] == 0 {
        return Ok(Cow::Borrowed(&data[1..]));
    }
    if data.len() < 5 {
        return Err("decompression failed");
    }
    let original_len = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
    if original_len > MAX_DECOMPRESSED_BYTES {
        return Err("decompression failed");
    }
    // The bulk decoder is measurably faster for the common sensor/image range.
    // Keep the streaming path for large frames so an attacker-controlled
    // 4-byte length cannot force a huge up-front allocation.
    const BULK_LIMIT: usize = 8 * 1024 * 1024;
    if original_len <= BULK_LIMIT {
        let out =
            zstd::bulk::decompress(&data[5..], original_len).map_err(|_| "decompression failed")?;
        if out.len() != original_len {
            return Err("decompression failed");
        }
        return Ok(Cow::Owned(out));
    }
    // Decode incrementally so a lying length header cannot force a large
    // up-front allocation. The `take` cap also bounds decompression bombs.
    let decoder =
        zstd::stream::read::Decoder::new(&data[5..]).map_err(|_| "decompression failed")?;
    let mut out = Vec::new();
    decoder
        .take(MAX_DECOMPRESSED_BYTES as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| "decompression failed")?;
    if out.len() > MAX_DECOMPRESSED_BYTES || out.len() != original_len {
        return Err("decompression failed");
    }
    Ok(Cow::Owned(out))
}

/// Decompress data directly into the output buffer, avoiding an intermediate
/// Vec allocation.  Returns the number of decompressed bytes on success.
///
/// When `data` aliases `out` (e.g. after `try_take` wrote compressed data
/// into the output buffer), the compressed payload is first moved to the
/// end of `out` to guarantee non-overlapping source and destination for the
/// zstd decoder.  If there is not enough room at the end, falls back to a
/// temporary allocation.
pub fn decompress_into(data: &[u8], out: &mut [u8]) -> Option<usize> {
    if data.is_empty() || out.is_empty() {
        return None;
    }
    if data[0] == 0 {
        let payload = &data[1..];
        let len = payload.len().min(out.len());
        out[..len].copy_from_slice(&payload[..len]);
        return Some(len);
    }
    if data.len() < 5 {
        return None;
    }
    let original_len = u32::from_be_bytes(data[1..5].try_into().ok()?) as usize;
    if original_len > out.len() {
        return None;
    }
    let payload = &data[5..];
    let payload_len = payload.len();

    let aliased = std::ptr::eq(data.as_ptr(), out.as_ptr());
    if aliased && payload_len > 0 && out.len() >= original_len + payload_len {
        // Move payload to end so source and destination don't overlap.
        let dst = out.len() - payload_len;
        out.copy_within(5..5 + payload_len, dst);
        let (dest, src) = out.split_at_mut(original_len);
        let src_offset = dst - original_len;
        zstd::bulk::decompress_to_buffer(&src[src_offset..src_offset + payload_len], dest).ok()
    } else if !aliased || payload_len == 0 {
        zstd::bulk::decompress_to_buffer(payload, &mut out[..original_len]).ok()
    } else {
        // Not enough room for non-overlapping layout — use a temp Vec. Decode
        // incrementally so a lying length header cannot force a huge alloc,
        // and copy the *actual* decoded length (which need not equal the
        // claimed `original_len`) to avoid a slice-length panic.
        let decoder = zstd::stream::read::Decoder::new(payload).ok()?;
        let mut d = Vec::new();
        decoder
            .take(MAX_DECOMPRESSED_BYTES as u64 + 1)
            .read_to_end(&mut d)
            .ok()?;
        if d.len() > original_len || d.len() > out.len() {
            return None;
        }
        out[..d.len()].copy_from_slice(&d);
        Some(d.len())
    }
}

pub fn decompressed_size(data: &[u8]) -> Option<usize> {
    if data.is_empty() {
        return None;
    }
    if data[0] == 0 {
        return Some(data.len().saturating_sub(1));
    }
    if data.len() < 5 {
        return None;
    }
    let size = u32::from_be_bytes(data[1..5].try_into().ok()?) as usize;
    if size > MAX_DECOMPRESSED_BYTES {
        return None;
    }
    Some(size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip_small() {
        let input = vec![42u8; 512];
        let compressed = compress(&input);
        assert_eq!(compressed[0], 0); // uncompressed flag
        let decompressed = decompress(&compressed).unwrap();
        assert_eq!(decompressed, input);
    }

    #[test]
    fn test_decompress_uncompressed() {
        let input = vec![10u8, 20, 30];
        let mut data = vec![0u8];
        data.extend_from_slice(&input);
        let result = decompress(&data).unwrap();
        assert_eq!(result, input);
    }

    #[test]
    fn test_compression_disabled() {
        reset_compression_cache();
        std::env::set_var("QAXON_COMPRESSION", "0");
        assert!(!compression_enabled());
        let input = vec![0u8; 8192];
        let compressed = compress(&input);
        assert_eq!(compressed[0], 0);
        std::env::remove_var("QAXON_COMPRESSION");
        reset_compression_cache();
    }

    #[test]
    fn test_decompress_rejects_bad_input() {
        assert!(decompress(&[]).is_err());
        assert!(decompress(&[1, 2, 3]).is_err());
        // Claims a 4 GiB original size — must be rejected without allocating.
        let mut data = vec![1u8];
        data.extend_from_slice(&u32::MAX.to_be_bytes());
        data.extend_from_slice(&[0u8; 8]);
        assert!(decompress(&data).is_err());
    }
}
