//! Optional IPv4 GeoIP lookup backed by an ip2region v4 `.xdb` file.
//!
//! The database is only used to pick a relay by ISP when several relay
//! servers are configured. A missing or broken file must never stop hbbs,
//! so loading returns `None` (with a warning) instead of panicking.

use hbb_common::log;
use ip2region::{CachePolicy, Searcher};

/// Path used when neither `--ip2region-xdb` nor `IP2REGION_XDB` is set.
pub const DEFAULT_XDB_PATH: &str = "./ip2region_v4.xdb";

const HEADER_LEN: usize = 256;
const VECTOR_INDEX_LEN: usize = 256 * 256 * 8;
/// v4 segment: start ip (4) + end ip (4) + data length (2) + data offset (4)
const V4_SEGMENT_LEN: usize = 14;
const IP_VERSION_V4: u16 = 4;

/// Resolve the xdb path: `--ip2region-xdb` / `.env` / config key first,
/// then the plain `IP2REGION_XDB` env variable (docker), then the default.
pub fn xdb_path() -> String {
    let mut path = crate::common::get_arg("ip2region-xdb");
    if path.trim().is_empty() {
        path = std::env::var("IP2REGION_XDB").unwrap_or_default();
    }
    let path = path.trim();
    if path.is_empty() {
        DEFAULT_XDB_PATH.to_owned()
    } else {
        path.to_owned()
    }
}

/// Load the IPv4 searcher, or `None` when the file is missing or invalid.
pub fn load_ipv4_searcher(path: &str) -> Option<Searcher> {
    match try_load(path) {
        Ok(searcher) => {
            log::info!("GeoIP: loaded {}", path);
            Some(searcher)
        }
        Err(e) => {
            log::warn!("GeoIP disabled, cannot use {}: {}", path, e);
            None
        }
    }
}

fn try_load(path: &str) -> Result<Searcher, String> {
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    validate_v4_xdb(&data)?;
    let searcher =
        Searcher::new(path.to_owned(), CachePolicy::FullMemory).map_err(|e| e.to_string())?;
    // Fill the in-memory cache now, so a file replaced later on disk does not
    // change what was validated above.
    searcher
        .search("1.1.1.1")
        .map_err(|e| format!("test lookup failed: {e}"))?;
    Ok(searcher)
}

/// Structural check of an ip2region v4 file. `Searcher::search` slices its
/// buffers without bounds checks, and the release profile uses
/// `panic = 'abort'`, so every offset it can reach is verified here.
fn validate_v4_xdb(data: &[u8]) -> Result<(), String> {
    let index_start = HEADER_LEN + VECTOR_INDEX_LEN;
    if data.len() < index_start {
        return Err(format!("file too short ({} bytes)", data.len()));
    }
    let u16_at = |o: usize| u16::from_le_bytes([data[o], data[o + 1]]) as usize;
    let u32_at =
        |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]) as usize;
    let policy = u16_at(2);
    if policy != 1 && policy != 2 {
        return Err(format!("invalid index policy {policy}"));
    }
    let ip_version = u16_at(16);
    if ip_version != IP_VERSION_V4 as usize {
        return Err(format!("not an IPv4 xdb (ip version {ip_version})"));
    }
    let segment_ok = |seg: usize| {
        let (len, off) = (u16_at(seg + 8), u32_at(seg + 10));
        off.checked_add(len).map_or(false, |e| e <= data.len())
    };
    // Each entry covers the /16 block `i` with segments [start, end); `end`
    // is the first segment of the next block. The binary search may read the
    // segment at `end` too, but only for an IP above every segment of the block.
    for i in 0..(256 * 256) {
        let o = HEADER_LEN + i * 8;
        let (start, end) = (u32_at(o), u32_at(o + 4));
        if start < index_start || start > end || (end - start) % V4_SEGMENT_LEN != 0 {
            return Err(format!("corrupt vector index entry {i}"));
        }
        if end > data.len() {
            return Err(format!("vector index entry {i} points past end of file"));
        }
        let mut seg = start;
        while seg < end {
            if !segment_ok(seg) {
                return Err(format!("segment at {seg} points past end of file"));
            }
            seg += V4_SEGMENT_LEN;
        }
        let next_readable = end + V4_SEGMENT_LEN <= data.len() && segment_ok(end);
        let block_last_ip = ((i as u64) << 16) | 0xffff;
        let covers_block = start < end && u32_at(end - V4_SEGMENT_LEN + 4) as u64 >= block_last_ip;
        if !next_readable && !covers_block {
            return Err(format!("vector index entry {i} can read past end of file"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal valid v4 xdb: one segment covering the whole IPv4 range.
    fn sample_xdb(region: &str) -> Vec<u8> {
        let mut buf = vec![0u8; HEADER_LEN];
        buf[0..2].copy_from_slice(&3u16.to_le_bytes()); // version
        buf[2..4].copy_from_slice(&1u16.to_le_bytes()); // vector index policy
        let seg = (HEADER_LEN + VECTOR_INDEX_LEN) as u32;
        buf[8..12].copy_from_slice(&seg.to_le_bytes());
        buf[12..16].copy_from_slice(&seg.to_le_bytes());
        buf[16..18].copy_from_slice(&IP_VERSION_V4.to_le_bytes());
        buf[18..20].copy_from_slice(&4u16.to_le_bytes());
        for _ in 0..(256 * 256) {
            buf.extend_from_slice(&seg.to_le_bytes());
            buf.extend_from_slice(&(seg + V4_SEGMENT_LEN as u32).to_le_bytes());
        }
        let data_off = seg + V4_SEGMENT_LEN as u32;
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&u32::MAX.to_le_bytes());
        buf.extend_from_slice(&(region.len() as u16).to_le_bytes());
        buf.extend_from_slice(&data_off.to_le_bytes());
        buf.extend_from_slice(region.as_bytes());
        buf
    }

    fn tmp_file(name: &str, content: &[u8]) -> String {
        let dir = std::env::temp_dir().join(format!("hbbs-geoip-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn missing_file_disables_geoip() {
        assert!(load_ipv4_searcher("/nonexistent/dir/ip2region_v4.xdb").is_none());
    }

    #[test]
    fn garbage_file_disables_geoip() {
        assert!(load_ipv4_searcher(&tmp_file("garbage.xdb", b"not an xdb")).is_none());
        assert!(load_ipv4_searcher(&tmp_file("zeros.xdb", &vec![0u8; 600_000])).is_none());
    }

    #[test]
    fn truncated_file_disables_geoip() {
        let mut data = sample_xdb("CN|0|Beijing|ChinaTelecom");
        data.truncate(data.len() - 5);
        assert!(load_ipv4_searcher(&tmp_file("truncated.xdb", &data)).is_none());
    }

    #[test]
    fn ipv6_file_is_rejected() {
        let mut data = sample_xdb("x");
        data[16..18].copy_from_slice(&6u16.to_le_bytes());
        assert!(load_ipv4_searcher(&tmp_file("v6.xdb", &data)).is_none());
    }

    #[test]
    fn segment_reachable_past_last_block_is_rejected() {
        // The only segment ends at 255.255.255.254, so a lookup of
        // 255.255.255.255 would read a segment past the end of the file.
        let mut data = sample_xdb("x");
        let seg = HEADER_LEN + VECTOR_INDEX_LEN;
        data[seg + 4..seg + 8].copy_from_slice(&(u32::MAX - 1).to_le_bytes());
        assert!(load_ipv4_searcher(&tmp_file("uncovered.xdb", &data)).is_none());
    }

    /// The real database from the ip2region git dependency, when cargo has it.
    fn real_xdb() -> Option<std::path::PathBuf> {
        let cargo_home = std::env::var("CARGO_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|_| std::env::var("HOME").map(|h| std::path::Path::new(&h).join(".cargo")))
            .ok()?;
        let checkouts = std::fs::read_dir(cargo_home.join("git/checkouts")).ok()?;
        checkouts
            .flatten()
            .filter(|d| d.file_name().to_string_lossy().starts_with("ip2region-"))
            .flat_map(|d| std::fs::read_dir(d.path()).into_iter().flatten().flatten())
            .map(|rev| rev.path().join("data/ip2region_v4.xdb"))
            .find(|p| p.exists())
    }

    #[test]
    fn real_ip2region_file_is_accepted() {
        let Some(path) = real_xdb() else {
            eprintln!("ip2region_v4.xdb not found in cargo git checkouts, skipping");
            return;
        };
        let searcher = load_ipv4_searcher(&path.to_string_lossy()).expect("real xdb must load");
        assert!(!searcher.search("1.1.1.1").unwrap().is_empty());
        // Both edges of every /16 block, including the last one.
        for block in 0u32..=0xffff {
            searcher.search(block << 16).unwrap();
            searcher.search((block << 16) | 0xffff).unwrap();
        }
    }

    #[test]
    fn valid_file_is_used() {
        let path = tmp_file("valid.xdb", &sample_xdb("CN|0|Beijing|ChinaTelecom"));
        let searcher = load_ipv4_searcher(&path).expect("valid xdb must load");
        assert_eq!(searcher.search("8.8.8.8").unwrap(), "CN|0|Beijing|ChinaTelecom");
    }
}
