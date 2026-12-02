//! Optional IPv4 GeoIP lookup backed by an ip2region v4 `.xdb` file.
//!
//! The database is only used to pick a relay by ISP when several relay
//! servers are configured. A missing or broken file must never stop hbbs,
//! so loading returns `None` (with a warning) instead of panicking.

use hbb_common::log;
use std::net::Ipv4Addr;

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

/// In-memory ip2region v4 database. The file is read once; lookups run on
/// that validated snapshot, so replacing the file on disk later (or while
/// hbbs starts) cannot affect them. Lookups are bounds-checked as well, so
/// even a validator gap degrades to an empty result instead of a panic
/// (the release profile uses `panic = 'abort'`).
pub struct Ipv4Db {
    data: Vec<u8>,
}

impl Ipv4Db {
    fn from_bytes(data: Vec<u8>) -> Result<Self, String> {
        validate_v4_xdb(&data)?;
        Ok(Self { data })
    }

    /// Region string such as `中国|0|北京|北京市|电信`, empty when unknown.
    pub fn search(&self, ip: Ipv4Addr) -> String {
        self.lookup(u32::from(ip)).unwrap_or_default()
    }

    /// Same algorithm as `ip2region::Searcher::search`: the vector index
    /// entry of the /16 block gives the segment range, then binary search.
    fn lookup(&self, ip: u32) -> Option<String> {
        let entry = HEADER_LEN + (ip >> 16) as usize * 8;
        let start = self.u32_at(entry)?;
        let end = self.u32_at(entry + 4)?;
        let (mut left, mut right) = (0usize, end.checked_sub(start)? / V4_SEGMENT_LEN);
        while left <= right {
            let mid = left + (right - left) / 2;
            // Checked so a corrupt index cannot overflow on 32-bit targets.
            let seg = mid.checked_mul(V4_SEGMENT_LEN)?.checked_add(start)?;
            if ip < self.u32_at(seg)? as u32 {
                right = mid.checked_sub(1)?;
            } else if ip > self.u32_at(seg + 4)? as u32 {
                left = mid + 1;
            } else {
                let len = self.u16_at(seg + 8)?;
                let off = self.u32_at(seg + 10)?;
                let bytes = self.data.get(off..off.checked_add(len)?)?;
                return String::from_utf8(bytes.to_vec()).ok();
            }
        }
        None
    }

    fn u16_at(&self, o: usize) -> Option<usize> {
        let b = self.data.get(o..o.checked_add(2)?)?;
        Some(u16::from_le_bytes([b[0], b[1]]) as usize)
    }

    fn u32_at(&self, o: usize) -> Option<usize> {
        let b = self.data.get(o..o.checked_add(4)?)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    }
}

/// Load the IPv4 database, or `None` when the file is missing or invalid.
pub fn load_ipv4_db(path: &str) -> Option<Ipv4Db> {
    match std::fs::read(path)
        .map_err(|e| e.to_string())
        .and_then(Ipv4Db::from_bytes)
    {
        Ok(db) => {
            log::info!("GeoIP: loaded {}", path);
            Some(db)
        }
        Err(e) => {
            log::warn!("GeoIP disabled, cannot use {}: {}", path, e);
            None
        }
    }
}

/// Structural check of an ip2region v4 file, so a broken file is reported
/// (and GeoIP disabled) at startup instead of yielding empty lookups later.
/// Every offset a lookup can reach is verified.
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
        assert!(load_ipv4_db("/nonexistent/dir/ip2region_v4.xdb").is_none());
    }

    #[test]
    fn garbage_file_disables_geoip() {
        assert!(load_ipv4_db(&tmp_file("garbage.xdb", b"not an xdb")).is_none());
        assert!(load_ipv4_db(&tmp_file("zeros.xdb", &vec![0u8; 600_000])).is_none());
    }

    #[test]
    fn truncated_file_disables_geoip() {
        let mut data = sample_xdb("CN|0|Beijing|ChinaTelecom");
        data.truncate(data.len() - 5);
        assert!(load_ipv4_db(&tmp_file("truncated.xdb", &data)).is_none());
    }

    #[test]
    fn ipv6_file_is_rejected() {
        let mut data = sample_xdb("x");
        data[16..18].copy_from_slice(&6u16.to_le_bytes());
        assert!(load_ipv4_db(&tmp_file("v6.xdb", &data)).is_none());
    }

    #[test]
    fn segment_reachable_past_last_block_is_rejected() {
        // The only segment ends at 255.255.255.254, so a lookup of
        // 255.255.255.255 would read a segment past the end of the file.
        let mut data = sample_xdb("x");
        let seg = HEADER_LEN + VECTOR_INDEX_LEN;
        data[seg + 4..seg + 8].copy_from_slice(&(u32::MAX - 1).to_le_bytes());
        assert!(load_ipv4_db(&tmp_file("uncovered.xdb", &data)).is_none());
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
    fn real_ip2region_file_matches_reference_searcher() {
        let Some(path) = real_xdb() else {
            eprintln!("ip2region_v4.xdb not found in cargo git checkouts, skipping");
            return;
        };
        let path = path.to_string_lossy().into_owned();
        let db = load_ipv4_db(&path).expect("real xdb must load");
        let reference =
            ip2region::Searcher::new(path, ip2region::CachePolicy::FullMemory).unwrap();
        assert!(!db.search(Ipv4Addr::new(1, 1, 1, 1)).is_empty());
        // Both edges and the middle of every /16 block, including the last one.
        for block in 0u32..=0xffff {
            for ip in [block << 16, (block << 16) | 0x8001, (block << 16) | 0xffff] {
                assert_eq!(
                    db.search(Ipv4Addr::from(ip)),
                    reference.search(ip).unwrap(),
                    "mismatch for {}",
                    Ipv4Addr::from(ip)
                );
            }
        }
    }

    #[test]
    fn replacing_the_file_after_load_does_not_affect_lookups() {
        let path = tmp_file("replaced.xdb", &sample_xdb("CN|0|Beijing|ChinaTelecom"));
        let db = load_ipv4_db(&path).unwrap();
        std::fs::write(&path, b"truncated").unwrap();
        assert_eq!(db.search(Ipv4Addr::new(8, 8, 8, 8)), "CN|0|Beijing|ChinaTelecom");
    }

    #[test]
    fn lookup_on_unvalidated_bytes_never_panics() {
        // Bypass validation: lookups alone must stay in bounds.
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut corrupt = sample_xdb("x");
        for _ in 0..2000 {
            let i = next() as usize % corrupt.len();
            corrupt[i] = next() as u8;
        }
        for data in [Vec::new(), vec![0xffu8; 1000], sample_xdb("x")[..500_000].to_vec(), corrupt] {
            let db = Ipv4Db { data };
            for _ in 0..2000 {
                db.search(Ipv4Addr::from(next() as u32));
            }
            db.search(Ipv4Addr::new(255, 255, 255, 255));
        }
    }

    #[test]
    fn valid_file_is_used() {
        let path = tmp_file("valid.xdb", &sample_xdb("CN|0|Beijing|ChinaTelecom"));
        let db = load_ipv4_db(&path).expect("valid xdb must load");
        assert_eq!(db.search(Ipv4Addr::new(8, 8, 8, 8)), "CN|0|Beijing|ChinaTelecom");
    }
}
