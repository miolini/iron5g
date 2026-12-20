//! Snapshot serialization primitives (see `docs/snapshots.md`).
//!
//! A hand-rolled, dependency-light writer/reader: little-endian primitives,
//! length-prefixed byte strings, versioned sections, an XXH64 checksum, and a
//! page store that never stores all-zero 4 KiB pages and LZ4-compresses the
//! rest. Used by every device crate's `save_state` / `load_state`.

use std::fmt;

/// File magic: `SWSNAP\r\n` (the CR LF catches text-mode transfers).
pub const MAGIC: [u8; 8] = *b"SWSNAP\r\n";
/// Container format version. Bumped on any incompatible layout change; a
/// reader accepts exactly the versions it lists (currently only this one).
pub const FORMAT_VERSION: u32 = 1;
/// Layout version of every section. Any change to what a `save_state`
/// writes bumps this; readers reject other values (no migration).
pub const SECTION_VERSION: u16 = 1;
/// Size of the fixed file header in bytes.
pub const HEADER_LEN: usize = 8 + 4 + 4 + 8 + 8 + 8;
/// Page size of the page store.
pub const PAGE: usize = 4096;
/// Largest run of consecutive non-zero pages compressed as one LZ4 block.
const MAX_RUN_PAGES: usize = 256;
/// `clen` value meaning "stored raw (incompressible)".
const RAW_MARK: u32 = u32::MAX;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapError {
    /// Input ended early.
    Truncated,
    /// File does not start with [`MAGIC`].
    BadMagic,
    /// Container or section version not understood by this build.
    UnsupportedVersion { what: String, found: u32, supported: u32 },
    /// Header or payload checksum mismatch (corruption).
    BadChecksum(&'static str),
    /// Structurally invalid content.
    Corrupt(String),
    /// Snapshot is valid but does not fit this machine (eSIM, disk, ...).
    Mismatch(String),
    /// Host I/O error.
    Io(String),
}

impl fmt::Display for SnapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SnapError::Truncated => write!(f, "snapshot truncated"),
            SnapError::BadMagic => write!(f, "not a Iron5G snapshot (bad magic)"),
            SnapError::UnsupportedVersion { what, found, supported } => {
                write!(f, "unsupported {what} version {found} (this build supports {supported})")
            }
            SnapError::BadChecksum(w) => write!(f, "snapshot {w} checksum mismatch (file corrupt)"),
            SnapError::Corrupt(s) => write!(f, "snapshot corrupt: {s}"),
            SnapError::Mismatch(s) => write!(f, "snapshot does not match this machine: {s}"),
            SnapError::Io(s) => write!(f, "snapshot I/O error: {s}"),
        }
    }
}

impl std::error::Error for SnapError {}

impl From<std::io::Error> for SnapError {
    fn from(e: std::io::Error) -> Self {
        SnapError::Io(e.to_string())
    }
}

pub type SnapResult<T> = Result<T, SnapError>;

// ---------------------------------------------------------------- XXH64

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

#[inline(always)]
fn rd64(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[..8].try_into().unwrap())
}

#[inline(always)]
fn xround(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1)
}

#[inline(always)]
fn xmerge(acc: u64, v: u64) -> u64 {
    (acc ^ xround(0, v)).wrapping_mul(P1).wrapping_add(P4)
}

/// XXH64 (seed 0 unless given). Non-cryptographic: detects corruption and
/// compares states; it is not a MAC.
pub fn xxh64(data: &[u8], seed: u64) -> u64 {
    let len = data.len();
    let mut p = data;
    let mut h;
    if len >= 32 {
        let mut v1 = seed.wrapping_add(P1).wrapping_add(P2);
        let mut v2 = seed.wrapping_add(P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(P1);
        while p.len() >= 32 {
            v1 = xround(v1, rd64(&p[0..]));
            v2 = xround(v2, rd64(&p[8..]));
            v3 = xround(v3, rd64(&p[16..]));
            v4 = xround(v4, rd64(&p[24..]));
            p = &p[32..];
        }
        h = v1.rotate_left(1).wrapping_add(v2.rotate_left(7)).wrapping_add(v3.rotate_left(12)).wrapping_add(v4.rotate_left(18));
        h = xmerge(h, v1);
        h = xmerge(h, v2);
        h = xmerge(h, v3);
        h = xmerge(h, v4);
    } else {
        h = seed.wrapping_add(P5);
    }
    h = h.wrapping_add(len as u64);
    while p.len() >= 8 {
        h ^= xround(0, rd64(p));
        h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        p = &p[8..];
    }
    if p.len() >= 4 {
        h ^= (u32::from_le_bytes(p[..4].try_into().unwrap()) as u64).wrapping_mul(P1);
        h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        p = &p[4..];
    }
    for &b in p {
        h ^= (b as u64).wrapping_mul(P5);
        h = h.rotate_left(11).wrapping_mul(P1);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^= h >> 32;
    h
}

// ---------------------------------------------------------------- Writer

/// Append-only little-endian writer. In hash mode the page store emits page
/// digests instead of compressed pages (see [`write_pages`]).
pub struct Writer {
    buf: Vec<u8>,
    hash_mode: bool,
}

impl Default for Writer {
    fn default() -> Self {
        Self::new()
    }
}

impl Writer {
    pub fn new() -> Self {
        Writer { buf: Vec::new(), hash_mode: false }
    }

    /// Writer whose page stores emit digests (state hashing, not saving).
    pub fn new_hash_mode() -> Self {
        Writer { buf: Vec::new(), hash_mode: true }
    }

    pub fn is_hash_mode(&self) -> bool {
        self.hash_mode
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn bool(&mut self, v: bool) {
        self.buf.push(v as u8);
    }

    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn i128(&mut self, v: i128) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn f32(&mut self, v: f32) {
        self.u32(v.to_bits());
    }

    pub fn f64(&mut self, v: f64) {
        self.u64(v.to_bits());
    }

    pub fn usize(&mut self, v: usize) {
        self.u64(v as u64);
    }

    /// Bytes with no length prefix (the reader must know the length).
    pub fn raw(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    /// `u64` length then bytes.
    pub fn bytes(&mut self, b: &[u8]) {
        self.u64(b.len() as u64);
        self.buf.extend_from_slice(b);
    }

    pub fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    pub fn opt_u64(&mut self, v: Option<u64>) {
        match v {
            Some(x) => {
                self.u8(1);
                self.u64(x);
            }
            None => {
                self.u8(0);
                self.u64(0);
            }
        }
    }

    pub fn u64s(&mut self, v: &[u64]) {
        for &x in v {
            self.u64(x);
        }
    }

    pub fn f32s(&mut self, v: &[f32]) {
        for &x in v {
            self.f32(x);
        }
    }
}

// ---------------------------------------------------------------- Reader

/// Bounds-checked little-endian reader over one section.
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    version: u16,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8], version: u16) -> Self {
        Reader { data, pos: 0, version }
    }

    /// Section version recorded by the writer.
    pub fn version(&self) -> u16 {
        self.version
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    /// Fail unless the section was consumed exactly (detects layout drift).
    pub fn finish(&self) -> SnapResult<()> {
        if self.pos == self.data.len() {
            Ok(())
        } else {
            Err(SnapError::Corrupt(format!("{} unread trailing bytes in section", self.remaining())))
        }
    }

    pub fn raw(&mut self, n: usize) -> SnapResult<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(SnapError::Truncated)?;
        if end > self.data.len() {
            return Err(SnapError::Truncated);
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn arr<const N: usize>(&mut self) -> SnapResult<[u8; N]> {
        Ok(self.raw(N)?.try_into().unwrap())
    }

    pub fn u8(&mut self) -> SnapResult<u8> {
        Ok(self.raw(1)?[0])
    }

    pub fn bool(&mut self) -> SnapResult<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            x => Err(SnapError::Corrupt(format!("bad bool {x}"))),
        }
    }

    pub fn u16(&mut self) -> SnapResult<u16> {
        Ok(u16::from_le_bytes(self.arr()?))
    }

    pub fn u32(&mut self) -> SnapResult<u32> {
        Ok(u32::from_le_bytes(self.arr()?))
    }

    pub fn u64(&mut self) -> SnapResult<u64> {
        Ok(u64::from_le_bytes(self.arr()?))
    }

    pub fn i64(&mut self) -> SnapResult<i64> {
        Ok(i64::from_le_bytes(self.arr()?))
    }

    pub fn i128(&mut self) -> SnapResult<i128> {
        Ok(i128::from_le_bytes(self.arr()?))
    }

    pub fn f32(&mut self) -> SnapResult<f32> {
        Ok(f32::from_bits(self.u32()?))
    }

    pub fn f64(&mut self) -> SnapResult<f64> {
        Ok(f64::from_bits(self.u64()?))
    }

    /// Next `u64` without consuming it.
    pub fn peek_u64(&self) -> SnapResult<u64> {
        let end = self.pos.checked_add(8).ok_or(SnapError::Truncated)?;
        if end > self.data.len() {
            return Err(SnapError::Truncated);
        }
        Ok(u64::from_le_bytes(self.data[self.pos..end].try_into().unwrap()))
    }

    pub fn usize(&mut self) -> SnapResult<usize> {
        usize::try_from(self.u64()?).map_err(|_| SnapError::Corrupt("usize overflow".into()))
    }

    /// An element count, rejected above `max` (guards allocations).
    pub fn count(&mut self, max: usize) -> SnapResult<usize> {
        let n = self.usize()?;
        if n > max {
            return Err(SnapError::Corrupt(format!("count {n} exceeds limit {max}")));
        }
        Ok(n)
    }

    pub fn bytes(&mut self) -> SnapResult<&'a [u8]> {
        let n = self.usize()?;
        self.raw(n)
    }

    /// Length-prefixed bytes, rejected above `max`.
    pub fn bytes_max(&mut self, max: usize) -> SnapResult<&'a [u8]> {
        let n = self.count(max)?;
        self.raw(n)
    }

    pub fn string(&mut self) -> SnapResult<String> {
        let b = self.bytes_max(1 << 20)?;
        String::from_utf8(b.to_vec()).map_err(|_| SnapError::Corrupt("invalid utf-8".into()))
    }

    pub fn opt_u64(&mut self) -> SnapResult<Option<u64>> {
        let tag = self.u8()?;
        let v = self.u64()?;
        match tag {
            0 => Ok(None),
            1 => Ok(Some(v)),
            x => Err(SnapError::Corrupt(format!("bad option tag {x}"))),
        }
    }

    pub fn u64s(&mut self, out: &mut [u64]) -> SnapResult<()> {
        for x in out {
            *x = self.u64()?;
        }
        Ok(())
    }

    pub fn f32s(&mut self, out: &mut [f32]) -> SnapResult<()> {
        for x in out {
            *x = self.f32()?;
        }
        Ok(())
    }

    /// Read exactly `out.len()` raw bytes.
    pub fn fill(&mut self, out: &mut [u8]) -> SnapResult<()> {
        out.copy_from_slice(self.raw(out.len())?);
        Ok(())
    }
}

// ------------------------------------------------------------ page store

fn threads() -> usize {
    std::thread::available_parallelism().map_or(4, |n| n.get()).clamp(1, 16)
}

/// True when every byte of `p` is zero.
#[inline]
pub fn is_zero_page(p: &[u8]) -> bool {
    // SAFETY-free: chunk-wise u64 compare via from_le_bytes (optimises well).
    let mut chunks = p.chunks_exact(8);
    for c in &mut chunks {
        if u64::from_ne_bytes(c.try_into().unwrap()) != 0 {
            return false;
        }
    }
    chunks.remainder().iter().all(|&b| b == 0)
}

/// Runs of consecutive non-zero pages `(first_page, npages)`, each at most
/// [`MAX_RUN_PAGES`] long. Scans in parallel.
fn nonzero_runs(mem: &[u8]) -> Vec<(usize, usize)> {
    let npages = mem.len().div_ceil(PAGE);
    let nt = threads().min(npages.max(1));
    let per = npages.div_ceil(nt.max(1)).max(1);
    let mut flags: Vec<Vec<bool>> = Vec::new();
    std::thread::scope(|s| {
        let hs: Vec<_> = (0..nt)
            .map(|t| {
                let lo = (t * per).min(npages);
                let hi = ((t + 1) * per).min(npages);
                s.spawn(move || (lo..hi).map(|p| !is_zero_page(&mem[p * PAGE..((p + 1) * PAGE).min(mem.len())])).collect::<Vec<bool>>())
            })
            .collect();
        for h in hs {
            flags.push(h.join().expect("zero-scan thread"));
        }
    });
    let mut runs = Vec::new();
    let mut cur: Option<(usize, usize)> = None;
    let mut page = 0usize;
    for fl in flags {
        for nz in fl {
            if nz {
                match &mut cur {
                    Some((_, n)) if *n < MAX_RUN_PAGES => *n += 1,
                    Some(_) => {
                        runs.push(cur.take().unwrap());
                        cur = Some((page, 1));
                    }
                    None => cur = Some((page, 1)),
                }
            } else if let Some(r) = cur.take() {
                runs.push(r);
            }
            page += 1;
        }
    }
    if let Some(r) = cur {
        runs.push(r);
    }
    runs
}

/// Store `mem` as non-zero page runs (all-zero pages are not stored at all).
///
/// Layout: `u64 mem_len`, `u64 stored_pages`, `u32 nruns`, then per run
/// `u64 first_page`, `u32 npages`, `u32 clen` (`u32::MAX` = raw), data.
/// In hash mode: `u64 mem_len` then `(u64 page_index, u64 xxh64(page))` pairs
/// for every non-zero page, terminated by `u64::MAX`.
pub fn write_pages(w: &mut Writer, mem: &[u8]) {
    w.u64(mem.len() as u64);
    let runs = nonzero_runs(mem);
    if w.is_hash_mode() {
        for &(first, n) in &runs {
            for p in first..first + n {
                w.u64(p as u64);
                w.u64(xxh64(&mem[p * PAGE..((p + 1) * PAGE).min(mem.len())], 0));
            }
        }
        w.u64(u64::MAX);
        return;
    }
    let stored: usize = runs.iter().map(|r| r.1).sum();
    w.u64(stored as u64);
    w.u32(runs.len() as u32);
    let nt = threads().min(runs.len().max(1));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut out: Vec<Option<Vec<u8>>> = vec![None; runs.len()];
    {
        let slots = std::sync::Mutex::new(&mut out);
        std::thread::scope(|s| {
            for _ in 0..nt {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= runs.len() {
                        break;
                    }
                    let (first, n) = runs[i];
                    let src = &mem[first * PAGE..((first + n) * PAGE).min(mem.len())];
                    let c = lz4_flex::block::compress(src);
                    let data = if c.len() < src.len() { c } else { Vec::new() };
                    slots.lock().unwrap()[i] = Some(data);
                });
            }
        });
    }
    for (i, &(first, n)) in runs.iter().enumerate() {
        let src = &mem[first * PAGE..((first + n) * PAGE).min(mem.len())];
        let c = out[i].take().unwrap();
        w.u64(first as u64);
        w.u32(n as u32);
        if c.is_empty() {
            w.u32(RAW_MARK);
            w.raw(src);
        } else {
            w.u32(c.len() as u32);
            w.raw(&c);
        }
    }
}

/// Inverse of [`write_pages`] into `mem`, which must be zero-initialised and
/// have exactly the stored length.
pub fn read_pages(r: &mut Reader, mem: &mut [u8]) -> SnapResult<()> {
    let len = r.usize()?;
    if len != mem.len() {
        return Err(SnapError::Mismatch(format!("memory size {len} != {}", mem.len())));
    }
    let stored = r.usize()?;
    let nruns = r.u32()? as usize;
    let mut total = 0usize;
    let mut prev_end = 0usize;
    for _ in 0..nruns {
        let first = r.usize()?;
        let n = r.u32()? as usize;
        let clen = r.u32()?;
        if n == 0 || n > MAX_RUN_PAGES || first < prev_end {
            return Err(SnapError::Corrupt("bad page run".into()));
        }
        let lo = first.checked_mul(PAGE).ok_or_else(|| SnapError::Corrupt("page overflow".into()))?;
        let hi = (lo + n * PAGE).min(mem.len());
        if lo >= mem.len() {
            return Err(SnapError::Corrupt("page run outside memory".into()));
        }
        let dst = &mut mem[lo..hi];
        if clen == RAW_MARK {
            dst.copy_from_slice(r.raw(dst.len())?);
        } else {
            let c = r.raw(clen as usize)?;
            let got = lz4_flex::block::decompress_into(c, dst).map_err(|e| SnapError::Corrupt(format!("lz4: {e}")))?;
            if got != dst.len() {
                return Err(SnapError::Corrupt("lz4 run length mismatch".into()));
            }
        }
        prev_end = first + n;
        total += n;
    }
    if total != stored {
        return Err(SnapError::Corrupt("stored page count mismatch".into()));
    }
    Ok(())
}

// --------------------------------------------------------- file container

/// One section to be written.
pub struct SectionOut {
    pub tag: [u8; 4],
    pub version: u16,
    pub data: Vec<u8>,
}

/// Header facts available without reading the payload.
#[derive(Debug, Clone)]
pub struct Header {
    pub format_version: u32,
    pub flags: u32,
    pub payload_len: u64,
    pub payload_checksum: u64,
}

fn header_bytes(flags: u32, payload_len: u64, payload_sum: u64) -> Vec<u8> {
    let mut h = Vec::with_capacity(HEADER_LEN);
    h.extend_from_slice(&MAGIC);
    h.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    h.extend_from_slice(&flags.to_le_bytes());
    h.extend_from_slice(&payload_len.to_le_bytes());
    h.extend_from_slice(&payload_sum.to_le_bytes());
    let hsum = xxh64(&h, 0);
    h.extend_from_slice(&hsum.to_le_bytes());
    h
}

/// Serialise sections into a complete snapshot file image.
///
/// Layout: header (magic, format version, flags, payload length, payload
/// XXH64, header XXH64), then sections `tag[4] u16 version u16 0 u64 len data`.
pub fn encode_file(flags: u32, sections: &[SectionOut]) -> Vec<u8> {
    let payload_len: usize = sections.iter().map(|s| 16 + s.data.len()).sum();
    let mut payload = Vec::with_capacity(payload_len);
    for s in sections {
        payload.extend_from_slice(&s.tag);
        payload.extend_from_slice(&s.version.to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&(s.data.len() as u64).to_le_bytes());
        payload.extend_from_slice(&s.data);
    }
    let sum = xxh64(&payload, 0);
    let mut file = header_bytes(flags, payload.len() as u64, sum);
    file.extend_from_slice(&payload);
    file
}

/// Validate and parse the fixed header (magic, version, header checksum).
pub fn parse_header(file: &[u8]) -> SnapResult<Header> {
    if file.len() < 8 || file[..8] != MAGIC {
        return Err(SnapError::BadMagic);
    }
    if file.len() < HEADER_LEN {
        return Err(SnapError::Truncated);
    }
    let format_version = u32::from_le_bytes(file[8..12].try_into().unwrap());
    if format_version != FORMAT_VERSION {
        return Err(SnapError::UnsupportedVersion { what: "snapshot format".into(), found: format_version, supported: FORMAT_VERSION });
    }
    let want = u64::from_le_bytes(file[HEADER_LEN - 8..HEADER_LEN].try_into().unwrap());
    if xxh64(&file[..HEADER_LEN - 8], 0) != want {
        return Err(SnapError::BadChecksum("header"));
    }
    Ok(Header {
        format_version,
        flags: u32::from_le_bytes(file[12..16].try_into().unwrap()),
        payload_len: u64::from_le_bytes(file[16..24].try_into().unwrap()),
        payload_checksum: u64::from_le_bytes(file[24..32].try_into().unwrap()),
    })
}

/// A validated snapshot file held in memory.
pub struct SnapFile {
    data: Vec<u8>,
    pub header: Header,
    /// (tag, version, payload range)
    index: Vec<([u8; 4], u16, std::ops::Range<usize>)>,
}

impl SnapFile {
    /// Validate magic, versions and both checksums, then index the sections.
    pub fn parse(data: Vec<u8>) -> SnapResult<SnapFile> {
        let header = parse_header(&data)?;
        let payload = &data[HEADER_LEN..];
        if payload.len() as u64 != header.payload_len {
            return Err(SnapError::Truncated);
        }
        if xxh64(payload, 0) != header.payload_checksum {
            return Err(SnapError::BadChecksum("payload"));
        }
        let mut index = Vec::new();
        let mut pos = HEADER_LEN;
        while pos < data.len() {
            if data.len() - pos < 16 {
                return Err(SnapError::Truncated);
            }
            let tag: [u8; 4] = data[pos..pos + 4].try_into().unwrap();
            let version = u16::from_le_bytes(data[pos + 4..pos + 6].try_into().unwrap());
            let len = u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap()) as usize;
            let start = pos + 16;
            let end = start.checked_add(len).ok_or(SnapError::Truncated)?;
            if end > data.len() {
                return Err(SnapError::Truncated);
            }
            index.push((tag, version, start..end));
            pos = end;
        }
        Ok(SnapFile { data, header, index })
    }

    pub fn read(path: &std::path::Path) -> SnapResult<SnapFile> {
        Self::parse(std::fs::read(path)?)
    }

    pub fn tags(&self) -> Vec<([u8; 4], u16, usize)> {
        self.index.iter().map(|(t, v, r)| (*t, *v, r.len())).collect()
    }

    /// Reader for a section; error if absent.
    pub fn section(&self, tag: &[u8; 4]) -> SnapResult<Reader<'_>> {
        self.index
            .iter()
            .find(|(t, _, _)| t == tag)
            .map(|(_, v, r)| Reader::new(&self.data[r.clone()], *v))
            .ok_or_else(|| SnapError::Corrupt(format!("missing section {}", String::from_utf8_lossy(tag))))
    }

    pub fn has_section(&self, tag: &[u8; 4]) -> bool {
        self.index.iter().any(|(t, _, _)| t == tag)
    }

    pub fn file_len(&self) -> usize {
        self.data.len()
    }
}

/// Reject a section whose version is newer than `supported`.
pub fn check_version(r: &Reader, what: &str, supported: u16) -> SnapResult<()> {
    if r.version() != supported {
        return Err(SnapError::UnsupportedVersion { what: format!("{what} section"), found: r.version() as u32, supported: supported as u32 });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xxh64_vectors() {
        assert_eq!(xxh64(b"", 0), 0xEF46_DB37_51D8_E999);
        assert_eq!(xxh64(b"abc", 0), 0x44BC_2CF5_AD77_0999);
        // long input crosses the 32-byte stripe path; just check stability
        let v: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        assert_eq!(xxh64(&v, 0), xxh64(&v, 0));
        assert_ne!(xxh64(&v, 0), xxh64(&v[1..], 0));
    }

    #[test]
    fn primitives_round_trip() {
        let mut w = Writer::new();
        w.u8(7);
        w.u16(0xBEEF);
        w.u32(0xDEAD_BEEF);
        w.u64(u64::MAX - 3);
        w.i64(-5);
        w.f32(1.5);
        w.f64(-2.25);
        w.bool(true);
        w.str("héllo");
        w.opt_u64(Some(9));
        w.opt_u64(None);
        w.bytes(&[1, 2, 3]);
        let v = w.into_vec();
        let mut r = Reader::new(&v, 1);
        assert_eq!(r.u8().unwrap(), 7);
        assert_eq!(r.u16().unwrap(), 0xBEEF);
        assert_eq!(r.u32().unwrap(), 0xDEAD_BEEF);
        assert_eq!(r.u64().unwrap(), u64::MAX - 3);
        assert_eq!(r.i64().unwrap(), -5);
        assert_eq!(r.f32().unwrap(), 1.5);
        assert_eq!(r.f64().unwrap(), -2.25);
        assert!(r.bool().unwrap());
        assert_eq!(r.string().unwrap(), "héllo");
        assert_eq!(r.opt_u64().unwrap(), Some(9));
        assert_eq!(r.opt_u64().unwrap(), None);
        assert_eq!(r.bytes().unwrap(), &[1, 2, 3]);
        r.finish().unwrap();
        assert_eq!(r.u8(), Err(SnapError::Truncated));
    }

    #[test]
    fn pages_skip_zero_and_round_trip() {
        let mut mem = vec![0u8; 40 * PAGE + 100];
        for (i, b) in mem[3 * PAGE..5 * PAGE].iter_mut().enumerate() {
            *b = (i * 7) as u8; // compressible-ish
        }
        let mut x = 0x1234_5678u32;
        for b in &mut mem[20 * PAGE..21 * PAGE] {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            *b = (x >> 24) as u8; // incompressible -> raw
        }
        mem[40 * PAGE + 5] = 9; // partial last page
        let mut w = Writer::new();
        write_pages(&mut w, &mem);
        let v = w.into_vec();
        assert!(v.len() < mem.len() / 4, "zero pages must not be stored");
        let mut out = vec![0u8; mem.len()];
        let mut r = Reader::new(&v, 1);
        read_pages(&mut r, &mut out).unwrap();
        r.finish().unwrap();
        assert_eq!(out, mem);
        let mut wrong = vec![0u8; mem.len() + 1];
        assert!(matches!(read_pages(&mut Reader::new(&v, 1), &mut wrong), Err(SnapError::Mismatch(_))));
    }

    #[test]
    fn container_detects_corruption() {
        let sec = vec![SectionOut { tag: *b"TEST", version: 1, data: vec![1, 2, 3, 4] }];
        let f = encode_file(0, &sec);
        let ok = SnapFile::parse(f.clone()).unwrap();
        assert_eq!(ok.section(b"TEST").unwrap().raw(4).unwrap(), &[1, 2, 3, 4]);
        let mut bad = f.clone();
        bad[0] ^= 1;
        assert_eq!(SnapFile::parse(bad).err(), Some(SnapError::BadMagic));
        let mut bad = f.clone();
        bad[8] = 9; // version
        assert!(matches!(SnapFile::parse(bad).err(), Some(SnapError::UnsupportedVersion { .. })));
        let mut bad = f.clone();
        bad[HEADER_LEN + 17] ^= 0x40;
        assert_eq!(SnapFile::parse(bad).err(), Some(SnapError::BadChecksum("payload")));
        let mut bad = f.clone();
        bad[20] ^= 1; // header field
        assert_eq!(SnapFile::parse(bad).err(), Some(SnapError::BadChecksum("header")));
        assert_eq!(SnapFile::parse(f[..f.len() - 1].to_vec()).err(), Some(SnapError::Truncated));
        assert_eq!(SnapFile::parse(f[..10].to_vec()).err(), Some(SnapError::Truncated));
    }
}

// ------------------------------------------------------------- Snap trait

pub use sw_snap_derive::Snap;

/// Plain-data (de)serialization. `save` appends to a [`Writer`]; `load`
/// builds a new value from a [`Reader`]. Implemented for primitives and std
/// containers here, and derived (`#[derive(Snap)]`) for network/radio state.
/// Maps are written sorted by encoded key so saves are byte-deterministic.
pub trait Snap: Sized {
    fn save(&self, w: &mut Writer);
    fn load(r: &mut Reader) -> SnapResult<Self>;
    /// Bulk hooks so `Vec<u8>`/`Vec<f32>` do not go element by element.
    fn save_slice(v: &[Self], w: &mut Writer) {
        w.u64(v.len() as u64);
        for x in v {
            x.save(w);
        }
    }
    fn load_vec(r: &mut Reader) -> SnapResult<Vec<Self>> {
        let n = r.count(1 << 28)?;
        let mut v = Vec::with_capacity(n.min(1 << 16));
        for _ in 0..n {
            v.push(Self::load(r)?);
        }
        Ok(v)
    }
}

macro_rules! snap_int {
    ($($t:ty => $w:ident, $r:ident, $c:ty);* $(;)?) => {$(
        impl Snap for $t {
            fn save(&self, w: &mut Writer) { w.$w(*self as $c); }
            fn load(r: &mut Reader) -> SnapResult<Self> { Ok(r.$r()? as $t) }
        }
    )*};
}
snap_int! {
    u16 => u16, u16, u16; u32 => u32, u32, u32; u64 => u64, u64, u64;
    i64 => i64, i64, i64; i128 => i128, i128, i128;
    usize => u64, u64, u64; i8 => u8, u8, u8; i16 => u16, u16, u16; i32 => u32, u32, u32; isize => i64, i64, i64;
}

impl Snap for u8 {
    fn save(&self, w: &mut Writer) {
        w.u8(*self);
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        r.u8()
    }
    fn save_slice(v: &[u8], w: &mut Writer) {
        w.bytes(v);
    }
    fn load_vec(r: &mut Reader) -> SnapResult<Vec<u8>> {
        Ok(r.bytes_max(1 << 30)?.to_vec())
    }
}

impl Snap for u128 {
    fn save(&self, w: &mut Writer) {
        w.raw(&self.to_le_bytes());
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        Ok(u128::from_le_bytes(r.raw(16)?.try_into().unwrap()))
    }
}

impl Snap for bool {
    fn save(&self, w: &mut Writer) {
        w.bool(*self);
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        r.bool()
    }
}

impl Snap for f32 {
    fn save(&self, w: &mut Writer) {
        w.f32(*self);
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        r.f32()
    }
}

impl Snap for f64 {
    fn save(&self, w: &mut Writer) {
        w.f64(*self);
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        r.f64()
    }
}

impl Snap for () {
    fn save(&self, _: &mut Writer) {}
    fn load(_: &mut Reader) -> SnapResult<Self> {
        Ok(())
    }
}

impl Snap for String {
    fn save(&self, w: &mut Writer) {
        w.str(self);
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        r.string()
    }
}

impl<T: Snap> Snap for Option<T> {
    fn save(&self, w: &mut Writer) {
        match self {
            Some(v) => {
                w.u8(1);
                v.save(w);
            }
            None => w.u8(0),
        }
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        match r.u8()? {
            0 => Ok(None),
            1 => Ok(Some(T::load(r)?)),
            x => Err(SnapError::Corrupt(format!("bad option tag {x}"))),
        }
    }
}

impl<T: Snap> Snap for Box<T> {
    fn save(&self, w: &mut Writer) {
        (**self).save(w);
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        Ok(Box::new(T::load(r)?))
    }
}

impl<T: Snap> Snap for Vec<T> {
    fn save(&self, w: &mut Writer) {
        T::save_slice(self, w);
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        T::load_vec(r)
    }
}

impl<T: Snap> Snap for std::collections::VecDeque<T> {
    fn save(&self, w: &mut Writer) {
        w.u64(self.len() as u64);
        for x in self {
            x.save(w);
        }
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        Ok(T::load_vec(r)?.into())
    }
}

impl<T: Snap, const N: usize> Snap for [T; N] {
    fn save(&self, w: &mut Writer) {
        for x in self {
            x.save(w);
        }
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        let mut v = Vec::with_capacity(N);
        for _ in 0..N {
            v.push(T::load(r)?);
        }
        v.try_into().map_err(|_| SnapError::Corrupt("array length".into()))
    }
}

macro_rules! snap_tuple {
    ($(($($n:ident : $i:tt),+));* $(;)?) => {$(
        impl<$($n: Snap),+> Snap for ($($n,)+) {
            fn save(&self, w: &mut Writer) { $( self.$i.save(w); )+ }
            fn load(r: &mut Reader) -> SnapResult<Self> { Ok(($($n::load(r)?,)+)) }
        }
    )*};
}
snap_tuple! { (A:0); (A:0, B:1); (A:0, B:1, C:2); (A:0, B:1, C:2, D:3); (A:0, B:1, C:2, D:3, E:4) }

fn save_sorted<I: IntoIterator<Item = Vec<u8>>>(w: &mut Writer, items: I) {
    let mut v: Vec<Vec<u8>> = items.into_iter().collect();
    v.sort();
    w.u64(v.len() as u64);
    for it in v {
        w.raw(&it);
    }
}

fn enc<T: Snap>(x: &T) -> Vec<u8> {
    let mut t = Writer::new();
    x.save(&mut t);
    t.into_vec()
}

impl<K: Snap + Eq + std::hash::Hash, V: Snap, S: std::hash::BuildHasher + Default> Snap for std::collections::HashMap<K, V, S> {
    fn save(&self, w: &mut Writer) {
        save_sorted(w, self.iter().map(|(k, v)| {
            let mut t = Writer::new();
            k.save(&mut t);
            v.save(&mut t);
            t.into_vec()
        }));
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        let n = r.count(1 << 26)?;
        let mut m = Self::default();
        for _ in 0..n {
            let k = K::load(r)?;
            let v = V::load(r)?;
            m.insert(k, v);
        }
        Ok(m)
    }
}

impl<K: Snap + Ord, V: Snap> Snap for std::collections::BTreeMap<K, V> {
    fn save(&self, w: &mut Writer) {
        w.u64(self.len() as u64);
        for (k, v) in self {
            k.save(w);
            v.save(w);
        }
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        let n = r.count(1 << 26)?;
        let mut m = Self::new();
        for _ in 0..n {
            let k = K::load(r)?;
            m.insert(k, V::load(r)?);
        }
        Ok(m)
    }
}

impl<K: Snap + Eq + std::hash::Hash, S: std::hash::BuildHasher + Default> Snap for std::collections::HashSet<K, S> {
    fn save(&self, w: &mut Writer) {
        save_sorted(w, self.iter().map(enc));
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        let n = r.count(1 << 26)?;
        let mut m = Self::default();
        for _ in 0..n {
            m.insert(K::load(r)?);
        }
        Ok(m)
    }
}

impl<K: Snap + Ord> Snap for std::collections::BTreeSet<K> {
    fn save(&self, w: &mut Writer) {
        w.u64(self.len() as u64);
        for k in self {
            k.save(w);
        }
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        let n = r.count(1 << 26)?;
        let mut m = Self::new();
        for _ in 0..n {
            m.insert(K::load(r)?);
        }
        Ok(m)
    }
}

impl Snap for std::net::Ipv4Addr {
    fn save(&self, w: &mut Writer) {
        w.raw(&self.octets());
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        let b: [u8; 4] = r.raw(4)?.try_into().unwrap();
        Ok(b.into())
    }
}

impl Snap for std::net::Ipv6Addr {
    fn save(&self, w: &mut Writer) {
        w.raw(&self.octets());
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        let b: [u8; 16] = r.raw(16)?.try_into().unwrap();
        Ok(b.into())
    }
}

impl Snap for std::net::IpAddr {
    fn save(&self, w: &mut Writer) {
        match self {
            std::net::IpAddr::V4(a) => {
                w.u8(4);
                a.save(w);
            }
            std::net::IpAddr::V6(a) => {
                w.u8(6);
                a.save(w);
            }
        }
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        match r.u8()? {
            4 => Ok(std::net::Ipv4Addr::load(r)?.into()),
            6 => Ok(std::net::Ipv6Addr::load(r)?.into()),
            x => Err(SnapError::Corrupt(format!("bad ip family {x}"))),
        }
    }
}

impl Snap for std::net::SocketAddr {
    fn save(&self, w: &mut Writer) {
        self.ip().save(w);
        w.u16(self.port());
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        let ip = std::net::IpAddr::load(r)?;
        Ok(std::net::SocketAddr::new(ip, r.u16()?))
    }
}

impl Snap for std::time::Duration {
    fn save(&self, w: &mut Writer) {
        w.u64(self.as_secs());
        w.u32(self.subsec_nanos());
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        Ok(std::time::Duration::new(r.u64()?, r.u32()? % 1_000_000_000))
    }
}

#[cfg(test)]
mod snap_trait_tests {
    use super::*;
    use std::collections::{HashMap, VecDeque};

    #[derive(Snap, Debug, PartialEq, Clone)]
    struct Inner {
        a: u32,
        b: Vec<u8>,
        c: Option<String>,
    }

    #[derive(Snap, Debug, PartialEq, Clone)]
    enum E {
        Unit,
        Tup(u16, Inner),
        Named { x: i64, y: [u8; 3] },
    }

    #[derive(Snap, Debug, PartialEq)]
    struct Outer<T> {
        r: u8, // a field named like the reader must not clash
        w: T,
        map: HashMap<u32, E>,
        q: VecDeque<(u8, f32)>,
        #[snap(skip)]
        cache: u64,
        #[snap(default = "7")]
        seven: u8,
    }

    #[test]
    fn derive_round_trips_and_is_deterministic() {
        let mut map = HashMap::new();
        for i in 0..20u32 {
            map.insert(i * 7919 % 101, if i % 3 == 0 { E::Unit } else if i % 3 == 1 { E::Tup(i as u16, Inner { a: i, b: vec![i as u8; 3], c: Some("x".into()) }) } else { E::Named { x: -(i as i64), y: [1, 2, 3] } });
        }
        let o = Outer { r: 1, w: 77u64, map, q: VecDeque::from([(1, 0.5), (2, 1.5)]), cache: 99, seven: 3 };
        let mut w = Writer::new();
        o.save(&mut w);
        let bytes = w.into_vec();
        let mut w2 = Writer::new();
        o.save(&mut w2);
        assert_eq!(bytes, w2.into_vec(), "maps are written sorted");
        let mut r = Reader::new(&bytes, 1);
        let back = Outer::<u64>::load(&mut r).unwrap();
        r.finish().unwrap();
        assert_eq!(back.map, o.map);
        assert_eq!((back.r, back.w, back.cache, back.seven), (1, 77, 0, 7), "skipped fields take their default");
        assert_eq!(back.q, o.q);
        let mut r = Reader::new(&bytes[..bytes.len() - 3], 1);
        assert!(Outer::<u64>::load(&mut r).is_err());
    }
}

impl Snap for &'static str {
    fn save(&self, w: &mut Writer) {
        w.str(self);
    }
    fn load(r: &mut Reader) -> SnapResult<Self> {
        static_str::load(r)
    }
}

/// `#[snap(with = "sw_core::snap::static_str")]` for `&'static str` fields
/// (names from a fixed set; loaded strings are interned by leaking, once per distinct value).
pub mod static_str {
    use super::*;
    use std::sync::Mutex;
    static INTERN: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    pub fn save(v: &&'static str, w: &mut Writer) {
        w.str(v);
    }
    pub fn load(r: &mut Reader) -> SnapResult<&'static str> {
        let s = r.string()?;
        let mut t = INTERN.lock().unwrap();
        if let Some(x) = t.iter().find(|x| **x == s) {
            return Ok(x);
        }
        let l: &'static str = Box::leak(s.into_boxed_str());
        t.push(l);
        Ok(l)
    }
}

/// `#[snap(with = "sw_core::snap::page_vec")]` for large mostly-zero byte
/// vectors (DRAM-like): stored as a page store that describes its own length.
pub mod page_vec {
    use super::*;
    pub fn save(v: &Vec<u8>, w: &mut Writer) {
        write_pages(w, v);
    }
    pub fn load(r: &mut Reader) -> SnapResult<Vec<u8>> {
        let len = r.peek_u64()? as usize;
        if len > (1 << 32) {
            return Err(SnapError::Corrupt("page vector too large".into()));
        }
        let mut v = vec![0u8; len];
        read_pages(r, &mut v)?;
        Ok(v)
    }
}
