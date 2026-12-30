//! Read-only SQLite file reader with no dependencies outside the standard
//! library.
//!
//! Port of `.reference/internal/parsers/sqlitero` (`sqlitero.go`, `wal.go`).
//! The original Go implementation deliberately avoids a driver: the collector core is
//! stdlib-only by policy, so a forensic tool can be audited in an afternoon
//! and cross-compiled for every release target without cgo. What the
//! parsers need is small — walk one table, hand back its rows — and the
//! file format is documented and stable
//! (https://sqlite.org/fileformat2.html). A few hundred lines of page
//! walking cover it, and unlike a driver they never write, never take a
//! lock, and never touch the file the evidence came from: the bytes are
//! read out of the sealed package.
//!
//! What it does: table b-trees (rowid tables and WITHOUT ROWID tables),
//! overflow chains, UTF-8 text, and the write-ahead log, so rows a product
//! wrote but had not checkpointed yet are still seen. What it does not do:
//! indexes, views, triggers, UTF-16 databases, or anything that would
//! require interpreting SQL beyond a CREATE TABLE column list.
//!
//! Every read is bounds-checked and every page walk is cycle-checked. A
//! database is evidence from a machine that may have been hostile, so a
//! corrupt or crafted file must produce an error, never a panic or a loop.
//!
//! Note on `rusqlite`: a driver would need a temporary file, a lock and a
//! write-capable open to recover a WAL; this reader instead overlays the
//! committed WAL frames onto the in-memory image, preserving the Go
//! original's never-write / never-lock guarantee.

use std::collections::{HashMap, HashSet};
use std::fmt;

use thiserror::Error;

/// Maximum b-tree depth; real trees are < 10.
pub const MAX_DEPTH: usize = 64;
/// Maximum overflow pages in one chain.
pub const MAX_OVERFLOW: usize = 1 << 20;
/// Maximum size of one record.
pub const MAX_PAYLOAD: i64 = 1 << 30;
/// [`Db::open`] refuses anything larger.
pub const MAX_DB_BYTES: usize = 1 << 30;
/// Maximum WAL size accepted.
pub const MAX_WAL_BYTES: usize = 256 << 20;

#[derive(Debug, Error)]
pub enum SqliteError {
    #[error("sqlite: corrupt or unsupported database: {0}")]
    Corrupt(String),
    #[error("sqlite: database is {0} bytes, over the {1}-byte bound")]
    TooLarge(usize, usize),
    #[error("sqlite: text encoding {0} is not UTF-8; unsupported")]
    Encoding(u32),
    #[error("sqlite: no table {0:?}")]
    NoTable(String),
    #[error("sqlite: callback error: {0}")]
    Callback(String),
}

impl SqliteError {
    fn corrupt(msg: impl Into<String>) -> Self {
        SqliteError::Corrupt(msg.into())
    }
}

/// One decoded record value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl Value {
    /// Text as-is, blobs as raw bytes, numbers formatted, null as "".
    pub fn as_str(&self) -> String {
        match self {
            Value::Null => String::new(),
            Value::Text(s) => s.clone(),
            Value::Blob(b) => String::from_utf8_lossy(b).into_owned(),
            Value::Int(i) => i.to_string(),
            Value::Real(f) => format!("{f}"),
        }
    }

    /// As an integer, 0 when not numeric.
    pub fn as_int(&self) -> i64 {
        match self {
            Value::Int(i) => *i,
            Value::Real(f) => *f as i64,
            _ => 0,
        }
    }
}

/// Free-function forms mirroring the Go `Str` / `Int` helpers.
pub fn str_value(v: &Value) -> String {
    v.as_str()
}

pub fn int_value(v: &Value) -> i64 {
    v.as_int()
}

/// Row callback used by [`Db::each`].
pub type RowFn<'a> = dyn FnMut(i64, &[Value]) -> Result<(), SqliteError> + 'a;

/// One opened database image.
pub struct Db {
    data: Vec<u8>,
    page_size: usize,
    usable: usize, // page size minus reserved bytes
    n_pages: u32,
    wal: HashMap<u32, Vec<u8>>, // pages superseded by the WAL
    wal_pages: u32,             // database size after the last commit in the WAL, 0 if none
}

impl fmt::Debug for Db {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Db")
            .field("page_size", &self.page_size)
            .field("n_pages", &self.n_pages)
            .field("wal_pages", &self.wal_pages)
            .finish_non_exhaustive()
    }
}

/// One table found in `sqlite_master`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    pub name: String,
    pub columns: Vec<String>,
    pub root_page: u32,
    pub sql: String,
    rowid_alias: Option<usize>, // column index that aliases the rowid
    without_rowid: bool,
    pk_order: Vec<usize>, // WITHOUT ROWID: record position -> declared column index
}

impl Table {
    /// Position of a column in the rows [`Db::each`] yields, or `None`.
    pub fn index(&self, col: &str) -> Option<usize> {
        self.columns
            .iter()
            .position(|c| c.eq_ignore_ascii_case(col))
    }

    fn shape(&self, vals: Vec<Value>, rowid: i64) -> Vec<Value> {
        if self.columns.is_empty() {
            return vals;
        }
        let mut out: Vec<Value> = vec![Value::Null; self.columns.len()];
        if self.without_rowid && self.pk_order.len() == self.columns.len() {
            for (pos, &col) in self.pk_order.iter().enumerate() {
                if pos < vals.len() && col < out.len() {
                    out[col] = vals[pos].clone();
                }
            }
        } else {
            let n = vals.len().min(out.len());
            out[..n].clone_from_slice(&vals[..n]);
        }
        if let Some(alias) = self.rowid_alias {
            if alias < out.len() && out[alias] == Value::Null {
                out[alias] = Value::Int(rowid);
            }
        }
        out
    }
}

impl Db {
    /// Parse a database image and, when `wal` is non-empty, overlay the
    /// committed frames of its write-ahead log. The slices are copied;
    /// the caller may reuse them freely.
    pub fn open(db: &[u8], wal: &[u8]) -> Result<Db, SqliteError> {
        if db.len() < 100 {
            return Err(SqliteError::corrupt("header too short"));
        }
        if db.len() > MAX_DB_BYTES {
            return Err(SqliteError::TooLarge(db.len(), MAX_DB_BYTES));
        }
        if &db[..16] != b"SQLite format 3\0" {
            return Err(SqliteError::corrupt("bad magic"));
        }
        let mut ps = u16::from_be_bytes([db[16], db[17]]) as usize;
        if ps == 1 {
            ps = 65536;
        }
        if !(512..=65536).contains(&ps) || !ps.is_power_of_two() {
            return Err(SqliteError::corrupt(format!("page size {ps}")));
        }
        let reserved = db[20] as usize;
        if ps - reserved < 480 {
            return Err(SqliteError::corrupt(format!("reserved bytes {reserved}")));
        }
        let enc = u32::from_be_bytes([db[56], db[57], db[58], db[59]]);
        if enc != 1 && enc != 0 {
            return Err(SqliteError::Encoding(enc));
        }
        let mut d = Db {
            data: db.to_vec(),
            page_size: ps,
            usable: ps - reserved,
            n_pages: 0,
            wal: HashMap::new(),
            wal_pages: 0,
        };
        // The in-header page count is only valid when the change counter
        // matches version-valid-for; otherwise derive it from the file size.
        let mut n = u32::from_be_bytes([db[28], db[29], db[30], db[31]]);
        if n == 0
            || u32::from_be_bytes([db[24], db[25], db[26], db[27]])
                != u32::from_be_bytes([db[92], db[93], db[94], db[95]])
        {
            n = (db.len() / ps) as u32;
        }
        if u64::from(n) * ps as u64 > db.len() as u64 {
            n = (db.len() / ps) as u32;
        }
        d.n_pages = n;
        if !wal.is_empty() {
            d.apply_wal(wal)?;
        }
        Ok(d)
    }

    /// Database page size.
    pub fn page_size(&self) -> usize {
        self.page_size
    }

    /// Number of pages the reader believes the database has, after any
    /// WAL commit.
    pub fn pages(&self) -> u32 {
        if self.wal_pages > 0 {
            self.wal_pages
        } else {
            self.n_pages
        }
    }

    fn page(&self, n: u32) -> Result<&[u8], SqliteError> {
        if n == 0 || n > self.pages() {
            return Err(SqliteError::corrupt(format!(
                "page {n} out of range ({} pages)",
                self.pages()
            )));
        }
        if let Some(p) = self.wal.get(&n) {
            return Ok(p);
        }
        let off = u64::from(n - 1) * self.page_size as u64;
        if off + self.page_size as u64 > self.data.len() as u64 {
            return Err(SqliteError::corrupt(format!("page {n} beyond end of file")));
        }
        Ok(&self.data[off as usize..off as usize + self.page_size])
    }

    /// List the tables recorded in `sqlite_master`.
    pub fn tables(&self) -> Result<Vec<Table>, SqliteError> {
        let master = Table {
            name: "sqlite_master".to_string(),
            columns: vec![
                "type".into(),
                "name".into(),
                "tbl_name".into(),
                "rootpage".into(),
                "sql".into(),
            ],
            root_page: 1,
            sql: String::new(),
            rowid_alias: None,
            without_rowid: false,
            pk_order: Vec::new(),
        };
        let mut out = Vec::new();
        self.each(&master, |_rowid, v| {
            if str_value(&v[0]) != "table" {
                return Ok(());
            }
            let mut t = Table {
                name: str_value(&v[1]),
                columns: Vec::new(),
                root_page: int_value(&v[3]) as u32,
                sql: str_value(&v[4]),
                rowid_alias: None,
                without_rowid: false,
                pk_order: Vec::new(),
            };
            if t.root_page == 0 {
                return Ok(()); // virtual table
            }
            parse_create(&mut t);
            out.push(t);
            Ok(())
        })?;
        Ok(out)
    }

    /// Find one table by name (case-insensitive, as SQLite treats names).
    pub fn table(&self, name: &str) -> Result<Table, SqliteError> {
        for t in self.tables()? {
            if t.name.eq_ignore_ascii_case(name) {
                return Ok(t);
            }
        }
        Err(SqliteError::NoTable(name.to_string()))
    }

    /// Walk every row of `t` in b-tree order. Values are in declared
    /// column order (padded with `Null` when a row predates an
    /// `ALTER TABLE ADD COLUMN`). Rowid is 0 for WITHOUT ROWID tables.
    /// Returning an error from `f` stops the walk.
    pub fn each<F>(&self, t: &Table, mut f: F) -> Result<(), SqliteError>
    where
        F: FnMut(i64, &[Value]) -> Result<(), SqliteError>,
    {
        let mut seen = HashSet::new();
        self.walk(t, t.root_page, 0, &mut seen, &mut f)
    }

    fn walk(
        &self,
        t: &Table,
        pg: u32,
        depth: usize,
        seen: &mut HashSet<u32>,
        f: &mut RowFn<'_>,
    ) -> Result<(), SqliteError> {
        if depth > MAX_DEPTH {
            return Err(SqliteError::corrupt(format!(
                "b-tree deeper than {MAX_DEPTH}"
            )));
        }
        if !seen.insert(pg) {
            return Err(SqliteError::corrupt(format!(
                "page {pg} appears twice in one b-tree"
            )));
        }
        let p = self.page(pg)?;
        let hdr = if pg == 1 { 100 } else { 0 };
        if p.len() < hdr + 8 {
            return Err(SqliteError::corrupt(format!("page {pg} too short")));
        }
        let typ = p[hdr];
        let n_cells = u16::from_be_bytes([p[hdr + 3], p[hdr + 4]]) as usize;
        let mut hdr_len = 8;
        let mut right: u32 = 0;
        match typ {
            0x05 | 0x02 => {
                hdr_len = 12;
                if p.len() < hdr + 12 {
                    return Err(SqliteError::corrupt(format!(
                        "interior page {pg} too short"
                    )));
                }
                right = u32::from_be_bytes([p[hdr + 8], p[hdr + 9], p[hdr + 10], p[hdr + 11]]);
            }
            0x0d | 0x0a => {}
            _ => {
                return Err(SqliteError::corrupt(format!(
                    "page {pg} has b-tree type 0x{typ:02x}"
                )))
            }
        }
        let ptrs = hdr + hdr_len;
        if ptrs + 2 * n_cells > p.len() {
            return Err(SqliteError::corrupt(format!(
                "page {pg} cell pointer array overruns page"
            )));
        }
        for i in 0..n_cells {
            let off = u16::from_be_bytes([p[ptrs + 2 * i], p[ptrs + 2 * i + 1]]) as usize;
            if off < ptrs + 2 * n_cells || off >= p.len() {
                return Err(SqliteError::corrupt(format!(
                    "page {pg} cell {i} offset {off}"
                )));
            }
            let cell = &p[off..];
            match typ {
                0x05 => {
                    // table interior: left child, rowid key
                    if cell.len() < 4 {
                        return Err(SqliteError::corrupt("interior cell too short"));
                    }
                    let left = u32::from_be_bytes([cell[0], cell[1], cell[2], cell[3]]);
                    self.walk(t, left, depth + 1, seen, f)?;
                }
                0x02 => {
                    // index interior: left child, payload
                    if cell.len() < 4 {
                        return Err(SqliteError::corrupt("interior cell too short"));
                    }
                    let left = u32::from_be_bytes([cell[0], cell[1], cell[2], cell[3]]);
                    self.walk(t, left, depth + 1, seen, f)?;
                    self.index_cell(t, &cell[4..], f)?;
                }
                0x0d => {
                    // table leaf: payload size, rowid, payload
                    let (plen, n) = varint(cell);
                    if n == 0 {
                        return Err(SqliteError::corrupt("bad payload size"));
                    }
                    let (rowid, m) = varint(&cell[n..]);
                    if m == 0 {
                        return Err(SqliteError::corrupt("bad rowid"));
                    }
                    let payload =
                        self.payload(&cell[n + m..], plen, self.usable.saturating_sub(35))?;
                    let vals = decode_record(&payload)?;
                    let shaped = t.shape(vals, rowid);
                    f(rowid, &shaped)?;
                }
                0x0a => {
                    // index leaf: payload size, payload
                    self.index_cell(t, cell, f)?;
                }
                _ => unreachable!(),
            }
        }
        if typ == 0x05 || typ == 0x02 {
            self.walk(t, right, depth + 1, seen, f)
        } else {
            Ok(())
        }
    }

    /// Decode one index-b-tree cell, which is how WITHOUT ROWID tables
    /// store their rows.
    fn index_cell(&self, t: &Table, cell: &[u8], f: &mut RowFn<'_>) -> Result<(), SqliteError> {
        let (plen, n) = varint(cell);
        if n == 0 {
            return Err(SqliteError::corrupt("bad payload size"));
        }
        let max_local = (self.usable.saturating_sub(12) * 64 / 255).saturating_sub(23);
        let payload = self.payload(&cell[n..], plen, max_local)?;
        let vals = decode_record(&payload)?;
        let shaped = t.shape(vals, 0);
        f(0, &shaped)
    }

    /// Assemble a cell's payload, following the overflow chain when the
    /// record does not fit on the page. `max_local` is X in the
    /// file-format document: the most payload stored on the b-tree page.
    fn payload(&self, local: &[u8], total: i64, max_local: usize) -> Result<Vec<u8>, SqliteError> {
        if !(0..=MAX_PAYLOAD).contains(&total) {
            return Err(SqliteError::corrupt(format!("payload size {total}")));
        }
        let p = total as usize;
        if p <= max_local {
            if p > local.len() {
                return Err(SqliteError::corrupt("payload overruns cell"));
            }
            return Ok(local[..p].to_vec());
        }
        let u = self.usable;
        let m = (u - 12) * 32 / 255 - 23;
        let k = m + (p - m) % (u - 4);
        let in_page = if k > max_local { m } else { k };
        if in_page + 4 > local.len() {
            return Err(SqliteError::corrupt(
                "overflow cell shorter than its local part",
            ));
        }
        let mut out = Vec::with_capacity(p);
        out.extend_from_slice(&local[..in_page]);
        let mut next = u32::from_be_bytes([
            local[in_page],
            local[in_page + 1],
            local[in_page + 2],
            local[in_page + 3],
        ]);
        let mut seen = HashSet::new();
        while out.len() < p {
            if next == 0 {
                return Err(SqliteError::corrupt(format!(
                    "overflow chain ended {} bytes early",
                    p - out.len()
                )));
            }
            if !seen.insert(next) || seen.len() > MAX_OVERFLOW {
                return Err(SqliteError::corrupt("overflow chain loops"));
            }
            let pg = self.page(next)?;
            if pg.len() < 4 {
                return Err(SqliteError::corrupt("overflow page too short"));
            }
            next = u32::from_be_bytes([pg[0], pg[1], pg[2], pg[3]]);
            let mut chunk = &pg[4..u];
            if let Some(rem) = p.checked_sub(out.len()) {
                if rem < chunk.len() {
                    chunk = &chunk[..rem];
                }
            }
            out.extend_from_slice(chunk);
        }
        Ok(out)
    }

    /// Overlay the committed frames of a write-ahead log onto the image.
    ///
    /// Frames are trusted only when their salt matches the log header and
    /// their cumulative checksum verifies — the same test SQLite applies
    /// on recovery — and only frames up to the last commit record are
    /// applied, because everything after it is an unfinished transaction.
    fn apply_wal(&mut self, wal: &[u8]) -> Result<(), SqliteError> {
        if wal.len() > MAX_WAL_BYTES {
            return Err(SqliteError::TooLarge(wal.len(), MAX_WAL_BYTES));
        }
        if wal.len() < 32 {
            return Ok(()); // empty or header-only log: nothing committed
        }
        let magic = u32::from_be_bytes([wal[0], wal[1], wal[2], wal[3]]);
        let little_endian = match magic {
            0x377f_0682 => true,
            0x377f_0683 => false,
            _ => return Err(SqliteError::corrupt(format!("WAL magic 0x{magic:08x}"))),
        };
        let ps = u32::from_be_bytes([wal[8], wal[9], wal[10], wal[11]]);
        if ps as usize != self.page_size {
            return Err(SqliteError::corrupt(format!(
                "WAL page size {ps}, database {}",
                self.page_size
            )));
        }
        let salt1 = u32::from_be_bytes([wal[16], wal[17], wal[18], wal[19]]);
        let salt2 = u32::from_be_bytes([wal[20], wal[21], wal[22], wal[23]]);
        let (mut s0, mut s1) = wal_checksum(little_endian, &wal[..24], 0, 0);
        if s0 != u32::from_be_bytes([wal[24], wal[25], wal[26], wal[27]])
            || s1 != u32::from_be_bytes([wal[28], wal[29], wal[30], wal[31]])
        {
            return Err(SqliteError::corrupt("WAL header checksum"));
        }
        let frame = 24 + self.page_size;
        let mut pending: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut committed: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut db_size: u32 = 0;
        let mut off = 32usize;
        while off + frame <= wal.len() {
            let h = &wal[off..off + 24];
            if u32::from_be_bytes([h[8], h[9], h[10], h[11]]) != salt1
                || u32::from_be_bytes([h[12], h[13], h[14], h[15]]) != salt2
            {
                break; // frame from an earlier incarnation of the log
            }
            let (ns0, ns1) = wal_checksum(little_endian, &h[..8], s0, s1);
            let (ns0, ns1) = wal_checksum(little_endian, &wal[off + 24..off + frame], ns0, ns1);
            if ns0 != u32::from_be_bytes([h[16], h[17], h[18], h[19]])
                || ns1 != u32::from_be_bytes([h[20], h[21], h[22], h[23]])
            {
                break; // torn or corrupt frame: nothing after it is trustworthy
            }
            s0 = ns0;
            s1 = ns1;
            let pgno = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
            if pgno == 0 {
                break;
            }
            pending.insert(pgno, wal[off + 24..off + frame].to_vec());
            if let n @ 1.. = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) {
                committed.extend(pending.drain());
                db_size = n;
            }
            off += frame;
        }
        if db_size == 0 {
            return Ok(());
        }
        self.wal = committed;
        self.wal_pages = db_size;
        Ok(())
    }
}

/// SQLite's WAL checksum: a Fletcher-style pair of 32-bit sums over
/// native-endian 32-bit words, chained from the previous frame.
fn wal_checksum(little_endian: bool, b: &[u8], mut s0: u32, mut s1: u32) -> (u32, u32) {
    let mut i = 0;
    while i + 8 <= b.len() {
        let w0 = if little_endian {
            u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
        } else {
            u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
        };
        let w1 = if little_endian {
            u32::from_le_bytes([b[i + 4], b[i + 5], b[i + 6], b[i + 7]])
        } else {
            u32::from_be_bytes([b[i + 4], b[i + 5], b[i + 6], b[i + 7]])
        };
        s0 = s0.wrapping_add(w0).wrapping_add(s1);
        s1 = s1.wrapping_add(w1).wrapping_add(s0);
        i += 8;
    }
    (s0, s1)
}

/// Decode the record format: a header of serial types, then the values.
fn decode_record(b: &[u8]) -> Result<Vec<Value>, SqliteError> {
    let (hlen, n) = varint(b);
    if n == 0 || hlen < n as i64 || hlen > b.len() as i64 {
        return Err(SqliteError::corrupt("record header"));
    }
    let hdr = &b[n..hlen as usize];
    let mut body = &b[hlen as usize..];
    let mut vals = Vec::new();
    let mut hdr_rest = hdr;
    while !hdr_rest.is_empty() {
        let (st, m) = varint(hdr_rest);
        if m == 0 {
            return Err(SqliteError::corrupt("record serial type"));
        }
        hdr_rest = &hdr_rest[m..];
        let (v, size) = match st {
            0 => (Value::Null, 0),
            1..=6 => {
                let size = [0, 1, 2, 3, 4, 6, 8][st as usize];
                if size > body.len() {
                    return Err(SqliteError::corrupt("record body"));
                }
                let mut x: i64 = 0;
                for &c in &body[..size] {
                    x = (x << 8) | i64::from(c);
                }
                // sign-extend
                let shift = 64 - 8 * size;
                (Value::Int(x << shift >> shift), size)
            }
            7 => {
                if body.len() < 8 {
                    return Err(SqliteError::corrupt("record body"));
                }
                (
                    Value::Real(f64::from_bits(u64::from_be_bytes([
                        body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
                    ]))),
                    8,
                )
            }
            8 => (Value::Int(0), 0),
            9 => (Value::Int(1), 0),
            10 | 11 => return Err(SqliteError::corrupt(format!("reserved serial type {st}"))),
            _ => {
                if st > MAX_PAYLOAD {
                    return Err(SqliteError::corrupt(format!("serial type {st}")));
                }
                let size = ((st - 12) / 2) as usize;
                if size > body.len() {
                    return Err(SqliteError::corrupt("record body"));
                }
                if st % 2 == 0 {
                    (Value::Blob(body[..size].to_vec()), size)
                } else {
                    (
                        Value::Text(String::from_utf8_lossy(&body[..size]).into_owned()),
                        size,
                    )
                }
            }
        };
        body = &body[size..];
        vals.push(v);
    }
    Ok(vals)
}

/// Decode SQLite's big-endian 7-bit varint (up to 9 bytes). Returns the
/// value and the number of bytes consumed, 0 on truncation.
fn varint(b: &[u8]) -> (i64, usize) {
    let mut v: u64 = 0;
    for (i, &byte) in b.iter().enumerate().take(8) {
        v = (v << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return (v as i64, i + 1);
        }
    }
    if b.len() < 9 {
        return (0, 0);
    }
    v = (v << 8) | u64::from(b[8]);
    (v as i64, 9)
}

/// Read the column list out of a CREATE TABLE statement. Deliberately a
/// tokenizer, not a SQL parser: it needs column names, the rowid alias and
/// the WITHOUT ROWID primary key order, nothing else.
fn parse_create(t: &mut Table) {
    let sql = t.sql.clone();
    let Some(open) = sql.find('(') else {
        return;
    };
    // Find the matching close parenthesis of the column list.
    let mut depth: i32 = 0;
    let mut close: Option<usize> = None;
    let mut in_quote: Option<u8> = None;
    for (i, &c) in sql.as_bytes().iter().enumerate().skip(open) {
        if let Some(q) = in_quote {
            if c == q {
                in_quote = None;
            }
            continue;
        }
        match c {
            b'\'' | b'"' | b'`' => in_quote = Some(c),
            b'[' => in_quote = Some(b']'),
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(close) = close else {
        return;
    };
    t.without_rowid = sql[close..].to_ascii_uppercase().contains("WITHOUT ROWID");
    let mut pk_cols: Vec<String> = Vec::new();
    for def in split_top_level(&sql[open + 1..close]) {
        let def = def.trim();
        if def.is_empty() {
            continue;
        }
        let upper = def.to_ascii_uppercase();
        if has_prefix_word(&upper, "PRIMARY")
            || has_prefix_word(&upper, "UNIQUE")
            || has_prefix_word(&upper, "CHECK")
            || has_prefix_word(&upper, "FOREIGN")
            || has_prefix_word(&upper, "CONSTRAINT")
        {
            if has_prefix_word(&upper, "PRIMARY") || upper.contains("PRIMARY KEY") {
                pk_cols.extend(paren_list(def));
            }
            continue;
        }
        let (name, rest) = first_ident(def);
        if name.is_empty() {
            continue;
        }
        t.columns.push(name);
        let rest_u = rest.to_ascii_uppercase();
        if rest_u.contains("PRIMARY KEY") {
            pk_cols.push(t.columns.last().unwrap().clone());
            let first = rest_u.split_whitespace().next().unwrap_or("");
            if first == "INTEGER" && !t.without_rowid {
                t.rowid_alias = Some(t.columns.len() - 1);
            }
        }
    }
    if t.without_rowid && !pk_cols.is_empty() {
        // Record layout: primary-key columns first (in key order), then
        // the remaining columns in declared order.
        let mut used = vec![false; t.columns.len()];
        for pk in &pk_cols {
            if let Some(i) = t.index(pk) {
                if !used[i] {
                    t.pk_order.push(i);
                    used[i] = true;
                }
            }
        }
        for (i, &u) in used.iter().enumerate() {
            if !u {
                t.pk_order.push(i);
            }
        }
    }
}

/// Split on commas that are not inside parentheses or quotes.
fn split_top_level(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth: i32 = 0;
    let mut in_quote: Option<u8> = None;
    let mut start = 0;
    for (i, &c) in s.as_bytes().iter().enumerate() {
        if let Some(q) = in_quote {
            if c == q {
                in_quote = None;
            }
            continue;
        }
        match c {
            b'\'' | b'"' | b'`' => in_quote = Some(c),
            b'[' => in_quote = Some(b']'),
            b'(' => depth += 1,
            b')' => depth -= 1,
            b',' if depth == 0 => {
                out.push(s[start..i].to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(s[start..].to_string());
    out
}

/// Leading identifier of a column definition, unquoted, and the remainder.
fn first_ident(def: &str) -> (String, &str) {
    let def = def.trim_start();
    if def.is_empty() {
        return (String::new(), "");
    }
    let b = def.as_bytes();
    match b[0] {
        b'"' | b'\'' | b'`' | b'[' => {
            let end = if b[0] == b'[' { b']' } else { b[0] };
            if let Some(rel) = def[1..].find(end as char) {
                (def[1..1 + rel].to_string(), &def[2 + rel..])
            } else {
                (String::new(), "")
            }
        }
        _ => {
            let mut i = 0;
            while i < b.len() && (b[i] == b'_' || b[i] == b'$' || is_alnum(b[i])) {
                i += 1;
            }
            (def[..i].to_string(), &def[i..])
        }
    }
}

fn paren_list(def: &str) -> Vec<String> {
    let Some(open) = def.find('(') else {
        return Vec::new();
    };
    let Some(close) = def.rfind(')') else {
        return Vec::new();
    };
    if close <= open {
        return Vec::new();
    }
    def[open + 1..close]
        .split(',')
        .filter_map(|c| {
            let (name, _) = first_ident(c);
            if name.is_empty() {
                None
            } else {
                Some(name)
            }
        })
        .collect()
}

fn has_prefix_word(s: &str, w: &str) -> bool {
    s.starts_with(w) && (s.len() == w.len() || !is_alnum(s.as_bytes()[w.len()]))
}

fn is_alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_fixture(name: &str, with_wal: bool) -> Db {
        let db = std::fs::read(format!("tests/fixtures/{name}")).unwrap();
        let wal = if with_wal {
            std::fs::read(format!("tests/fixtures/{name}-wal")).unwrap()
        } else {
            Vec::new()
        };
        Db::open(&db, &wal).unwrap()
    }

    fn rows(d: &Db, table: &str) -> (Table, Vec<Vec<Value>>) {
        let tb = d.table(table).unwrap();
        let mut out = Vec::new();
        d.each(&tb, |_rowid, v| {
            out.push(v.to_vec());
            Ok(())
        })
        .unwrap();
        (tb, out)
    }

    fn num(v: &Value) -> f64 {
        match v {
            Value::Int(i) => *i as f64,
            Value::Real(f) => *f,
            _ => -1e300,
        }
    }

    #[test]
    fn reads_every_row_across_interior_pages_and_overflow_chains() {
        let d = open_fixture("fixture.sqlite", false);
        let (tb, rs) = rows(&d, "items");
        assert_eq!(tb.columns.join(","), "id,name,score,flag,data,body");
        assert_eq!(rs.len(), 3001);
        let by_id: std::collections::HashMap<i64, &Vec<Value>> =
            rs.iter().map(|r| (int_value(&r[0]), r)).collect();
        let r = by_id[&1000];
        assert_eq!(str_value(&r[1]), "item-1000");
        assert_eq!(num(&r[2]), 500.0);
        assert_eq!(int_value(&r[3]), 0);
        assert_eq!(r[4], Value::Blob(vec![0xde, 0xad, 0xbe, 0xef]));
        let body = str_value(&by_id[&42][5]);
        assert_eq!(body.len(), 200_000);
        assert!(body.chars().all(|c| c == 'X'));
        let r = by_id[&7];
        assert_eq!(r[2], Value::Null);
        assert_eq!(int_value(&r[3]), -7);
        assert_eq!(r[4], Value::Null);
        let r = by_id[&-5];
        assert_eq!(str_value(&r[1]), "negative");
        assert_eq!(num(&r[2]), -1.25);
        assert_eq!(int_value(&r[3]), i64::MAX);
        assert_eq!(r[4], Value::Blob(vec![]));
        assert_eq!(r[5], Value::Null);
    }

    #[test]
    fn without_rowid_table_comes_back_in_declared_column_order() {
        let d = open_fixture("fixture.sqlite", false);
        let (tb, rs) = rows(&d, "kv");
        assert!(tb.without_rowid);
        assert_eq!(tb.columns.join(","), "k,v,note");
        let got: Vec<String> = rs
            .iter()
            .map(|r| {
                format!(
                    "{}={}/{}",
                    str_value(&r[0]),
                    str_value(&r[1]),
                    str_value(&r[2])
                )
            })
            .collect();
        assert_eq!(got.join(" "), "alpha=1/first beta=2/ gamma=3/third");
    }

    #[test]
    fn short_records_from_before_alter_table_are_padded() {
        let d = open_fixture("fixture.sqlite", false);
        let (tb, rs) = rows(&d, "later");
        assert_eq!(tb.columns.join(","), "a,b,c");
        assert_eq!(rs.len(), 3);
        assert_eq!(rs[0].len(), 3);
        assert_eq!(rs[0][2], Value::Null);
        assert_eq!(str_value(&rs[2][2]), "see");
    }

    #[test]
    fn quoted_identifiers_are_unquoted() {
        let d = open_fixture("fixture.sqlite", false);
        let (tb, rs) = rows(&d, "quoted name");
        assert_eq!(tb.columns.join(","), "weird col,bracket,tick");
        assert_eq!(rs.len(), 1);
        assert_eq!(str_value(&rs[0][0]), "q");
    }

    #[test]
    fn wal_frames_are_applied_only_when_present_and_committed() {
        let stale = open_fixture("fixture_wal.sqlite", false);
        assert_eq!(rows(&stale, "items").1.len(), 3001);
        let fresh = open_fixture("fixture_wal.sqlite", true);
        let (tb, rs) = rows(&fresh, "items");
        assert_eq!(rs.len(), 3002);
        let mut renamed = false;
        let mut wal_row = false;
        for r in &rs {
            match int_value(&r[tb.index("id").unwrap()]) {
                1 => renamed = str_value(&r[1]) == "renamed-in-wal",
                9001 => wal_row = str_value(&r[5]) == "only in wal",
                _ => {}
            }
        }
        assert!(renamed && wal_row);
        assert_eq!(rows(&fresh, "kv").1.len(), 4);
    }

    #[test]
    fn corrupt_inputs_error_instead_of_panicking() {
        let good = std::fs::read("tests/fixtures/fixture.sqlite").unwrap();
        let mut bad_magic = good.clone();
        bad_magic[0] = b'X';
        assert!(Db::open(&bad_magic, &[]).is_err());
        let mut bad_ps = good.clone();
        bad_ps[16] = 0;
        bad_ps[17] = 3;
        assert!(Db::open(&bad_ps, &[]).is_err());
        let mut utf16 = good.clone();
        utf16[59] = 2;
        assert!(Db::open(&utf16, &[]).is_err());
        assert!(Db::open(&good[..50], &[]).is_err());

        let d = Db::open(&good, &[]).unwrap();
        let tb = d.table("items").unwrap();
        let mut loop_tb = tb.clone();
        loop_tb.root_page = 1;
        // sqlite_master's page, whose cells are not rows of items but must not crash
        let _ = d.each(&loop_tb, |_r, _v| Ok(()));
        let mut far = tb.clone();
        far.root_page = 1 << 30;
        assert!(d.each(&far, |_r, _v| Ok(())).is_err());
        // Truncate the file under the b-tree: the overflow chain of row 42
        // must fail cleanly.
        if let Ok(short) = Db::open(&good[..good.len() / 2], &[]) {
            let _ = short.each(&tb, |_r, _v| Ok(()));
        }
    }

    #[test]
    fn wal_with_wrong_salt_or_checksum_is_ignored() {
        let db = std::fs::read("tests/fixtures/fixture_wal.sqlite").unwrap();
        let wal = std::fs::read("tests/fixtures/fixture_wal.sqlite-wal").unwrap();
        let mut flip = wal.clone();
        flip[30] ^= 0xff;
        assert!(Db::open(&db, &flip).is_err()); // header checksum broken
        let mut torn = wal.clone();
        torn[32 + 24 + 100] ^= 0xff;
        let d = Db::open(&db, &torn).unwrap();
        assert_eq!(rows(&d, "items").1.len(), 3001); // torn frame: nothing applied
    }

    #[test]
    fn varint_decodes() {
        let cases: &[(&[u8], i64, usize)] = &[
            (&[0x00], 0, 1),
            (&[0x7f], 127, 1),
            (&[0x81, 0x00], 128, 2),
            (
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                -1,
                9,
            ),
            (&[0x80], 0, 0), // truncated
        ];
        for (input, want, n) in cases {
            assert_eq!(varint(input), (*want, *n), "varint({input:x?})");
        }
    }

    #[test]
    fn str_and_int_helpers() {
        assert_eq!(str_value(&Value::Null), "");
        assert_eq!(str_value(&Value::Text("x".into())), "x");
        assert_eq!(str_value(&Value::Int(-3)), "-3");
        assert_eq!(int_value(&Value::Real(2.9)), 2);
        assert_eq!(int_value(&Value::Text("x".into())), 0);
    }
}
