use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageKind {
    Raw,
    E01,
    Vhd,
    Vhdx,
    Vmdk,
    Qcow2,
    Dmg,
    SparseBundle,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Partition {
    pub index: u32,
    pub first_lba: u64,
    pub last_lba: u64,
    pub size_bytes: u64,
    pub type_guid: String,
}

#[derive(Debug, Error)]
pub enum DiskImageError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("image too small to identify")]
    TooSmall,

    #[error("not a GPT disk: missing protective MBR or EFI PART header")]
    NotGpt,

    #[error("invalid GPT entry at index {index}")]
    InvalidEntry { index: usize },

    #[error("invalid MFT record at offset {offset}")]
    InvalidMft { offset: u64 },

    #[error("truncated image at offset {offset}")]
    Truncated { offset: u64 },

    #[error("invalid ext superblock or group descriptor")]
    InvalidExt,

    #[error("file not found: {path}")]
    NotFound { path: String },

    #[error("unknown filesystem")]
    UnknownFilesystem,

    #[error("unsupported: {detail}")]
    Unsupported { detail: String },
}

pub fn identify(path: &Path) -> Result<ImageKind, DiskImageError> {
    let mut file = File::open(path)?;
    let mut header = [0u8; 16];
    let read = file.read(&mut header)?;
    if read < 4 {
        return Err(DiskImageError::TooSmall);
    }

    Ok(match &header[..] {
        bytes if bytes.starts_with(b"conectix") => ImageKind::Vhd,
        bytes if bytes.starts_with(b"vhdxfile") => ImageKind::Vhdx,
        bytes if bytes.starts_with(b"KDM") => ImageKind::Vmdk,
        bytes if bytes.starts_with(b"QFI\xfb") => ImageKind::Qcow2,
        bytes if bytes.starts_with(b"koly") => ImageKind::Dmg,
        bytes if bytes.starts_with(b"Ex\x80\x00") => ImageKind::E01,
        _ => ImageKind::Raw,
    })
}

pub fn read_gpt_partitions(path: &Path) -> Result<Vec<Partition>, DiskImageError> {
    let mut file = File::open(path)?;

    // Protective MBR: first partition type 0xEE.
    let mut mbr = [0u8; 512];
    file.read_exact(&mut mbr)?;
    if mbr[446 + 4] != 0xee {
        return Err(DiskImageError::NotGpt);
    }

    file.seek(SeekFrom::Start(512))?;
    let mut header = [0u8; 92];
    file.read_exact(&mut header)?;
    if &header[..8] != b"EFI PART" {
        return Err(DiskImageError::NotGpt);
    }

    let header_lba = u64::from_le_bytes(header[24..32].try_into().unwrap());
    let _ = header_lba;
    let partition_lba = u64::from_le_bytes(header[72..80].try_into().unwrap());
    let partition_count = u32::from_le_bytes(header[80..84].try_into().unwrap());
    let entry_size = u32::from_le_bytes(header[84..88].try_into().unwrap());

    if entry_size < 128 || partition_count == 0 {
        return Err(DiskImageError::NotGpt);
    }

    let mut partitions = Vec::new();
    for index in 0..partition_count {
        let offset = partition_lba * 512 + index as u64 * entry_size as u64;
        file.seek(SeekFrom::Start(offset))?;
        let mut entry = vec![0u8; entry_size as usize];
        file.read_exact(&mut entry)?;

        let type_guid = &entry[0..16];
        if type_guid.iter().all(|byte| *byte == 0) {
            continue;
        }

        let first_lba = u64::from_le_bytes(entry[32..40].try_into().unwrap());
        let last_lba = u64::from_le_bytes(entry[40..48].try_into().unwrap());
        if first_lba == 0 && last_lba == 0 {
            continue;
        }

        partitions.push(Partition {
            index,
            first_lba,
            last_lba,
            size_bytes: (last_lba - first_lba + 1) * 512,
            type_guid: format_guid(type_guid),
        });
    }

    Ok(partitions)
}

fn format_guid(bytes: &[u8]) -> String {
    let d1 = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let d2 = u16::from_le_bytes(bytes[4..6].try_into().unwrap());
    let d3 = u16::from_le_bytes(bytes[6..8].try_into().unwrap());
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d1,
        d2,
        d3,
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

/// NTFS boot sector (first 512 bytes). `mft_record_size_bytes` is decoded
/// from the signed clusters-per-record field: negative values mean
/// 2^(-value) bytes, positive values mean value * cluster size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtfsBoot {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub mft_lcn: u64,
    pub mft_mirr_lcn: u64,
    pub mft_record_size_bytes: u64,
    pub index_record_size_bytes: u64,
    pub volume_serial: u64,
}

pub fn parse_ntfs_boot(bytes: &[u8]) -> Result<NtfsBoot, DiskImageError> {
    if bytes.len() < 512 {
        return Err(DiskImageError::TooSmall);
    }
    if &bytes[3..11] != b"NTFS    " {
        return Err(DiskImageError::NotGpt);
    }
    let bytes_per_sector = u16::from_le_bytes(bytes[11..13].try_into().unwrap());
    if bytes_per_sector == 0 || !bytes_per_sector.is_power_of_two() || bytes_per_sector < 512 {
        return Err(DiskImageError::NotGpt);
    }
    let sectors_per_cluster = bytes[13];
    if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
        return Err(DiskImageError::NotGpt);
    }
    let cluster_size = u64::from(bytes_per_sector) * u64::from(sectors_per_cluster);
    let mft_record_size_bytes = decode_record_size(bytes[64] as i8, cluster_size);
    let index_record_size_bytes = decode_record_size(bytes[68] as i8, cluster_size);
    Ok(NtfsBoot {
        bytes_per_sector,
        sectors_per_cluster,
        reserved_sectors: u16::from_le_bytes(bytes[14..16].try_into().unwrap()),
        mft_lcn: u64::from_le_bytes(bytes[48..56].try_into().unwrap()),
        mft_mirr_lcn: u64::from_le_bytes(bytes[56..64].try_into().unwrap()),
        mft_record_size_bytes,
        index_record_size_bytes,
        volume_serial: u64::from_le_bytes(bytes[72..80].try_into().unwrap()),
    })
}

fn decode_record_size(value: i8, cluster_size: u64) -> u64 {
    if value < 0 {
        // Negative values encode 2^(-value) bytes. Hostile input can set
        // this to -64..=-128, where `1u64 << shift` would panic (debug)
        // or wrap (release). Treat any shift >= 64 as invalid (0), which
        // walk_ntfs_mft rejects as a non-power-of-two / < 48 record size.
        let shift = -(value as i32);
        if shift >= 64 {
            0
        } else {
            1u64 << shift
        }
    } else {
        (value as u64) * cluster_size
    }
}

pub fn read_ntfs_boot(path: &Path) -> Result<NtfsBoot, DiskImageError> {
    let mut file = File::open(path)?;
    let mut buf = [0u8; 512];
    file.read_exact(&mut buf)?;
    parse_ntfs_boot(&buf)
}

/// One attribute inside an MFT record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MftAttribute {
    pub type_code: u32,
    pub name: String,
    pub resident: bool,
    pub value_len: u32,
}

/// An MFT record header plus its attribute table. Only the header and
/// attribute headers are parsed; attribute values are not interpreted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MftRecord {
    pub sequence: u16,
    pub link_count: u16,
    pub first_attr_offset: u16,
    pub attributes: Vec<MftAttribute>,
}

pub fn parse_mft_record(bytes: &[u8]) -> Result<MftRecord, DiskImageError> {
    if bytes.len() < 48 || &bytes[..4] != b"FILE" {
        return Err(DiskImageError::NotGpt);
    }
    let mut offset = u16::from_le_bytes(bytes[20..22].try_into().unwrap()) as usize;
    let mut attributes = Vec::new();
    while offset + 8 <= bytes.len() {
        let type_code = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        if type_code == 0xFFFF_FFFF {
            break;
        }
        if offset + 20 > bytes.len() {
            break;
        }
        let attr_len = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap());
        if attr_len < 16 || offset + attr_len as usize > bytes.len() {
            break;
        }
        let resident = bytes[offset + 8] == 0;
        let name_len = bytes[offset + 9] as usize;
        let name_offset = bytes[offset + 10] as usize;
        let mut name = String::new();
        if name_len > 0 && offset + name_offset + name_len * 2 <= bytes.len() {
            let mut units = Vec::with_capacity(name_len);
            for i in 0..name_len {
                let p = offset + name_offset + i * 2;
                units.push(u16::from_le_bytes(bytes[p..p + 2].try_into().unwrap()));
            }
            name = String::from_utf16_lossy(&units);
        }
        let value_len = if resident {
            u32::from_le_bytes(bytes[offset + 16..offset + 20].try_into().unwrap())
        } else {
            0
        };
        attributes.push(MftAttribute {
            type_code,
            name,
            resident,
            value_len,
        });
        offset += attr_len as usize;
    }
    Ok(MftRecord {
        sequence: u16::from_le_bytes(bytes[16..18].try_into().unwrap()),
        link_count: u16::from_le_bytes(bytes[18..20].try_into().unwrap()),
        first_attr_offset: u16::from_le_bytes(bytes[20..22].try_into().unwrap()),
        attributes,
    })
}

/// ext2/3/4 superblock (offset 1024, 1024 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtSuperblock {
    pub block_size: u32,
    pub blocks_count: u32,
    pub inodes_count: u32,
    pub state: u16,
    pub rev_level: u16,
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub feature_ro_compat: u32,
    pub inode_size: u16,
    pub inodes_per_group: u32,
    pub first_data_block: u32,
    pub blocks_per_group: u32,
    pub desc_size: u16,
}

pub fn parse_ext_superblock(bytes: &[u8]) -> Result<ExtSuperblock, DiskImageError> {
    if bytes.len() < 1024 + 1024 {
        return Err(DiskImageError::TooSmall);
    }
    let sb = &bytes[1024..];
    if u16::from_le_bytes(sb[56..58].try_into().unwrap()) != 0xEF53 {
        return Err(DiskImageError::NotGpt);
    }
    let log_block_size = u32::from_le_bytes(sb[24..28].try_into().unwrap());
    if log_block_size > 6 {
        return Err(DiskImageError::NotGpt);
    }
    Ok(ExtSuperblock {
        block_size: 1024 << log_block_size,
        blocks_count: u32::from_le_bytes(sb[4..8].try_into().unwrap()),
        inodes_count: u32::from_le_bytes(sb[0..4].try_into().unwrap()),
        state: u16::from_le_bytes(sb[58..60].try_into().unwrap()),
        rev_level: u16::from_le_bytes(sb[76..78].try_into().unwrap()),
        feature_compat: u32::from_le_bytes(sb[92..96].try_into().unwrap()),
        feature_incompat: u32::from_le_bytes(sb[96..100].try_into().unwrap()),
        feature_ro_compat: u32::from_le_bytes(sb[100..104].try_into().unwrap()),
        inode_size: u16::from_le_bytes(sb[88..90].try_into().unwrap()),
        inodes_per_group: u32::from_le_bytes(sb[40..44].try_into().unwrap()),
        first_data_block: u32::from_le_bytes(sb[20..24].try_into().unwrap()),
        blocks_per_group: u32::from_le_bytes(sb[32..36].try_into().unwrap()),
        desc_size: u16::from_le_bytes(sb[254..256].try_into().unwrap()),
    })
}

pub fn read_ext_superblock(path: &Path) -> Result<ExtSuperblock, DiskImageError> {
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; 2048];
    file.read_exact(&mut buf)?;
    parse_ext_superblock(&buf)
}

/// APFS container superblock (first 512 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApfsContainer {
    pub version: u32,
    pub compatible_version: u32,
    pub block_size: u32,
    pub block_count: u64,
    pub oxtree_block: u64,
    pub apfs_block: u64,
    pub checkpoint_descriptor_blocks: u64,
    pub checkpoint_index: u64,
    pub checkpoint_counter: u64,
    pub object_map_block: u64,
}

pub fn parse_apfs_container(bytes: &[u8]) -> Result<ApfsContainer, DiskImageError> {
    if bytes.len() < 512 {
        return Err(DiskImageError::TooSmall);
    }
    if u16::from_le_bytes(bytes[0..2].try_into().unwrap()) != 0x5041 {
        return Err(DiskImageError::NotGpt);
    }
    Ok(ApfsContainer {
        version: u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
        compatible_version: u32::from_le_bytes(bytes[8..12].try_into().unwrap()),
        block_size: u32::from_le_bytes(bytes[28..32].try_into().unwrap()),
        block_count: u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
        oxtree_block: u64::from_le_bytes(bytes[40..48].try_into().unwrap()),
        apfs_block: u64::from_le_bytes(bytes[48..56].try_into().unwrap()),
        checkpoint_descriptor_blocks: u64::from_le_bytes(bytes[56..64].try_into().unwrap()),
        checkpoint_index: u64::from_le_bytes(bytes[64..72].try_into().unwrap()),
        checkpoint_counter: u64::from_le_bytes(bytes[72..80].try_into().unwrap()),
        object_map_block: u64::from_le_bytes(bytes[80..88].try_into().unwrap()),
    })
}

pub fn read_apfs_container(path: &Path) -> Result<ApfsContainer, DiskImageError> {
    let mut file = File::open(path)?;
    let mut buf = [0u8; 512];
    file.read_exact(&mut buf)?;
    parse_apfs_container(&buf)
}

/// FAT boot sector (first 512 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FatBoot {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub num_fats: u8,
    pub root_entry_count: u16,
    pub total_sectors: u32,
    pub fat_size_sectors: u32,
    pub fat_type: String,
}

pub fn parse_fat_boot(bytes: &[u8]) -> Result<FatBoot, DiskImageError> {
    if bytes.len() < 512 {
        return Err(DiskImageError::TooSmall);
    }
    let bytes_per_sector = u16::from_le_bytes(bytes[11..13].try_into().unwrap());
    if bytes_per_sector == 0 || !bytes_per_sector.is_power_of_two() {
        return Err(DiskImageError::NotGpt);
    }
    let sectors_per_cluster = bytes[13];
    if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
        return Err(DiskImageError::NotGpt);
    }
    let fat_size16 = u16::from_le_bytes(bytes[22..24].try_into().unwrap());
    let fat_size32 = u32::from_le_bytes(bytes[36..40].try_into().unwrap());
    let fat_size_sectors = if fat_size32 > 0 {
        fat_size32
    } else {
        u32::from(fat_size16)
    };
    let total16 = u16::from_le_bytes(bytes[19..21].try_into().unwrap());
    let total32 = u32::from_le_bytes(bytes[32..36].try_into().unwrap());
    let total_sectors = if total32 > 0 {
        total32
    } else {
        u32::from(total16)
    };
    let root_entry_count = u16::from_le_bytes(bytes[17..19].try_into().unwrap());
    let fat_type = if fat_size32 > 0 {
        "FAT32"
    } else if root_entry_count > 0 {
        "FAT16"
    } else {
        "FAT12"
    };
    Ok(FatBoot {
        bytes_per_sector,
        sectors_per_cluster,
        reserved_sectors: u16::from_le_bytes(bytes[14..16].try_into().unwrap()),
        num_fats: bytes[16],
        root_entry_count,
        total_sectors,
        fat_size_sectors,
        fat_type: fat_type.to_string(),
    })
}

pub fn read_fat_boot(path: &Path) -> Result<FatBoot, DiskImageError> {
    let mut file = File::open(path)?;
    let mut buf = [0u8; 512];
    file.read_exact(&mut buf)?;
    parse_fat_boot(&buf)
}

// ---------------------------------------------------------------------------
// Filesystem walking (forensic-safe: no unsafe, checked arithmetic, no panics)
// ---------------------------------------------------------------------------

fn get_u8(bytes: &[u8], offset: usize) -> Option<u8> {
    bytes.get(offset).copied()
}

fn get_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let b = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes(b.try_into().ok()?))
}

fn get_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let b = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

fn get_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let b = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes(b.try_into().ok()?))
}

/// Convert an NTFS FILETIME (100 ns intervals since 1601-01-01) to Unix
/// seconds. Returns `None` for values before the Unix epoch.
pub fn filetime_to_unix_seconds(ft: u64) -> Option<i64> {
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    let diff = ft.checked_sub(EPOCH_DIFF_100NS)?;
    Some((diff / 10_000_000) as i64)
}

/// One MFT record decoded for forensic listing. Timestamps are raw NTFS
/// FILETIME values (100 ns since 1601-01-01); use
/// [`filetime_to_unix_seconds`] to convert. `None` when the record has no
/// resident `$FILE_NAME` attribute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MftEntry {
    pub record_index: u64,
    pub sequence: u16,
    pub link_count: u16,
    pub filename: Option<String>,
    pub parent_reference: u64,
    pub is_directory: bool,
    pub created: Option<u64>,
    pub modified: Option<u64>,
    pub accessed: Option<u64>,
    pub mft_changed: Option<u64>,
    pub resident_data_len: u32,
}

/// One allocated ext inode. Timestamps are ext seconds (Unix epoch) widened
/// to `u64`; `deleted` is `dtime` (0 means not deleted, reported as `None`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InodeEntry {
    pub inode: u32,
    pub is_directory: bool,
    pub size: u64,
    pub created: Option<u64>,
    pub modified: Option<u64>,
    pub accessed: Option<u64>,
    pub deleted: Option<u64>,
    pub mode: u16,
    pub links: u16,
    pub block_count: u64,
}

const MAX_MFT_RECORDS: u64 = 1_000_000;
const MAX_INODES: u32 = 1_000_000;

/// Parse a resident `$FILE_NAME` value. Returns
/// `(parent_reference, is_directory, created, modified, accessed,
/// mft_changed, filename)`.
fn parse_file_name_value(value: &[u8]) -> Option<(u64, bool, u64, u64, u64, u64, String)> {
    if value.len() < 66 {
        return None;
    }
    let parent = get_u64(value, 0)?;
    let created = get_u64(value, 8)?;
    let modified = get_u64(value, 16)?;
    let accessed = get_u64(value, 24)?;
    let mft_changed = get_u64(value, 32)?;
    let flags = get_u32(value, 56)?;
    let name_len = usize::from(get_u8(value, 64)?);
    let name_offset = usize::from(get_u8(value, 65)?);
    if name_len == 0 {
        return None;
    }
    let end = name_offset.checked_add(name_len.checked_mul(2)?)?;
    let name_bytes = value.get(name_offset..end)?;
    let mut units = Vec::with_capacity(name_len);
    for chunk in name_bytes.chunks_exact(2) {
        units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    Some((
        parent,
        flags & 0x1000_0000 != 0,
        created,
        modified,
        accessed,
        mft_changed,
        String::from_utf16_lossy(&units),
    ))
}

/// Walk the attributes of one MFT record, invoking `visit` for each
/// resident attribute with its value slice. Returns `false` if iteration
/// should stop early (malformed header).
fn walk_resident_attrs(record: &[u8], mut visit: impl FnMut(u32, &[u8])) {
    let Some(first) = get_u16(record, 20).map(u64::from) else {
        return;
    };
    let mut offset = first as usize;
    while offset + 16 <= record.len() {
        let Some(type_code) = get_u32(record, offset) else {
            break;
        };
        if type_code == 0xFFFF_FFFF {
            break;
        }
        let Some(attr_len) = get_u32(record, offset + 4) else {
            break;
        };
        if attr_len < 16 {
            break;
        }
        let attr_end = match offset.checked_add(attr_len as usize) {
            Some(e) if e <= record.len() => e,
            _ => break,
        };
        if get_u8(record, offset + 8) == Some(0) {
            // Resident: content offset u16 at +20, length u32 at +16.
            if let (Some(content_offset), Some(content_len)) =
                (get_u16(record, offset + 20), get_u32(record, offset + 16))
            {
                let start = offset.checked_add(content_offset as usize);
                let end = start.and_then(|s| s.checked_add(content_len as usize));
                if let (Some(start), Some(end)) = (start, end) {
                    if let Some(value) = record.get(start..end) {
                        visit(type_code, value);
                    }
                }
            }
        }
        offset = attr_end;
    }
}

fn mft_entry_from_record(record: &[u8], record_index: u64) -> Option<MftEntry> {
    let parsed = parse_mft_record(record).ok()?;
    let mut entry = MftEntry {
        record_index,
        sequence: parsed.sequence,
        link_count: parsed.link_count,
        filename: None,
        parent_reference: 0,
        is_directory: false,
        created: None,
        modified: None,
        accessed: None,
        mft_changed: None,
        resident_data_len: 0,
    };
    walk_resident_attrs(record, |type_code, value| match type_code {
        0x30 => {
            if let Some((parent, is_dir, created, modified, accessed, mft_changed, name)) =
                parse_file_name_value(value)
            {
                entry.filename = Some(name);
                entry.parent_reference = parent;
                entry.is_directory = is_dir;
                entry.created = Some(created);
                entry.modified = Some(modified);
                entry.accessed = Some(accessed);
                entry.mft_changed = Some(mft_changed);
            }
        }
        0x80 => {
            if entry.resident_data_len == 0 {
                entry.resident_data_len = value.len() as u32;
            }
        }
        _ => {}
    });
    Some(entry)
}

/// Walk the NTFS MFT starting at `boot.mft_lcn * cluster_size`, decoding
/// `$FILE_NAME` and resident `$DATA` lengths. Stops at the first record
/// whose magic is not `FILE` or that would run past the image, returning
/// entries collected so far (trailing garbage is tolerated). Returns an
/// error if the first record is missing/truncated or the record size is
/// invalid (not a power of two, `< 48`, or `> 65536`).
pub fn walk_ntfs_mft(image: &[u8], boot: &NtfsBoot) -> Result<Vec<MftEntry>, DiskImageError> {
    let record_size = boot.mft_record_size_bytes;
    if !(48..=65_536).contains(&record_size) || !record_size.is_power_of_two() {
        return Err(DiskImageError::InvalidMft { offset: 0 });
    }
    let cluster_size = u64::from(boot.bytes_per_sector)
        .checked_mul(u64::from(boot.sectors_per_cluster))
        .ok_or(DiskImageError::InvalidMft { offset: 0 })?;
    if cluster_size == 0 {
        return Err(DiskImageError::InvalidMft { offset: 0 });
    }
    let mft_start = boot
        .mft_lcn
        .checked_mul(cluster_size)
        .ok_or(DiskImageError::InvalidMft { offset: 0 })?;
    let mut entries = Vec::new();
    let mut offset = mft_start;
    let mut index: u64 = 0;
    while index < MAX_MFT_RECORDS {
        let Some(record) = image.get(
            offset as usize
                ..offset
                    .checked_add(record_size)
                    .ok_or(DiskImageError::Truncated { offset })?
                    .try_into()
                    .map_err(|_| DiskImageError::Truncated { offset })?,
        ) else {
            if entries.is_empty() {
                return Err(DiskImageError::Truncated { offset });
            }
            break;
        };
        if record.len() < 48 || &record[..4] != b"FILE" {
            if entries.is_empty() {
                return Err(DiskImageError::InvalidMft { offset });
            }
            break;
        }
        if let Some(entry) = mft_entry_from_record(record, index) {
            entries.push(entry);
        }
        offset = offset
            .checked_add(record_size)
            .ok_or(DiskImageError::InvalidMft { offset })?;
        index += 1;
    }
    Ok(entries)
}

/// Locate the first group's inode table LBA from the group descriptors.
fn inode_table_lba(image: &[u8], sb: &ExtSuperblock) -> Result<u64, DiskImageError> {
    let block_size = u64::from(sb.block_size);
    if block_size == 0 || !block_size.is_power_of_two() {
        return Err(DiskImageError::InvalidExt);
    }
    let desc_block: u64 = if sb.block_size == 1024 { 2 } else { 1 };
    let desc_offset = desc_block
        .checked_mul(block_size)
        .ok_or(DiskImageError::InvalidExt)?;
    let desc = image
        .get(
            desc_offset as usize
                ..desc_offset
                    .checked_add(64)
                    .ok_or(DiskImageError::Truncated {
                        offset: desc_offset,
                    })?
                    .try_into()
                    .map_err(|_| DiskImageError::Truncated {
                        offset: desc_offset,
                    })?,
        )
        .ok_or(DiskImageError::Truncated {
            offset: desc_offset,
        })?;
    let lo = get_u32(desc, 8).ok_or(DiskImageError::InvalidExt)?;
    let hi = if sb.desc_size >= 64 {
        get_u32(desc, 40).ok_or(DiskImageError::InvalidExt)?
    } else {
        0
    };
    Ok(u64::from(lo) | (u64::from(hi) << 32))
}

fn inode_size(sb: &ExtSuperblock) -> u64 {
    if sb.inode_size > 0 {
        u64::from(sb.inode_size)
    } else {
        128
    }
}

/// Walk all inodes `1..=sb.inodes_count` (capped at 1_000_000), returning
/// only allocated (non-zero mode) inodes. Returns `Err(Truncated)` if the
/// image ends before an inode's bytes.
pub fn walk_ext_inodes(
    image: &[u8],
    sb: &ExtSuperblock,
) -> Result<Vec<InodeEntry>, DiskImageError> {
    let block_size = u64::from(sb.block_size);
    if block_size == 0 || !block_size.is_power_of_two() {
        return Err(DiskImageError::InvalidExt);
    }
    let table_lba = inode_table_lba(image, sb)?;
    let table_offset = table_lba
        .checked_mul(block_size)
        .ok_or(DiskImageError::InvalidExt)?;
    let size = inode_size(sb);
    if size < 32 {
        return Err(DiskImageError::InvalidExt);
    }
    let count = sb.inodes_count.min(MAX_INODES);
    let mut entries = Vec::new();
    for inode in 1..=count {
        let offset = table_offset
            .checked_add((u64::from(inode) - 1).checked_mul(size).ok_or(
                DiskImageError::Truncated {
                    offset: table_offset,
                },
            )?)
            .ok_or(DiskImageError::Truncated {
                offset: table_offset,
            })?;
        let raw = image
            .get(
                offset as usize
                    ..offset
                        .checked_add(size)
                        .ok_or(DiskImageError::Truncated { offset })?
                        .try_into()
                        .map_err(|_| DiskImageError::Truncated { offset })?,
            )
            .ok_or(DiskImageError::Truncated { offset })?;
        let Some(mode) = get_u16(raw, 0) else {
            continue;
        };
        if mode == 0 {
            continue;
        }
        let size_lo = get_u32(raw, 4).unwrap_or(0);
        let size_hi = if size > 128 {
            get_u32(raw, 108).unwrap_or(0)
        } else {
            0
        };
        let file_size = u64::from(size_lo) | (u64::from(size_hi) << 32);
        entries.push(InodeEntry {
            inode,
            is_directory: mode & 0xF000 == 0x4000,
            size: file_size,
            created: get_u32(raw, 12).map(u64::from),
            modified: get_u32(raw, 16).map(u64::from),
            accessed: get_u32(raw, 8).map(u64::from),
            deleted: get_u32(raw, 20).filter(|&v| v != 0).map(u64::from),
            mode,
            links: get_u16(raw, 26).unwrap_or(0),
            block_count: u64::from(get_u32(raw, 28).unwrap_or(0)),
        });
    }
    Ok(entries)
}

fn read_inode_raw<'a>(image: &'a [u8], sb: &ExtSuperblock, inode: u32) -> Option<&'a [u8]> {
    let table_lba = inode_table_lba(image, sb).ok()?;
    let offset = table_lba
        .checked_mul(u64::from(sb.block_size))?
        .checked_add((u64::from(inode) - 1).checked_mul(inode_size(sb))?)?;
    image.get(offset as usize..offset.checked_add(inode_size(sb))? as usize)
}

fn read_block<'a>(image: &'a [u8], sb: &ExtSuperblock, block: u32) -> Option<&'a [u8]> {
    let offset = u64::from(block).checked_mul(u64::from(sb.block_size))?;
    image.get(offset as usize..offset.checked_add(u64::from(sb.block_size))? as usize)
}

/// Read a file's data via direct + single-indirect block pointers.
/// Double/triple-indirect files are unsupported.
fn read_ext_file(
    image: &[u8],
    sb: &ExtSuperblock,
    raw: &[u8],
    size: u64,
) -> Result<Vec<u8>, DiskImageError> {
    let block_size = u64::from(sb.block_size);
    let mut out = Vec::new();
    let mut remaining = size;
    let take_block = |block: u32,
                      out: &mut Vec<u8>,
                      remaining: &mut u64|
     -> Result<(), DiskImageError> {
        if *remaining == 0 {
            return Ok(());
        }
        let take = (*remaining).min(block_size);
        if block == 0 {
            out.resize(out.len() + take as usize, 0);
        } else {
            let data = read_block(image, sb, block).ok_or(DiskImageError::Truncated {
                offset: u64::from(block) * block_size,
            })?;
            out.extend_from_slice(data.get(..take as usize).ok_or(DiskImageError::Truncated {
                offset: u64::from(block) * block_size,
            })?);
        }
        *remaining -= take;
        Ok(())
    };
    for i in 0..12 {
        if remaining == 0 {
            break;
        }
        if let Some(block) = get_u32(raw, 40 + i * 4) {
            take_block(block, &mut out, &mut remaining)?;
        }
    }
    if remaining > 0 {
        let Some(indirect) = get_u32(raw, 52) else {
            return Err(DiskImageError::Unsupported {
                detail: "ext file needs indirect block but inode has none".into(),
            });
        };
        if indirect == 0 {
            return Err(DiskImageError::Unsupported {
                detail: "ext file needs indirect block".into(),
            });
        }
        let table = read_block(image, sb, indirect).ok_or(DiskImageError::Truncated {
            offset: u64::from(indirect) * block_size,
        })?;
        let per_block = (block_size / 4) as usize;
        for i in 0..per_block {
            if remaining == 0 {
                break;
            }
            if let Some(block) = get_u32(table, i * 4) {
                take_block(block, &mut out, &mut remaining)?;
            }
        }
    }
    if remaining > 0 {
        return Err(DiskImageError::Unsupported {
            detail: "ext double/triple-indirect blocks not supported".into(),
        });
    }
    Ok(out)
}

fn read_ext_dir(
    image: &[u8],
    sb: &ExtSuperblock,
    raw: &[u8],
    size: u64,
) -> Result<Vec<(u32, String)>, DiskImageError> {
    let block_size = u64::from(sb.block_size);
    let mut entries = Vec::new();
    let mut remaining = size;
    let parse_block = |block: u32,
                       entries: &mut Vec<(u32, String)>,
                       remaining: &mut u64|
     -> Result<(), DiskImageError> {
        if *remaining == 0 {
            return Ok(());
        }
        let take = (*remaining).min(block_size);
        let data = if block == 0 {
            vec![0u8; take as usize]
        } else {
            let b = read_block(image, sb, block).ok_or(DiskImageError::Truncated {
                offset: u64::from(block) * block_size,
            })?;
            b.get(..take as usize)
                .ok_or(DiskImageError::Truncated {
                    offset: u64::from(block) * block_size,
                })?
                .to_vec()
        };
        let mut offset = 0usize;
        while offset + 8 <= data.len() {
            let Some(inode) = get_u32(&data, offset) else {
                break;
            };
            let Some(rec_len) = get_u16(&data, offset + 4) else {
                break;
            };
            if rec_len < 8
                || offset
                    .checked_add(rec_len as usize)
                    .is_none_or(|e| e > data.len())
            {
                break;
            }
            let name_len = usize::from(get_u8(&data, offset + 6).unwrap_or(0));
            if inode != 0 && name_len > 0 {
                if let Some(name_bytes) = data.get(offset + 8..offset + 8 + name_len) {
                    entries.push((inode, String::from_utf8_lossy(name_bytes).into_owned()));
                }
            }
            offset += rec_len as usize;
        }
        *remaining -= take;
        Ok(())
    };
    for i in 0..12 {
        if remaining == 0 {
            break;
        }
        if let Some(block) = get_u32(raw, 40 + i * 4) {
            parse_block(block, &mut entries, &mut remaining)?;
        }
    }
    if remaining > 0 {
        if let Some(indirect) = get_u32(raw, 52) {
            if indirect != 0 {
                let table = read_block(image, sb, indirect).ok_or(DiskImageError::Truncated {
                    offset: u64::from(indirect) * block_size,
                })?;
                for i in 0..(block_size / 4) as usize {
                    if remaining == 0 {
                        break;
                    }
                    if let Some(block) = get_u32(table, i * 4) {
                        parse_block(block, &mut entries, &mut remaining)?;
                    }
                }
            }
        }
    }
    Ok(entries)
}

/// Extract a file's resident data by path. Detects NTFS first, then ext.
/// NTFS: matches the last path component case-insensitively against MFT
/// `$FILE_NAME` values and returns the first resident `$DATA` value
/// (non-resident `$DATA` is unsupported). ext: resolves each component
/// through directory entries starting at inode 2, then reads direct /
/// single-indirect blocks (double/triple-indirect unsupported).
pub fn extract_file(image: &[u8], path: &str) -> Result<Vec<u8>, DiskImageError> {
    if let Ok(boot) = parse_ntfs_boot(image) {
        let entries = walk_ntfs_mft(image, &boot)?;
        let last = path
            .split(['/', '\\'])
            .rfind(|s| !s.is_empty() && *s != ".")
            .ok_or_else(|| DiskImageError::NotFound {
                path: path.to_string(),
            })?;
        let entry = entries
            .iter()
            .find(|e| {
                e.filename
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(last))
            })
            .ok_or_else(|| DiskImageError::NotFound {
                path: path.to_string(),
            })?;
        let cluster_size = u64::from(boot.bytes_per_sector) * u64::from(boot.sectors_per_cluster);
        let offset = boot
            .mft_lcn
            .checked_mul(cluster_size)
            .and_then(|s| {
                s.checked_add(entry.record_index.checked_mul(boot.mft_record_size_bytes)?)
            })
            .ok_or(DiskImageError::Truncated { offset: 0 })?;
        let record = image
            .get(
                offset as usize
                    ..offset
                        .checked_add(boot.mft_record_size_bytes)
                        .ok_or(DiskImageError::Truncated { offset })?
                        .try_into()
                        .map_err(|_| DiskImageError::Truncated { offset })?,
            )
            .ok_or(DiskImageError::Truncated { offset })?;
        let mut found: Option<Vec<u8>> = None;
        walk_resident_attrs(record, |type_code, value| {
            if type_code == 0x80 && found.is_none() {
                found = Some(value.to_vec());
            }
        });
        return found.ok_or_else(|| DiskImageError::Unsupported {
            detail: "NTFS $DATA is non-resident".into(),
        });
    }
    if let Ok(sb) = parse_ext_superblock(image) {
        let components: Vec<&str> = path
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if components.is_empty() {
            return Err(DiskImageError::NotFound {
                path: path.to_string(),
            });
        }
        let mut current: u32 = 2;
        for component in &components {
            let raw = read_inode_raw(image, &sb, current)
                .ok_or(DiskImageError::Truncated { offset: 0 })?;
            let size = get_u32(raw, 4).map(u64::from).unwrap_or(0);
            let dirents = read_ext_dir(image, &sb, raw, size)?;
            let next = dirents
                .into_iter()
                .find(|(_, name)| name == component)
                .map(|(inode, _)| inode)
                .ok_or_else(|| DiskImageError::NotFound {
                    path: path.to_string(),
                })?;
            current = next;
        }
        let raw =
            read_inode_raw(image, &sb, current).ok_or(DiskImageError::Truncated { offset: 0 })?;
        let size = get_u32(raw, 4).map(u64::from).unwrap_or(0);
        return read_ext_file(image, &sb, raw, size);
    }
    Err(DiskImageError::UnknownFilesystem)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_qcow2_magic() {
        let dir = std::env::temp_dir().join(format!("agentdfir-disk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("image.qcow2");
        std::fs::write(&path, b"QFI\xfb\x00\x00\x00\x03").unwrap();
        assert_eq!(identify(&path).unwrap(), ImageKind::Qcow2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn identifies_vhdx_magic() {
        let dir = std::env::temp_dir().join(format!("agentdfir-disk-vhdx-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("image.vhdx");
        std::fs::write(&path, b"vhdxfile\x00\x00\x00\x00").unwrap();
        assert_eq!(identify(&path).unwrap(), ImageKind::Vhdx);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_ntfs_boot_sector() {
        let mut buf = vec![0u8; 512];
        buf[3..11].copy_from_slice(b"NTFS    ");
        buf[11..13].copy_from_slice(&512u16.to_le_bytes());
        buf[13] = 8;
        buf[48..56].copy_from_slice(&0x100u64.to_le_bytes());
        buf[56..64].copy_from_slice(&0x200u64.to_le_bytes());
        buf[64] = 0xF6; // -10 -> 1024-byte MFT records
        buf[68] = 0xF6;
        buf[72..80].copy_from_slice(&0xDEADBEEFCAFEBABEu64.to_le_bytes());
        let boot = parse_ntfs_boot(&buf).unwrap();
        assert_eq!(boot.bytes_per_sector, 512);
        assert_eq!(boot.sectors_per_cluster, 8);
        assert_eq!(boot.mft_lcn, 0x100);
        assert_eq!(boot.mft_record_size_bytes, 1024);
        assert_eq!(boot.volume_serial, 0xDEADBEEFCAFEBABE);
    }

    #[test]
    fn parses_mft_record_attributes() {
        let mut buf = vec![0u8; 1024];
        buf[..4].copy_from_slice(b"FILE");
        buf[16..18].copy_from_slice(&7u16.to_le_bytes());
        buf[18..20].copy_from_slice(&1u16.to_le_bytes());
        buf[20..22].copy_from_slice(&48u16.to_le_bytes());
        // One resident attribute: type 0x30, length 64, resident, name len 0.
        buf[48..52].copy_from_slice(&0x30u32.to_le_bytes());
        buf[52..56].copy_from_slice(&64u32.to_le_bytes());
        buf[56] = 0; // resident
        buf[64..68].copy_from_slice(&8u32.to_le_bytes());
        let record = parse_mft_record(&buf).unwrap();
        assert_eq!(record.sequence, 7);
        assert_eq!(record.attributes.len(), 1);
        assert_eq!(record.attributes[0].type_code, 0x30);
        assert!(record.attributes[0].resident);
    }

    #[test]
    fn mft_record_truncated_resident_header_does_not_panic() {
        // Fuzz-found: a resident attribute whose header ends between
        // offset+16 and offset+20 made `bytes[offset + 16..offset + 20]`
        // panic ("range end index 82 out of range for slice of length 80").
        // The guard must require 20 bytes, not 16.
        let mut buf = vec![0u8; 80];
        buf[..4].copy_from_slice(b"FILE");
        buf[20..22].copy_from_slice(&64u16.to_le_bytes()); // first attr at 64
        buf[64..68].copy_from_slice(&0x30u32.to_le_bytes()); // type
        buf[68..72].copy_from_slice(&16u32.to_le_bytes()); // attr_len 16
        buf[72] = 0; // resident
                     // Only 8 bytes remain (72..80); offset+16 = 80 <= len, but
                     // offset+20 = 84 > len. Must return Ok with no attributes, not panic.
        let record = parse_mft_record(&buf).unwrap();
        assert!(record.attributes.is_empty());
    }

    #[test]
    fn parses_ext_superblock() {
        let mut buf = vec![0u8; 2048];
        buf[1024 + 56..1024 + 58].copy_from_slice(&0xEF53u16.to_le_bytes());
        buf[1024 + 24..1024 + 28].copy_from_slice(&1u32.to_le_bytes()); // 2 KiB blocks
        buf[1024 + 4..1024 + 8].copy_from_slice(&1000u32.to_le_bytes());
        buf[1024..1024 + 4].copy_from_slice(&200u32.to_le_bytes());
        let sb = parse_ext_superblock(&buf).unwrap();
        assert_eq!(sb.block_size, 2048);
        assert_eq!(sb.blocks_count, 1000);
        assert_eq!(sb.inodes_count, 200);
    }

    #[test]
    fn parses_apfs_container() {
        let mut buf = vec![0u8; 512];
        buf[0..2].copy_from_slice(&0x5041u16.to_le_bytes());
        buf[4..8].copy_from_slice(&1u32.to_le_bytes());
        buf[28..32].copy_from_slice(&4096u32.to_le_bytes());
        buf[32..40].copy_from_slice(&12345u64.to_le_bytes());
        let container = parse_apfs_container(&buf).unwrap();
        assert_eq!(container.version, 1);
        assert_eq!(container.block_size, 4096);
        assert_eq!(container.block_count, 12345);
    }

    #[test]
    fn parses_fat32_boot_sector() {
        let mut buf = vec![0u8; 512];
        buf[11..13].copy_from_slice(&512u16.to_le_bytes());
        buf[13] = 8;
        buf[14..16].copy_from_slice(&32u16.to_le_bytes());
        buf[16] = 1;
        buf[32..36].copy_from_slice(&100000u32.to_le_bytes());
        buf[36..40].copy_from_slice(&256u32.to_le_bytes());
        let fat = parse_fat_boot(&buf).unwrap();
        assert_eq!(fat.fat_type, "FAT32");
        assert_eq!(fat.fat_size_sectors, 256);
        assert_eq!(fat.total_sectors, 100000);
    }

    fn build_ntfs_image() -> Vec<u8> {
        // Boot: 512-byte sectors, 1 sector/cluster, MFT at LCN 1 (offset 512).
        let mut image = vec![0u8; 512 + 1024];
        image[3..11].copy_from_slice(b"NTFS    ");
        image[11..13].copy_from_slice(&512u16.to_le_bytes());
        image[13] = 1;
        image[48..56].copy_from_slice(&1u64.to_le_bytes());
        image[64] = 0xF6; // 1024-byte records
        image[68] = 0xF6;
        let r = 512; // record offset
        image[r..r + 4].copy_from_slice(b"FILE");
        image[r + 16..r + 18].copy_from_slice(&5u16.to_le_bytes());
        image[r + 18..r + 20].copy_from_slice(&1u16.to_le_bytes());
        image[r + 20..r + 22].copy_from_slice(&48u16.to_le_bytes());
        // $FILE_NAME at r+48: header 24 + value 76 = 100.
        let a = r + 48;
        image[a..a + 4].copy_from_slice(&0x30u32.to_le_bytes());
        image[a + 4..a + 8].copy_from_slice(&100u32.to_le_bytes());
        image[a + 8] = 0; // resident
        image[a + 16..a + 20].copy_from_slice(&76u32.to_le_bytes());
        image[a + 20..a + 22].copy_from_slice(&24u16.to_le_bytes());
        let v = a + 24;
        image[v..v + 8].copy_from_slice(&5u64.to_le_bytes()); // parent
        image[v + 8..v + 16].copy_from_slice(&116_444_736_000_000_000u64.to_le_bytes());
        image[v + 16..v + 24].copy_from_slice(&116_444_736_010_000_000u64.to_le_bytes());
        image[v + 24..v + 32].copy_from_slice(&116_444_736_020_000_000u64.to_le_bytes());
        image[v + 32..v + 40].copy_from_slice(&116_444_736_030_000_000u64.to_le_bytes());
        image[v + 64] = 5; // name length
        image[v + 65] = 66; // name offset
        for (i, unit) in "hello".encode_utf16().enumerate() {
            image[v + 66 + i * 2..v + 68 + i * 2].copy_from_slice(&unit.to_le_bytes());
        }
        // $DATA at r+148: header 24 + "hello" (5) padded to 32.
        let d = r + 148;
        image[d..d + 4].copy_from_slice(&0x80u32.to_le_bytes());
        image[d + 4..d + 8].copy_from_slice(&32u32.to_le_bytes());
        image[d + 8] = 0;
        image[d + 16..d + 20].copy_from_slice(&5u32.to_le_bytes());
        image[d + 20..d + 22].copy_from_slice(&24u16.to_le_bytes());
        image[d + 24..d + 29].copy_from_slice(b"hello");
        // End marker.
        let e = r + 180;
        image[e..e + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        image
    }

    #[test]
    fn walks_ntfs_mft_and_extracts_resident_file() {
        let image = build_ntfs_image();
        let boot = parse_ntfs_boot(&image).unwrap();
        let entries = walk_ntfs_mft(&image, &boot).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].filename.as_deref(), Some("hello"));
        assert_eq!(entries[0].parent_reference, 5);
        assert_eq!(entries[0].created, Some(116_444_736_000_000_000));
        assert_eq!(entries[0].modified, Some(116_444_736_010_000_000));
        assert!(!entries[0].is_directory);
        assert_eq!(entries[0].resident_data_len, 5);
        assert_eq!(extract_file(&image, "hello").unwrap(), b"hello");
        assert_eq!(extract_file(&image, "/HELLO").unwrap(), b"hello");
    }

    fn build_ext_image() -> Vec<u8> {
        // 1024-byte blocks: superblock block 1, descriptors block 2,
        // inode table block 4, root dir block 5, file block 6.
        let mut image = vec![0u8; 7 * 1024];
        let sb = 1024;
        image[sb..sb + 4].copy_from_slice(&20u32.to_le_bytes()); // inodes_count
        image[sb + 4..sb + 8].copy_from_slice(&100u32.to_le_bytes()); // blocks_count
        image[sb + 20..sb + 24].copy_from_slice(&1u32.to_le_bytes()); // first_data_block
        image[sb + 24..sb + 28].copy_from_slice(&0u32.to_le_bytes()); // log_block_size
        image[sb + 32..sb + 36].copy_from_slice(&8u32.to_le_bytes()); // blocks_per_group
        image[sb + 40..sb + 44].copy_from_slice(&20u32.to_le_bytes()); // inodes_per_group
        image[sb + 56..sb + 58].copy_from_slice(&0xEF53u16.to_le_bytes());
        image[sb + 88..sb + 90].copy_from_slice(&128u16.to_le_bytes()); // inode_size
        image[sb + 254..sb + 256].copy_from_slice(&0u16.to_le_bytes()); // desc_size
                                                                        // Group descriptor at block 2.
        image[2048 + 8..2048 + 12].copy_from_slice(&4u32.to_le_bytes()); // inode_table_lo
                                                                         // Inode 2 (root dir) at table offset + 128.
        let ino2 = 4 * 1024 + 128;
        image[ino2..ino2 + 2].copy_from_slice(&0x41EDu16.to_le_bytes());
        image[ino2 + 4..ino2 + 8].copy_from_slice(&1024u32.to_le_bytes()); // size
        image[ino2 + 8..ino2 + 12].copy_from_slice(&1_700_000_000u32.to_le_bytes());
        image[ino2 + 12..ino2 + 16].copy_from_slice(&1_700_000_001u32.to_le_bytes());
        image[ino2 + 16..ino2 + 20].copy_from_slice(&1_700_000_002u32.to_le_bytes());
        image[ino2 + 26..ino2 + 28].copy_from_slice(&2u16.to_le_bytes());
        image[ino2 + 28..ino2 + 32].copy_from_slice(&2u32.to_le_bytes());
        image[ino2 + 40..ino2 + 44].copy_from_slice(&5u32.to_le_bytes()); // direct block 0
                                                                          // Inode 12 (regular file) at table offset + 11*128.
        let ino12 = 4 * 1024 + 11 * 128;
        image[ino12..ino12 + 2].copy_from_slice(&0x81A4u16.to_le_bytes());
        image[ino12 + 4..ino12 + 8].copy_from_slice(&8u32.to_le_bytes());
        image[ino12 + 26..ino12 + 28].copy_from_slice(&1u16.to_le_bytes());
        image[ino12 + 40..ino12 + 44].copy_from_slice(&6u32.to_le_bytes());
        // Root directory block 5.
        let dir = 5 * 1024;
        image[dir..dir + 4].copy_from_slice(&2u32.to_le_bytes());
        image[dir + 4..dir + 6].copy_from_slice(&12u16.to_le_bytes());
        image[dir + 6] = 1;
        image[dir + 7] = 2;
        image[dir + 8] = b'.';
        image[dir + 12..dir + 16].copy_from_slice(&2u32.to_le_bytes());
        image[dir + 16..dir + 18].copy_from_slice(&12u16.to_le_bytes());
        image[dir + 18] = 2;
        image[dir + 19] = 2;
        image[dir + 20..dir + 22].copy_from_slice(b"..");
        image[dir + 24..dir + 28].copy_from_slice(&12u32.to_le_bytes());
        image[dir + 28..dir + 30].copy_from_slice(&1000u16.to_le_bytes());
        image[dir + 30] = 4;
        image[dir + 31] = 1;
        image[dir + 32..dir + 36].copy_from_slice(b"file");
        // File data block 6.
        image[6 * 1024..6 * 1024 + 8].copy_from_slice(b"ext-data");
        image
    }

    #[test]
    fn walks_ext_inodes_and_extracts_file() {
        let image = build_ext_image();
        let sb = parse_ext_superblock(&image).unwrap();
        assert_eq!(sb.inode_size, 128);
        assert_eq!(sb.inodes_per_group, 20);
        assert_eq!(sb.first_data_block, 1);
        assert_eq!(sb.blocks_per_group, 8);
        let entries = walk_ext_inodes(&image, &sb).unwrap();
        assert!(entries.iter().any(|e| e.inode == 2 && e.is_directory));
        let file = entries.iter().find(|e| e.inode == 12).unwrap();
        assert_eq!(file.size, 8);
        assert!(!file.is_directory);
        assert_eq!(extract_file(&image, "/file").unwrap(), b"ext-data");
        assert!(extract_file(&image, "/missing").is_err());
    }

    #[test]
    fn hostile_inputs_return_errors_not_panics() {
        assert!(walk_ntfs_mft(
            &[],
            &NtfsBoot {
                bytes_per_sector: 512,
                sectors_per_cluster: 1,
                reserved_sectors: 0,
                mft_lcn: 1,
                mft_mirr_lcn: 0,
                mft_record_size_bytes: 1024,
                index_record_size_bytes: 1024,
                volume_serial: 0,
            }
        )
        .is_err());
        // Zero record size.
        let mut buf = vec![0u8; 512];
        buf[3..11].copy_from_slice(b"NTFS    ");
        buf[11..13].copy_from_slice(&512u16.to_le_bytes());
        buf[13] = 1;
        buf[48..56].copy_from_slice(&1u64.to_le_bytes());
        buf[64] = 0; // 0 * cluster = 0
        let boot = parse_ntfs_boot(&buf).unwrap();
        assert_eq!(boot.mft_record_size_bytes, 0);
        assert!(walk_ntfs_mft(&buf, &boot).is_err());
        // Truncated: boot only, no MFT bytes.
        let mut buf2 = vec![0u8; 512];
        buf2[3..11].copy_from_slice(b"NTFS    ");
        buf2[11..13].copy_from_slice(&512u16.to_le_bytes());
        buf2[13] = 1;
        buf2[48..56].copy_from_slice(&1u64.to_le_bytes());
        buf2[64] = 0xF6;
        let boot2 = parse_ntfs_boot(&buf2).unwrap();
        assert!(walk_ntfs_mft(&buf2, &boot2).is_err());
        // Bad magic.
        assert!(parse_ntfs_boot(&vec![0u8; 512]).is_err());
        assert!(parse_ext_superblock(&[0u8; 100]).is_err());
        assert!(extract_file(&vec![0u8; 2048], "/x").is_err());
        // Trailing garbage after a valid record is tolerated.
        let mut image = build_ntfs_image();
        image.extend_from_slice(&[0xAA; 1024]);
        let boot = parse_ntfs_boot(&image).unwrap();
        assert_eq!(walk_ntfs_mft(&image, &boot).unwrap().len(), 1);
    }

    #[test]
    fn adversarial_shift_overflow_boot_sector_does_not_panic() {
        // Hostile NTFS boot sector: bytes[64] = 0x80 (-128) and
        // bytes[68] = 0x80 (-128). Before the fix, `1u64 << 128` panicked
        // (debug) / wrapped (release). Now decode_record_size returns 0
        // for any shift >= 64, and walk_ntfs_mft rejects 0 as invalid.
        let mut buf = vec![0u8; 512];
        buf[3..11].copy_from_slice(b"NTFS    ");
        buf[11..13].copy_from_slice(&512u16.to_le_bytes());
        buf[13] = 1; // 1 sector/cluster -> cluster_size = 512
        buf[48..56].copy_from_slice(&1u64.to_le_bytes()); // mft_lcn
        buf[64] = 0x80; // -128 -> shift 128
        buf[68] = 0x80; // -128 -> shift 128
        let boot = parse_ntfs_boot(&buf).unwrap();
        assert_eq!(boot.mft_record_size_bytes, 0);
        assert_eq!(boot.index_record_size_bytes, 0);
        assert!(walk_ntfs_mft(&buf, &boot).is_err());
        // Boundary: -64 (shift 64) also yields 0; -63 yields 2^63.
        assert_eq!(decode_record_size(-64, 512), 0);
        assert_eq!(decode_record_size(-63, 512), 1u64 << 63);
    }

    #[test]
    fn adversarial_truncated_resident_header_returns_empty_not_panic() {
        // Hostile MFT record: 80 bytes, first attribute at offset 64,
        // resident header present only through offset+16 (80 <= len)
        // but offset+20 (84) > len. The value_len read at +16..+20
        // must not be attempted; parse returns Ok with no attributes.
        let mut buf = vec![0u8; 80];
        buf[..4].copy_from_slice(b"FILE");
        buf[20..22].copy_from_slice(&64u16.to_le_bytes());
        buf[64..68].copy_from_slice(&0x30u32.to_le_bytes()); // type
        buf[68..72].copy_from_slice(&16u32.to_le_bytes()); // attr_len
        buf[72] = 0; // resident
        let record = parse_mft_record(&buf).unwrap();
        assert!(record.attributes.is_empty());
        assert_eq!(record.first_attr_offset, 64);
    }

    #[test]
    fn decode_record_size_extreme_negative_values_do_not_panic() {
        // Fuzz-found: bytes[64] = 0x80 (-128) made `1u64 << 128` panic.
        for v in [-128i8, -65, -64, -63, -10, -1, 0, 1, 127] {
            let _ = decode_record_size(v, 4096);
        }
        assert_eq!(decode_record_size(-128, 4096), 0);
        assert_eq!(decode_record_size(-64, 4096), 0);
        assert_eq!(decode_record_size(-10, 4096), 1024);
        assert_eq!(decode_record_size(-1, 4096), 2);
    }

    #[test]
    fn filetime_conversion() {
        assert_eq!(filetime_to_unix_seconds(116_444_736_000_000_000), Some(0));
        assert_eq!(filetime_to_unix_seconds(116_444_736_010_000_000), Some(1));
        assert_eq!(filetime_to_unix_seconds(0), None);
    }
}
