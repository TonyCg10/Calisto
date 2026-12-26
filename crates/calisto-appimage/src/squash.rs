//! Bounds of a squashfs payload, checked before backhand builds anything and before a byte is written: superblock,
//! metadata blocks and the directory listing (spec 5.2).

use std::collections::HashSet;
use std::fs::File;
use std::io::BufReader;
use std::os::unix::fs::FileExt;

use backhand::compression::{CompressionAction, Compressor, DefaultCompressor};
use backhand::v4::inode::{Inode, InodeInner};
use backhand::v4::squashfs::Squashfs;
use backhand::{FilesystemReader, SquashfsFileReader};

use crate::{MAX_DEPTH, MAX_INODES, MAX_NAME, MAX_TREE, ReadError, too_large, unsupported};

const METADATA: usize = 8 << 10;
/// Per table: 128 MiB of inodes or of directory entries, far over what 200 000 of them need.
const MAX_BLOCKS: u64 = 16 << 10;
/// backhand keeps every fragment block it decompresses until the end. Under the reader's 1 GiB memory
/// cap, so a big fragment table is `too_large`, not a killed reader.
const MAX_FRAGMENTS: u64 = 768 << 20;
/// Sum of the path lengths of the listing, which lives in memory.
const MAX_PATHS: usize = 64 << 20;
const NOT_SET: u64 = u64::MAX;
const EXPORTABLE: u16 = 0x80;

pub(crate) struct Entry {
    /// Path components under the root; each is a plain name.
    pub path: Vec<Box<[u8]>>,
    pub item: Item,
}

pub(crate) enum Item {
    Dir,
    File {
        data: SquashfsFileReader,
        len: u64,
        executable: bool,
    },
    Link(Vec<u8>),
    /// Device node, fifo or socket.
    Special,
}

/// The payload at `offset`, its entries parents first, all within bounds.
pub(crate) fn open(
    file: &File,
    offset: u64,
) -> Result<(FilesystemReader<'static>, Vec<Entry>), ReadError> {
    preflight(file, offset)?;
    let own = file
        .try_clone()
        .map_err(|e| ReadError::Io(format!("reading the image: {e}")))?;
    let squashfs =
        Squashfs::from_reader_with_offset(BufReader::new(own), offset).map_err(|e| corrupt(&e))?;
    let mut listing = Listing {
        squashfs: &squashfs,
        entries: Vec::new(),
        dirs: HashSet::new(),
        bytes: 0,
        paths: 0,
    };
    listing.dir(&squashfs.root_inode, &mut Vec::new())?;
    let entries = listing.entries;
    let reader = squashfs.into_filesystem_reader().map_err(|e| corrupt(&e))?;
    Ok((reader, entries))
}

/// backhand's errors print nothing without its `error-strings` feature, so they are named here.
pub(crate) fn corrupt(error: &backhand::BackhandError) -> ReadError {
    use backhand::BackhandError as E;
    unsupported(match error {
        E::StdIo(e) => format!("squashfs: {e}"),
        E::InvalidFilePath => "squashfs: a path is not valid".to_owned(),
        E::UnsupportedCompression(_) => "squashfs: compression".to_owned(),
        _ => "squashfs is corrupt".to_owned(),
    })
}

struct Image<'a> {
    file: &'a File,
    offset: u64,
    used: u64,
    compressor: Compressor,
}

impl Image<'_> {
    fn read(&self, at: u64, buf: &mut [u8]) -> Result<(), ReadError> {
        let end = at
            .checked_add(buf.len() as u64)
            .filter(|end| *end <= self.used);
        let at = end
            .and_then(|_| self.offset.checked_add(at))
            .ok_or_else(|| unsupported("squashfs is truncated"))?;
        self.file
            .read_exact_at(buf, at)
            .map_err(|e| unsupported(format!("squashfs is truncated: {e}")))
    }

    /// Checks the metadata block at `at` and returns where the next one starts.
    fn block(&self, at: u64) -> Result<u64, ReadError> {
        let mut header = [0u8; 2];
        self.read(at, &mut header)?;
        let header = u16::from_le_bytes(header);
        let len = usize::from(header & 0x7fff);
        if len > METADATA {
            return Err(unsupported("squashfs metadata block over 8 KiB"));
        }
        let mut raw = vec![0u8; len];
        self.read(at + 2, &mut raw)?;
        if header & 0x8000 == 0 {
            let mut out = Vec::with_capacity(METADATA);
            DefaultCompressor
                .decompress(&raw, &mut out, self.compressor)
                .map_err(|e| corrupt(&e))?;
            if out.len() > METADATA {
                return Err(unsupported("squashfs metadata block over 8 KiB"));
            }
        }
        Ok(at + 2 + len as u64)
    }

    /// The blocks from `start` must end exactly at `end`, as backhand reads until it meets `end`.
    fn table(&self, start: u64, end: u64) -> Result<(), ReadError> {
        let mut at = start;
        let mut blocks = 0;
        while at < end {
            blocks += 1;
            if blocks > MAX_BLOCKS {
                return Err(too_large("squashfs metadata"));
            }
            at = self.block(at)?;
        }
        if at == end {
            Ok(())
        } else {
            Err(unsupported("squashfs tables do not line up"))
        }
    }

    /// The blocks behind a lookup table; returns where the first one starts.
    fn lookup(&self, table: u64, blocks: u64) -> Result<u64, ReadError> {
        let mut first = [0u8; 8];
        self.read(table, &mut first)?;
        let first = u64::from_le_bytes(first);
        let mut at = first;
        for _ in 0..blocks {
            at = self.block(at)?;
        }
        Ok(first)
    }
}

fn preflight(file: &File, offset: u64) -> Result<(), ReadError> {
    let len = file
        .metadata()
        .map_err(|e| ReadError::Io(format!("reading the image: {e}")))?
        .len();
    let mut superblock = [0u8; 96];
    file.read_exact_at(&mut superblock, offset)
        .map_err(|_| unsupported("squashfs is truncated"))?;
    let u16_at = |at: usize| u16::from_le_bytes([superblock[at], superblock[at + 1]]);
    let u32_at = |at: usize| u64::from(u16_at(at)) | u64::from(u16_at(at + 2)) << 16;
    let u64_at = |at: usize| u32_at(at) | u32_at(at + 4) << 32;

    if superblock[..4] != *b"hsqs" || u16_at(28) != 4 || u16_at(30) != 0 {
        return Err(unsupported("not a squashfs 4.0"));
    }
    let compressor = match u16_at(20) {
        1 => Compressor::Gzip,
        4 => Compressor::Xz,
        5 => Compressor::Lz4,
        6 => Compressor::Zstd,
        2 => return Err(unsupported("compression lzma")),
        3 => return Err(unsupported("compression lzo")),
        id => return Err(unsupported(format!("compression id {id}"))),
    };
    let (inodes, block_size, fragments) = (u32_at(4), u32_at(12), u32_at(16));
    if inodes > MAX_INODES {
        return Err(too_large(format!("{inodes} inodes")));
    }
    if fragments > inodes || fragments.saturating_mul(block_size) > MAX_FRAGMENTS {
        return Err(too_large(format!("{fragments} fragment blocks")));
    }
    let used = u64_at(40);
    if offset.checked_add(used).is_none_or(|end| end > len) {
        return Err(unsupported("squashfs is truncated"));
    }
    let image = Image {
        file,
        offset,
        used,
        compressor,
    };
    let (ids, inode_table, dir_table) = (u64_at(48), u64_at(64), u64_at(72));
    let (frag_table, export_table) = (u64_at(80), u64_at(88));

    // The directory table ends where the first lookup table's blocks begin, in backhand's order of preference.
    let ids = image.lookup(ids, u64::from(u16_at(26)).div_ceil(METADATA as u64))?;
    let export = (u16_at(24) & EXPORTABLE != 0 && export_table != NOT_SET)
        .then(|| image.lookup(export_table, u64::from(inodes > 0)))
        .transpose()?;
    let frags = (fragments > 0 && frag_table != NOT_SET)
        .then(|| image.lookup(frag_table, (fragments * 16).div_ceil(METADATA as u64)))
        .transpose()?;
    image.table(inode_table, dir_table)?;
    image.table(dir_table, frags.or(export).unwrap_or(ids))
}

struct Listing<'a, 'b> {
    squashfs: &'a Squashfs<'b>,
    entries: Vec<Entry>,
    dirs: HashSet<u32>,
    bytes: u64,
    paths: usize,
}

impl Listing<'_, '_> {
    fn dir(&mut self, inode: &Inode, path: &mut Vec<Box<[u8]>>) -> Result<(), ReadError> {
        // A directory reached twice is a loop or a hard-linked directory.
        if !self.dirs.insert(inode.header.inode_number) {
            return Err(unsupported("a directory appears twice"));
        }
        let (block, size, start) = match &inode.inner {
            InodeInner::BasicDirectory(d) => {
                (d.block_index, u32::from(d.file_size), d.block_offset)
            }
            InodeInner::ExtendedDirectory(d) => (d.block_index, d.file_size, d.block_offset),
            _ => return Err(unsupported("a directory entry is not a directory")),
        };
        // An empty directory has size 3.
        if size < 4 {
            return Ok(());
        }
        let squashfs = self.squashfs;
        let bad = || unsupported("bad directory table");
        let at = squashfs
            .dir_blocks
            .0
            .get(&u64::from(block))
            .ok_or_else(bad)?;
        let mut bytes = usize::try_from(*at)
            .ok()
            .and_then(|at| squashfs.dir_blocks.1.get(at..))
            .and_then(|rest| rest.get(usize::from(start)..))
            .and_then(|rest| rest.get(..usize::try_from(size - 3).ok()?))
            .ok_or_else(bad)?;
        while !bytes.is_empty() {
            let count = u32::from_le_bytes(take(&mut bytes).ok_or_else(bad)?);
            let _inode_block: [u8; 4] = take(&mut bytes).ok_or_else(bad)?;
            let base = u32::from_le_bytes(take(&mut bytes).ok_or_else(bad)?);
            if count > 255 {
                return Err(bad());
            }
            for _ in 0..=count {
                let _offset: [u8; 2] = take(&mut bytes).ok_or_else(bad)?;
                let delta = i16::from_le_bytes(take(&mut bytes).ok_or_else(bad)?);
                let _kind: [u8; 2] = take(&mut bytes).ok_or_else(bad)?;
                let len = usize::from(u16::from_le_bytes(take(&mut bytes).ok_or_else(bad)?)) + 1;
                let (name, rest) = bytes.split_at_checked(len).ok_or_else(bad)?;
                bytes = rest;
                let number = base.checked_add_signed(i32::from(delta)).ok_or_else(bad)?;
                let child = squashfs.inodes.get(&number).ok_or_else(bad)?;
                self.entry(name, child, path)?;
            }
        }
        Ok(())
    }

    fn entry(
        &mut self,
        name: &[u8],
        inode: &Inode,
        path: &mut Vec<Box<[u8]>>,
    ) -> Result<(), ReadError> {
        check_name(name)?;
        if path.len() >= MAX_DEPTH {
            return Err(too_large("tree deeper than 64"));
        }
        // The root is an inode too.
        if self.entries.len() as u64 + 2 > MAX_INODES {
            return Err(too_large("over 200 000 entries"));
        }
        path.push(name.into());
        self.paths += path.iter().map(|part| part.len() + 1).sum::<usize>();
        if self.paths > MAX_PATHS {
            return Err(too_large("paths"));
        }
        let executable = inode.header.permissions & 0o111 != 0;
        let item = match &inode.inner {
            InodeInner::BasicDirectory(_) | InodeInner::ExtendedDirectory(_) => Item::Dir,
            InodeInner::BasicFile(f) => Item::File {
                data: SquashfsFileReader::Basic(f.clone()),
                len: f.file_size.into(),
                executable,
            },
            InodeInner::ExtendedFile(f) => Item::File {
                data: SquashfsFileReader::Extended(f.clone()),
                len: f.file_size,
                executable,
            },
            InodeInner::BasicSymlink(l) => Item::Link(l.target_path.clone()),
            InodeInner::ExtendedSymlink(l) => Item::Link(l.target_path.clone()),
            _ => Item::Special,
        };
        match &item {
            // Each entry of a hard-linked file is written, so each one counts.
            Item::File { len, .. } => {
                self.bytes = self.bytes.saturating_add(*len);
                if self.bytes > MAX_TREE {
                    return Err(too_large("files over 8 GiB"));
                }
            }
            Item::Link(target) if target.is_empty() || target.contains(&0) => {
                return Err(unsupported("a link with an unusable target"));
            }
            _ => {}
        }
        let is_dir = matches!(item, Item::Dir);
        self.entries.push(Entry {
            path: path.clone(),
            item,
        });
        if is_dir {
            self.dir(inode, path)?;
        }
        path.pop();
        Ok(())
    }
}

fn check_name(name: &[u8]) -> Result<(), ReadError> {
    if name.len() > MAX_NAME {
        return Err(too_large("a name over 255 bytes"));
    }
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') || name.contains(&0)
    {
        return Err(unsupported(format!(
            "unusable file name \"{}\"",
            name.escape_ascii()
        )));
    }
    Ok(())
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
    let (head, rest) = bytes.split_first_chunk::<N>()?;
    *bytes = rest;
    Some(*head)
}
