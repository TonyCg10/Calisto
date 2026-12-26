//! Fixture `AppImage`s for tests: a stub ELF with the `AppImage` magic and sections, then a squashfs written by
//! backhand, plus byte surgery for the hostile shapes its writer refuses to produce.
//!
//! The stub has no program headers, so the kernel refuses to run it. Its bytes hold a shell line that writes
//! `$MARKER`: a test that must never execute the image asserts that the marker stays absent and that the file never
//! gains an execute bit.

use std::io::Cursor;

use backhand::compression::{
    CompressionAction, CompressionOptions, Compressor, DefaultCompressor, Lz4,
};
use backhand::v4::inode::InodeInner;
use backhand::v4::squashfs::Squashfs;
use backhand::{FilesystemCompressor, FilesystemWriter, NodeHeader};

/// What the stub would do if something ran it.
pub const MARKER_SCRIPT: &[u8] = b"\necho ran > \"$MARKER\"\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Compression {
    #[default]
    Gzip,
    Xz,
    Zstd,
    Lz4,
}

/// One entry of the payload. Parents come before their children; paths are relative to the root.
#[derive(Debug, Clone)]
pub enum Node {
    Dir {
        path: String,
        mode: u16,
    },
    File {
        path: String,
        bytes: Vec<u8>,
        mode: u16,
    },
    Link {
        path: String,
        target: String,
    },
    CharDevice {
        path: String,
    },
    BlockDevice {
        path: String,
    },
    Fifo {
        path: String,
    },
    Socket {
        path: String,
    },
}

impl Node {
    #[must_use]
    pub fn dir(path: &str) -> Self {
        Self::Dir {
            path: path.to_owned(),
            mode: 0o755,
        }
    }

    #[must_use]
    pub fn file(path: &str, bytes: &[u8], mode: u16) -> Self {
        Self::File {
            path: path.to_owned(),
            bytes: bytes.to_vec(),
            mode,
        }
    }

    #[must_use]
    pub fn link(path: &str, target: &str) -> Self {
        Self::Link {
            path: path.to_owned(),
            target: target.to_owned(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FixtureSpec {
    pub nodes: Vec<Node>,
    pub compression: Compression,
    /// ELF `e_machine`.
    pub machine: u16,
    /// The byte after `AI` at offset 8.
    pub appimage_type: u8,
    pub upd_info: Vec<u8>,
    pub sig: Vec<u8>,
    pub key: Vec<u8>,
}

impl Default for FixtureSpec {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            compression: Compression::default(),
            machine: if cfg!(target_arch = "aarch64") {
                183
            } else {
                62
            },
            appimage_type: 2,
            upd_info: Vec::new(),
            sig: Vec::new(),
            key: Vec::new(),
        }
    }
}

/// The bytes of an `AppImage`. `.upd_info`, `.sha256_sig` and `.sig_key` have their usual sizes (1024, 1024, 8192),
/// or the size of their content if it is longer.
///
/// # Panics
/// backhand refuses a node, such as a child of a link.
#[must_use]
pub fn build_image(spec: &FixtureSpec) -> Vec<u8> {
    let mut image = runtime(spec);
    image.extend_from_slice(&payload(spec));
    image
}

fn payload(spec: &FixtureSpec) -> Vec<u8> {
    // lz4 is the one compressor whose options block is mandatory.
    let (compressor, options) = match spec.compression {
        Compression::Gzip => (Compressor::Gzip, None),
        Compression::Xz => (Compressor::Xz, None),
        Compression::Zstd => (Compressor::Zstd, None),
        Compression::Lz4 => (
            Compressor::Lz4,
            Some(CompressionOptions::Lz4(Lz4 {
                version: 1,
                flags: 0,
            })),
        ),
    };
    let mut writer = FilesystemWriter::default();
    writer.set_compressor(FilesystemCompressor::new(compressor, options).expect("compressor"));
    let header = |permissions| NodeHeader {
        permissions,
        uid: 0,
        gid: 0,
        mtime: 0,
    };
    for node in &spec.nodes {
        match node {
            Node::Dir { path, mode } => writer.push_dir(path, header(*mode)),
            Node::File { path, bytes, mode } => {
                writer.push_file(Cursor::new(bytes.clone()), path, header(*mode))
            }
            Node::Link { path, target } => writer.push_symlink(target, path, header(0o777)),
            Node::CharDevice { path } => writer.push_char_device(0x0103, path, header(0o666)),
            Node::BlockDevice { path } => writer.push_block_device(0x0800, path, header(0o660)),
            Node::Fifo { path } => writer.push_fifo(path, header(0o644)),
            Node::Socket { path } => writer.push_socket(path, header(0o644)),
        }
        .expect("fixture node");
    }
    let mut out = Cursor::new(Vec::new());
    writer.write(&mut out).expect("squashfs");
    out.into_inner()
}

/// The ELF end: header, section contents, names, section header table.
fn runtime(spec: &FixtureSpec) -> Vec<u8> {
    let sized = |content: &[u8], usual: usize| {
        let mut data = content.to_vec();
        data.resize(usual.max(content.len()), 0);
        data
    };
    let names: &[u8] = b"\0.stub\0.upd_info\0.sha256_sig\0.sig_key\0.shstrtab\0";
    let sections: [(u32, u32, Vec<u8>); 5] = [
        (1, 1, MARKER_SCRIPT.to_vec()),
        (7, 1, sized(&spec.upd_info, 1024)),
        (17, 1, sized(&spec.sig, 1024)),
        (29, 1, sized(&spec.key, 8192)),
        (38, 3, names.to_vec()),
    ];
    let mut image = vec![0u8; 64];
    let mut headers = vec![0u8; 64];
    for (name, kind, data) in &sections {
        let mut header = [0u8; 64];
        header[..4].copy_from_slice(&name.to_le_bytes());
        header[4..8].copy_from_slice(&kind.to_le_bytes());
        header[24..32].copy_from_slice(&(image.len() as u64).to_le_bytes());
        header[32..40].copy_from_slice(&(data.len() as u64).to_le_bytes());
        headers.extend_from_slice(&header);
        image.extend_from_slice(data);
    }
    image.resize(image.len().next_multiple_of(8), 0);
    let table = image.len() as u64;
    image.extend_from_slice(&headers);

    image[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\0");
    image[8..11].copy_from_slice(&[b'A', b'I', spec.appimage_type]);
    image[16..18].copy_from_slice(&2u16.to_le_bytes());
    image[18..20].copy_from_slice(&spec.machine.to_le_bytes());
    image[20..24].copy_from_slice(&1u32.to_le_bytes());
    image[40..48].copy_from_slice(&table.to_le_bytes());
    for (at, value) in [(52, 64u16), (54, 56), (58, 64), (60, 6), (62, 5)] {
        image[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    image
}

/// Where the payload of a built image starts.
///
/// # Panics
/// The image is too short to hold an ELF header.
#[must_use]
pub fn payload_offset(image: &[u8]) -> usize {
    let entries = usize::from(u16::from_le_bytes([image[60], image[61]]));
    usize::try_from(get(image, 40)).expect("offset") + entries * 64
}

/// Where the section header called `name` starts, to patch its offset (+24) or size (+32).
///
/// # Panics
/// No such section.
#[must_use]
pub fn section_header(image: &[u8], name: &str) -> usize {
    let table = usize::try_from(get(image, 40)).expect("offset");
    let names = usize::try_from(get(image, table + 5 * 64 + 24)).expect("offset");
    (1..6)
        .map(|i| table + i * 64)
        .find(|at| {
            let index = u32::from_le_bytes(image[*at..*at + 4].try_into().expect("name"));
            let rest = &image[names + index as usize..];
            rest.split(|b| *b == 0).next() == Some(name.as_bytes())
        })
        .expect("section")
}

/// Replaces the name of a directory entry with another of the same length, which backhand would refuse to write:
/// `..`, one with a `/`, or the name of a sibling.
///
/// # Panics
/// The lengths differ or `from` is not one entry's name.
pub fn rename_entry(image: &mut Vec<u8>, from: &str, to: &str) {
    assert_eq!(from.len(), to.len(), "same length");
    let at = entry_name(image, from);
    image[at..at + to.len()].copy_from_slice(to.as_bytes());
}

/// Makes the entry `name` a hard link of the entry `target`, both in the same directory.
///
/// # Panics
/// Either is not one entry's name.
pub fn hard_link(image: &mut Vec<u8>, name: &str, target: &str) {
    let target = entry_name(image, target);
    let name = entry_name(image, name);
    // An entry is: offset, inode number delta, type, name length, name.
    let inode: [u8; 4] = image[target - 8..target - 4].try_into().expect("entry");
    image[name - 8..name - 4].copy_from_slice(&inode);
}

/// Gives the first regular file a declared size of `size` bytes, all holes.
///
/// # Panics
/// The image has no regular file.
pub fn declare_size(image: &mut Vec<u8>, size: u64) {
    let offset = payload_offset(image);
    let squashfs = Squashfs::from_reader_with_offset(Cursor::new(image.clone()), offset as u64)
        .expect("fixture squashfs");
    let number = squashfs
        .inodes
        .values()
        .filter(|inode| matches!(inode.inner, InodeInner::BasicFile(_)))
        .map(|inode| inode.header.inode_number)
        .min()
        .expect("a file");
    let block_size = u64::from(squashfs.superblock.block_size);
    // A second extended file inode with the same number replaces the first one.
    let mut inode = Vec::new();
    for short in [9u16, 0o644, 0, 0] {
        inode.extend_from_slice(&short.to_le_bytes());
    }
    inode.extend_from_slice(&0u32.to_le_bytes());
    inode.extend_from_slice(&number.to_le_bytes());
    for long in [0, size, size] {
        inode.extend_from_slice(&long.to_le_bytes());
    }
    for word in [1u32, u32::MAX, 0, u32::MAX] {
        inode.extend_from_slice(&word.to_le_bytes());
    }
    let holes = usize::try_from(size.div_ceil(block_size)).expect("blocks");
    inode.resize(inode.len() + holes * 4, 0);
    rewrite_table(image, 64, 72, &inode);
}

/// Where the name of the one directory entry called `name` is, after storing the directory table uncompressed.
fn entry_name(image: &mut Vec<u8>, name: &str) -> usize {
    rewrite_table(image, 72, 80, &[]);
    let offset = payload_offset(image);
    let start = offset + usize::try_from(get(image, offset + 72)).expect("offset");
    let len = usize::from(u16::from_le_bytes([image[start], image[start + 1]]) & 0x7fff);
    let table = &image[start + 2..start + 2 + len];
    let found: Vec<usize> = (8..=table.len().saturating_sub(name.len()))
        .filter(|at| {
            table[*at..].starts_with(name.as_bytes())
                && usize::from(u16::from_le_bytes([table[at - 2], table[at - 1]])) + 1 == name.len()
        })
        .collect();
    assert_eq!(found.len(), 1, "one entry called {name}");
    start + 2 + found[0]
}

/// Stores the metadata table whose superblock pointer is at `field` uncompressed, with `extra` appended, and moves
/// everything after it. `next` is the superblock field of what follows the table. The table must be one block.
fn rewrite_table(image: &mut Vec<u8>, field: usize, next: usize, extra: &[u8]) {
    let offset = payload_offset(image);
    let start = get(image, offset + field);
    let at = offset + usize::try_from(start).expect("offset");
    let header = u16::from_le_bytes([image[at], image[at + 1]]);
    let len = usize::from(header & 0x7fff);
    let raw = image[at + 2..at + 2 + len].to_vec();
    let mut table = Vec::with_capacity(8 << 10);
    if header & 0x8000 == 0 {
        let compressor = match u16::from_le_bytes([image[offset + 20], image[offset + 21]]) {
            1 => Compressor::Gzip,
            4 => Compressor::Xz,
            5 => Compressor::Lz4,
            _ => Compressor::Zstd,
        };
        DefaultCompressor
            .decompress(&raw, &mut table, compressor)
            .expect("metadata block");
    } else {
        table = raw;
    }
    table.extend_from_slice(extra);
    let mut blocks = Vec::new();
    for chunk in table.chunks(8 << 10) {
        blocks.extend_from_slice(
            &(0x8000 | u16::try_from(chunk.len()).expect("block")).to_le_bytes(),
        );
        blocks.extend_from_slice(chunk);
    }
    // The directory table is followed by the fragment blocks, found through their lookup table, or by the ids'.
    let old = 2 + len;
    if field == 72 {
        let lookup = if get(image, offset + next) == u64::MAX {
            get(image, offset + 48)
        } else {
            get(image, offset + next)
        };
        let end = get(image, offset + usize::try_from(lookup).expect("offset"));
        assert_eq!(start + old as u64, end, "a table of one block");
    } else {
        assert_eq!(
            start + old as u64,
            get(image, offset + next),
            "a table of one block"
        );
    }
    let delta = blocks.len() as u64 - old as u64;
    let moved = |value: u64| {
        if value != u64::MAX && value > start {
            value + delta
        } else {
            value
        }
    };
    // Lookup table pointers first, while the superblock still says where they are.
    for table_field in [48, 80, 88] {
        let lookup = get(image, offset + table_field);
        if lookup != u64::MAX {
            let at = offset + usize::try_from(lookup).expect("offset");
            let pointer = moved(get(image, at));
            put(image, at, pointer);
        }
    }
    for superblock_field in [40, 48, 56, 64, 72, 80, 88] {
        let value = moved(get(image, offset + superblock_field));
        put(image, offset + superblock_field, value);
    }
    image.splice(at..at + old, blocks);
}

fn get(image: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(image[at..at + 8].try_into().expect("eight bytes"))
}

fn put(image: &mut [u8], at: usize, value: u64) {
    image[at..at + 8].copy_from_slice(&value.to_le_bytes());
}
