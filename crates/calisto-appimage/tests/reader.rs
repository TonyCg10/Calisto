//! The reader against fixture images, well formed and hostile. No image is ever run.

use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use calisto_appimage::elf::{self, Probe};
use calisto_appimage::extract::{self, Counts, Dir};
use calisto_appimage::report::{Refusal, Report};
use calisto_appimage::testkit::{self, Compression, FixtureSpec, Node};
use calisto_appimage::{ReadError, TreeFacts};

/// An empty directory of one test, deleted when it ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("out")).unwrap();
        Self(path)
    }

    fn image(&self, bytes: &[u8]) -> File {
        let path = self.0.join("image.AppImage");
        fs::write(&path, bytes).unwrap();
        File::open(path).unwrap()
    }

    fn out(&self) -> PathBuf {
        self.0.join("out")
    }

    /// Probes and extracts into a fresh `out`.
    fn read(&self, bytes: &[u8]) -> Result<(Probe, Counts), ReadError> {
        let _ = fs::remove_dir_all(self.out());
        fs::create_dir(self.out()).unwrap();
        let file = self.image(bytes);
        let probe = elf::probe(&file)?;
        let counts = extract::extract(
            &file,
            probe.payload_offset,
            &Dir::open(&self.out()).unwrap(),
        )?;
        Ok((probe, counts))
    }

    fn is_untouched(&self) -> bool {
        fs::read_dir(self.out()).unwrap().next().is_none()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn image(nodes: Vec<Node>) -> Vec<u8> {
    testkit::build_image(&FixtureSpec {
        nodes,
        ..FixtureSpec::default()
    })
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

fn refused(result: Result<(Probe, Counts), ReadError>) -> (&'static str, String) {
    let error = result.expect_err("refused");
    (
        error.reason(),
        error.detail().unwrap_or_default().to_owned(),
    )
}

#[test]
fn type2_fixture_extracts_byte_for_byte() {
    let scratch = Scratch::new("byte-for-byte");
    // Over one block with a tail, a hole, and small files that share a fragment.
    let big: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let mut holed = vec![0u8; 400_000];
    holed.extend_from_slice(b"end");
    let nodes = vec![
        Node::file("AppRun", b"#!/bin/sh\n", 0o700),
        Node::file("empty", b"", 0o600),
        Node::dir("usr"),
        Node::dir("usr/lib"),
        Node::file("usr/lib/big", &big, 0o444),
        Node::file("usr/lib/holed", &holed, 0o644),
        Node::link("usr/lib/big.1", "big"),
        Node::link("absolute", "/usr/bin/env"),
    ];
    for compression in [
        Compression::Gzip,
        Compression::Xz,
        Compression::Zstd,
        Compression::Lz4,
    ] {
        let spec = FixtureSpec {
            nodes: nodes.clone(),
            compression,
            upd_info: b"zsync|https://example.org/a.zsync".to_vec(),
            sig: b"signature".to_vec(),
            ..FixtureSpec::default()
        };
        let mut bytes = testkit::build_image(&spec);
        // Real images carry data after the squashfs.
        bytes.extend_from_slice(&[7u8; 4096]);
        let (probe, counts) = scratch
            .read(&bytes)
            .unwrap_or_else(|e| panic!("{compression:?}: {e}"));

        assert_eq!(probe.payload_offset, testkit::payload_offset(&bytes) as u64);
        assert_eq!(
            probe.upd_info.as_deref(),
            Some("zsync|https://example.org/a.zsync")
        );
        assert_eq!(probe.sig.as_deref(), Some(b"signature".as_slice()));
        assert_eq!(probe.key, None);
        assert_eq!(
            probe.sig_ranges.clone().map(|r| r.end - r.start),
            [1024, 8192]
        );
        let len = (10 + big.len() + holed.len()) as u64;
        assert_eq!(
            counts,
            Counts {
                files: 4,
                dirs: 2,
                links: 2,
                skipped: 0,
                bytes: len
            },
            "{compression:?}"
        );
        let out = scratch.out();
        assert_eq!(fs::read(out.join("AppRun")).unwrap(), b"#!/bin/sh\n");
        assert_eq!(fs::read(out.join("empty")).unwrap(), b"");
        assert_eq!(fs::read(out.join("usr/lib/big")).unwrap(), big);
        assert_eq!(fs::read(out.join("usr/lib/holed")).unwrap(), holed);
        assert_eq!(
            fs::read_link(out.join("usr/lib/big.1")).unwrap(),
            Path::new("big")
        );
        assert_eq!(
            fs::read_link(out.join("absolute")).unwrap(),
            Path::new("/usr/bin/env")
        );
        assert_eq!(
            [
                mode(&out.join("AppRun")),
                mode(&out.join("empty")),
                mode(&out.join("usr/lib/big"))
            ],
            [0o755, 0o644, 0o644]
        );
        assert_eq!(mode(&out.join("usr/lib")), 0o755);
    }
}

#[test]
fn a_tree_over_several_metadata_blocks_extracts_whole() {
    let scratch = Scratch::new("many-blocks");
    let mut nodes = Vec::new();
    for dir in 0..4 {
        nodes.push(Node::dir(&format!("dir{dir}")));
        nodes.extend((0..600).map(|i| {
            Node::file(
                &format!("dir{dir}/file-{i:04}"),
                format!("{i}").as_bytes(),
                0o644,
            )
        }));
    }
    let (_, counts) = scratch.read(&image(nodes)).unwrap();
    assert_eq!((counts.files, counts.dirs), (2400, 4));
    assert_eq!(
        fs::read(scratch.out().join("dir3/file-0599")).unwrap(),
        b"599"
    );
}

#[test]
fn type1_and_plain_elf_are_refused() {
    let scratch = Scratch::new("type1");
    let of_type = |appimage_type| {
        testkit::build_image(&FixtureSpec {
            appimage_type,
            ..FixtureSpec::default()
        })
    };
    assert_eq!(refused(scratch.read(&of_type(1))).0, "type1");
    let mut plain = of_type(2);
    plain[8..11].fill(0);
    assert_eq!(refused(scratch.read(&plain)).0, "not_appimage");
    assert_eq!(
        refused(scratch.read(b"#!/bin/sh\necho no\n")).0,
        "not_appimage"
    );
    assert_eq!(refused(scratch.read(&[0u8; 200])).0, "not_appimage");
}

#[test]
fn hostile_elf_headers_are_refused() {
    let scratch = Scratch::new("hostile-elf");
    let good = image(vec![Node::file("AppRun", b"x", 0o755)]);
    let offset = testkit::payload_offset(&good);
    let patched = |at: usize, value: &[u8]| {
        let mut bytes = good.clone();
        bytes[at..at + value.len()].copy_from_slice(value);
        bytes
    };
    let long = testkit::build_image(&FixtureSpec {
        sig: vec![b'x'; 70 << 10],
        ..FixtureSpec::default()
    });
    let other_machine = testkit::build_image(&FixtureSpec {
        machine: 183 + 62,
        ..FixtureSpec::default()
    });
    let sig_key = testkit::section_header(&good, ".sig_key");
    let table: [(&str, Vec<u8>, &str, &str); 6] = [
        (
            "offset past end",
            patched(40, &(good.len() as u64 + 1).to_le_bytes()),
            "payload_unsupported",
            "past the file",
        ),
        (
            "overlap with payload",
            patched(sig_key + 24, &(offset as u64 - 16).to_le_bytes()),
            "payload_unsupported",
            "outside the runtime",
        ),
        (
            "e_shnum 65 535",
            patched(60, &u16::MAX.to_le_bytes()),
            "payload_unsupported",
            "not usable",
        ),
        ("section 70 KiB", long, "too_large", "64 KiB"),
        ("wrong machine", other_machine, "wrong_arch", ""),
        (
            "truncated squashfs",
            good[..offset + 100].to_vec(),
            "payload_unsupported",
            "truncated",
        ),
    ];
    for (name, bytes, reason, detail) in table {
        let (got, said) = refused(scratch.read(&bytes));
        assert_eq!(got, reason, "{name}: {said}");
        assert!(said.contains(detail), "{name}: {said}");
        assert!(scratch.is_untouched(), "{name}");
    }
}

#[test]
fn a_symlink_then_file_through_it_is_refused() {
    let scratch = Scratch::new("through-link");
    let outside = scratch.0.join("outside");
    fs::create_dir(&outside).unwrap();
    let mut bytes = image(vec![
        Node::link("a", outside.to_str().unwrap()),
        Node::dir("b"),
        Node::file("b/.bashrc", b"owned", 0o644),
    ]);
    // Now the root holds a link `a` and a directory `a` with `.bashrc` in it.
    testkit::rename_entry(&mut bytes, "b", "a");
    let (reason, detail) = refused(scratch.read(&bytes));
    assert_eq!(reason, "payload_unsupported");
    assert!(detail.contains("goes through a link"), "{detail}");
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    assert!(
        fs::symlink_metadata(scratch.out().join("a"))
            .unwrap()
            .is_symlink()
    );
}

#[test]
fn dotdot_and_slash_names_are_refused() {
    let scratch = Scratch::new("names");
    for (from, to) in [
        ("qz", ".."),
        ("qzq", "q/q"),
        ("qzq", "../"),
        ("q", "."),
        ("qzq", "q\0q"),
        ("q", "/"),
    ] {
        let mut bytes = image(vec![
            Node::dir("d"),
            Node::file(&format!("d/{from}"), b"x", 0o644),
        ]);
        testkit::rename_entry(&mut bytes, from, to);
        let (reason, detail) = refused(scratch.read(&bytes));
        assert_eq!(reason, "payload_unsupported", "{to:?}");
        assert!(detail.contains("unusable file name"), "{to:?}: {detail}");
        assert!(scratch.is_untouched(), "{to:?}");
    }
}

#[test]
fn device_nodes_are_skipped_and_counted() {
    let scratch = Scratch::new("devices");
    let bytes = image(vec![
        Node::CharDevice {
            path: "null".into(),
        },
        Node::BlockDevice { path: "sda".into() },
        Node::Fifo {
            path: "pipe".into(),
        },
        Node::Socket {
            path: "socket".into(),
        },
        Node::file("plain", b"x", 0o644),
    ]);
    let (_, counts) = scratch.read(&bytes).unwrap();
    assert_eq!(
        counts,
        Counts {
            files: 1,
            dirs: 0,
            links: 0,
            skipped: 4,
            bytes: 1
        }
    );
    let names: Vec<_> = fs::read_dir(scratch.out())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["plain"]);
}

#[test]
fn setuid_bits_are_cleared() {
    let scratch = Scratch::new("setuid");
    let bytes = image(vec![
        Node::Dir {
            path: "d".into(),
            mode: 0o3777,
        },
        Node::file("d/suid", b"x", 0o4755),
        Node::file("d/sgid", b"x", 0o2710),
        Node::file("d/sticky", b"x", 0o7666),
    ]);
    scratch.read(&bytes).unwrap();
    let d = scratch.out().join("d");
    assert_eq!(mode(&d), 0o755);
    assert_eq!(
        [
            mode(&d.join("suid")),
            mode(&d.join("sgid")),
            mode(&d.join("sticky"))
        ],
        [0o755, 0o755, 0o644]
    );
}

#[test]
fn hard_links_become_copies() {
    let scratch = Scratch::new("hard-links");
    let mut bytes = image(vec![
        Node::file("first", b"shared", 0o644),
        Node::file("second", b"other", 0o644),
    ]);
    testkit::hard_link(&mut bytes, "second", "first");
    let (_, counts) = scratch.read(&bytes).unwrap();
    assert_eq!((counts.files, counts.bytes), (2, 12));
    let (first, second) = (scratch.out().join("first"), scratch.out().join("second"));
    assert_eq!(fs::read(&second).unwrap(), b"shared");
    fs::write(&first, b"changed").unwrap();
    assert_eq!(fs::read(&second).unwrap(), b"shared", "not the same file");
}

#[test]
fn inode_and_size_caps_refuse() {
    let scratch = Scratch::new("caps");
    // The root is the 200 001st inode.
    let many = (0..200_000)
        .map(|i| Node::file(&format!("{i:06}"), b"", 0o644))
        .collect();
    let (reason, detail) = refused(scratch.read(&image(many)));
    assert_eq!((reason, detail.as_str()), ("too_large", "200001 inodes"));
    assert!(scratch.is_untouched());

    let mut bytes = image(vec![
        Node::file("first", b"x", 0o644),
        Node::file("huge", b"y", 0o644),
    ]);
    testkit::declare_size(&mut bytes, (8 << 30) + 1);
    let (reason, detail) = refused(scratch.read(&bytes));
    assert_eq!((reason, detail.as_str()), ("too_large", "files over 8 GiB"));
    assert!(scratch.is_untouched());

    let mut path = String::from("d");
    let mut deep = vec![Node::dir(&path)];
    for _ in 1..65 {
        path.push_str("/d");
        deep.push(Node::dir(&path));
    }
    let (reason, detail) = refused(scratch.read(&image(deep)));
    assert_eq!(
        (reason, detail.as_str()),
        ("too_large", "tree deeper than 64")
    );

    let long = "n".repeat(256);
    let (reason, detail) = refused(scratch.read(&image(vec![Node::file(&long, b"x", 0o644)])));
    assert_eq!(
        (reason, detail.as_str()),
        ("too_large", "a name over 255 bytes")
    );
    assert!(scratch.is_untouched());

    let file = scratch.image(&image(vec![]));
    let path = scratch.0.join("image.AppImage");
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_len((2 << 30) + 1)
        .unwrap();
    assert_eq!(elf::probe(&file).unwrap_err().reason(), "too_large");
}

#[test]
fn unknown_compression_names_itself() {
    let scratch = Scratch::new("compression");
    let good = image(vec![Node::file("AppRun", b"x", 0o755)]);
    let at = testkit::payload_offset(&good) + 20;
    for (id, said) in [
        (2u16, "compression lzma"),
        (3, "compression lzo"),
        (9, "compression id 9"),
    ] {
        let mut bytes = good.clone();
        bytes[at..at + 2].copy_from_slice(&id.to_le_bytes());
        let (reason, detail) = refused(scratch.read(&bytes));
        assert_eq!((reason, detail.as_str()), ("payload_unsupported", said));
        assert!(scratch.is_untouched());
    }
}

#[test]
fn the_reader_prints_one_line_for_its_stdin() {
    let scratch = Scratch::new("bin");
    let run = |bytes: &[u8]| {
        let _ = fs::remove_dir_all(scratch.out());
        fs::create_dir(scratch.out()).unwrap();
        scratch.image(bytes);
        // The shell opens the image read-only on stdin; the image is data.
        let output = Command::new("sh")
            .args(["-c", "exec \"$0\" --report --out \"$1\" <\"$2\""])
            .arg(env!("CARGO_BIN_EXE_calisto-appimage-read"))
            .arg(scratch.out())
            .arg(scratch.0.join("image.AppImage"))
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
        (output.status.code(), text)
    };

    let (code, line) = run(&image(vec![
        Node::file("AppRun", b"x", 0o755),
        Node::file(
            "x.desktop",
            b"[Desktop Entry]\nName=x\nExec=AppRun\n",
            0o644,
        ),
    ]));
    let report: Report = serde_json::from_str(&line).unwrap();
    assert_eq!(code, Some(0));
    assert_eq!(
        (report.counts.files, report.signed, report.upd_info,),
        (2, false, None)
    );
    let tree: TreeFacts = serde_json::from_value(report.tree.unwrap()).unwrap();
    assert_eq!(
        (tree.program.as_str(), tree.entry.name.as_str()),
        ("AppRun", "x")
    );
    assert_eq!(fs::read(scratch.out().join("AppRun")).unwrap(), b"x");

    let (code, line) = run(b"not an image");
    let refusal: Refusal = serde_json::from_str(&line).unwrap();
    assert_eq!((code, refusal.reason.as_str()), (Some(1), "not_appimage"));
}
