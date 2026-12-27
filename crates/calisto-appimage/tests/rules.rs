//! The tree rules (desktop entry, icon, version, Electron, X11, proposals) and the update parsers, on fixture trees.
//! The "ELF" files are a magic number and words; nothing is ever run.

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use calisto_appimage::sha1;
use calisto_appimage::updinfo::{self, UpdateSource};
use calisto_appimage::version::from_file_name;
use calisto_appimage::zsync;
use calisto_appimage::{ReadError, TreeFacts, inspect_tree};
use calisto_proto::{ProfileKey, X11Rule};

const ENTRY: &str = "[Desktop Entry]\nName=App\nExec=AppRun %U\nIcon=app\n";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\nrest";
const SVG: &[u8] = b"<?xml version=\"1.0\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\"/>\n";

struct Tree(PathBuf);

impl Tree {
    /// An empty tree inside a directory of its own, so a test can put files outside the root.
    fn empty(name: &str) -> Self {
        let outer = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rules-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&outer);
        fs::create_dir_all(outer.join("root")).unwrap();
        Self(outer)
    }

    /// A tree with a root entry and a script `AppRun`.
    fn new(name: &str) -> Self {
        let tree = Self::empty(name);
        tree.file("app.desktop", ENTRY.as_bytes());
        tree.file("AppRun", b"#!/bin/sh\n");
        tree
    }

    fn root(&self) -> PathBuf {
        self.0.join("root")
    }

    fn file(&self, relative: &str, bytes: &[u8]) {
        let path = self.root().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let _ = fs::remove_file(&path);
        fs::write(path, bytes).unwrap();
    }

    fn elf(&self, relative: &str, words: &[&str]) {
        let mut bytes = b"\x7fELF".to_vec();
        for word in words {
            bytes.push(0);
            bytes.extend_from_slice(word.as_bytes());
        }
        self.file(relative, &bytes);
    }

    fn link(&self, relative: &str, target: &str) {
        let path = self.root().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let _ = fs::remove_file(&path);
        symlink(target, path).unwrap();
    }

    fn remove(&self, relative: &str) {
        fs::remove_file(self.root().join(relative)).unwrap();
    }

    fn read(&self) -> Result<TreeFacts, ReadError> {
        inspect_tree(&self.root())
    }

    fn facts(&self) -> TreeFacts {
        self.read().unwrap()
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn reason(result: Result<TreeFacts, ReadError>) -> &'static str {
    result.expect_err("refused").reason()
}

#[test]
fn one_root_entry_or_refused() {
    let tree = Tree::new("entry");
    let facts = tree.facts();
    assert_eq!(
        (
            facts.entry_file.as_str(),
            facts.entry.name.as_str(),
            facts.entry.text.as_str()
        ),
        ("app.desktop", "App", ENTRY)
    );
    tree.file("other.desktop", ENTRY.as_bytes());
    assert_eq!(reason(tree.read()), "payload_unsupported");
    tree.remove("other.desktop");
    tree.remove("app.desktop");
    assert_eq!(reason(tree.read()), "payload_unsupported");

    // The root entry may be a link into the tree.
    tree.file("usr/share/applications/app.desktop", ENTRY.as_bytes());
    tree.link("app.desktop", "usr/share/applications/app.desktop");
    assert_eq!(tree.facts().entry.name, "App");

    tree.remove("app.desktop");
    tree.file(
        "app.desktop",
        b"[Desktop Entry]\nName=App\nExec=sh -c \"x\"\n",
    );
    assert_eq!(reason(tree.read()), "shell_exec");
}

#[test]
fn a_root_entry_link_out_of_the_tree_is_refused() {
    let tree = Tree::new("escape");
    tree.remove("app.desktop");
    let outside = tree.0.join("outside.desktop");
    fs::write(&outside, ENTRY).unwrap();
    for target in [
        outside.to_str().unwrap(),
        "../outside.desktop",
        "usr/../../outside.desktop",
        "app.desktop",
    ] {
        fs::create_dir_all(tree.root().join("usr")).unwrap();
        tree.link("app.desktop", target);
        assert_eq!(reason(tree.read()), "payload_unsupported", "{target}");
    }
    // The same for `AppRun`, and for a directory on the way to the program.
    tree.file("app.desktop", ENTRY.as_bytes());
    tree.link("AppRun", "../outside.desktop");
    assert_eq!(reason(tree.read()), "payload_unsupported");
    tree.file("AppRun", b"x");
    tree.link("up", "..");
    tree.file(
        "app.desktop",
        b"[Desktop Entry]\nName=App\nExec=up/outside.desktop\n",
    );
    assert_eq!(reason(tree.read()), "payload_unsupported");
}

#[test]
fn exec_drops_sandbox_flags_and_maps_bare_names_to_apprun() {
    let tree = Tree::new("exec");
    let exec = |line: &str| {
        tree.file(
            "app.desktop",
            format!("[Desktop Entry]\nName=App\nExec={line}\n").as_bytes(),
        );
        tree.read()
    };
    let facts = exec("AppRun --no-sandbox --disable-gpu-sandbox --x %U").unwrap();
    assert_eq!(
        (facts.program.as_str(), facts.args, facts.field.as_deref()),
        ("AppRun", vec!["--x".to_owned()], Some("%U"))
    );
    assert_eq!(exec("krita %F").unwrap().program, "AppRun");
    tree.file("usr/bin/app", b"x");
    assert_eq!(exec("./usr/bin/app").unwrap().program, "usr/bin/app");
    for line in ["/usr/bin/app", "usr/bin/missing", "usr/../usr/bin/app"] {
        assert_eq!(reason(exec(line)), "payload_unsupported", "{line}");
    }
    tree.remove("AppRun");
    assert_eq!(reason(exec("usr/bin/app")), "payload_unsupported");
}

#[test]
fn icon_search_order() {
    let tree = Tree::new("icon");
    assert_eq!(tree.facts().icon, None);
    let found = || {
        let facts = tree.facts();
        (
            facts.icon.unwrap().display().to_string(),
            facts.icon_ext.unwrap(),
        )
    };
    let hicolor = "usr/share/icons/hicolor/256x256/apps/app.png";
    tree.file(hicolor, PNG);
    assert_eq!(found(), (hicolor.to_owned(), "png".to_owned()));
    tree.file(".DirIcon", SVG);
    assert_eq!(found(), (".DirIcon".to_owned(), "svg".to_owned()));
    tree.file("app.png", PNG);
    assert_eq!(found(), ("app.png".to_owned(), "png".to_owned()));

    // Not an image, too large, or a link out of the tree: the next one.
    tree.file("app.png", b"text");
    assert_eq!(found().0, ".DirIcon");
    let mut large = PNG.to_vec();
    large.resize((1 << 20) + 1, 0);
    tree.file("app.png", &large);
    assert_eq!(found().0, ".DirIcon");
    fs::write(tree.0.join("outside.png"), PNG).unwrap();
    tree.link("app.png", "../outside.png");
    assert_eq!(found().0, ".DirIcon");
    tree.link(".DirIcon", hicolor);
    assert_eq!(found().0, hicolor);
}

#[test]
fn version_sources_in_order() {
    let tree = Tree::new("version");
    assert_eq!(tree.facts().version, None);
    tree.file(
        "usr/share/metainfo/other.metainfo.xml",
        b"<releases><release version=\"99.0\"/></releases>",
    );
    assert_eq!(tree.facts().version.as_deref(), Some("99.0"));
    tree.file(
        "usr/share/metainfo/app.appdata.xml",
        b"<releases>\n <release date=\"x\" version='5.9.0'/>\n <release version=\"5.10.1\">\n</releases>",
    );
    assert_eq!(tree.facts().version.as_deref(), Some("5.10.1"));
    tree.file(
        "app.desktop",
        format!("{ENTRY}X-AppImage-Version=1.2\n").as_bytes(),
    );
    assert_eq!(tree.facts().version.as_deref(), Some("1.2"));

    for (name, version) in [
        ("Obsidian-1.16.2.AppImage", Some("1.16.2")),
        ("krita-5.3.5-x86_64.appimage", Some("5.3.5")),
        ("App_v2.0_amd64.AppImage", Some("2.0")),
        ("appimagetool-x86_64.AppImage", None),
    ] {
        assert_eq!(from_file_name(name).as_deref(), version, "{name}");
    }
}

#[test]
fn electron_markers() {
    let tree = Tree::new("electron");
    tree.elf("app", &["libnode.so"]);
    assert_eq!(tree.facts().electron, None);
    tree.file("resources/app/package.json", b"{}");
    assert_eq!(
        tree.facts().electron.unwrap(),
        ["resources/app/package.json", "app: libnode.so"]
    );
    // package.json alone is not enough.
    tree.elf("app", &["libc.so.6"]);
    assert_eq!(tree.facts().electron, None);
    tree.elf("usr/bin/app", &["Mozilla Electron/30.0"]);
    assert!(tree.facts().electron.is_some());

    // F5-A's signs: the file beside a binary.
    tree.remove("resources/app/package.json");
    tree.file("chrome-sandbox", b"x");
    assert_eq!(tree.facts().electron.unwrap(), ["chrome-sandbox"]);
    // One that links out of the tree is no sign.
    fs::write(tree.0.join("outside"), b"x").unwrap();
    tree.link("chrome-sandbox", "../outside");
    assert_eq!(tree.facts().electron, None);
}

#[test]
fn x11_rule_on_trees() {
    let tree = Tree::new("x11");
    // A script `AppRun` and nothing that names X11: no verdict.
    assert_eq!(tree.facts().x11, None);

    // Behind a script `AppRun` the image's libraries decide, and its programs count too.
    tree.elf("usr/lib/libthing.so", &["libX11.so.6"]);
    assert_eq!(tree.facts().x11, Some(X11Rule::LoadsX11Only));
    tree.elf("usr/bin/app.real", &["libwayland-client.so.0"]);
    assert_eq!(tree.facts().x11, None);
    tree.remove("usr/bin/app.real");
    // Wherever the program is: it can clear the verdict and it can raise it.
    tree.elf("usr/share/app/app", &["libwayland-client.so.0"]);
    assert_eq!(tree.facts().x11, None);
    tree.remove("usr/share/app/app");
    tree.remove("usr/lib/libthing.so");
    tree.elf("opt/app/app", &["libX11.so.6"]);
    assert_eq!(tree.facts().x11, Some(X11Rule::LoadsX11Only));
    tree.remove("opt/app/app");
    tree.elf("usr/lib/libthing.so", &["libX11.so.6"]);

    tree.elf("usr/bin/app", &["libc.so.6"]);
    tree.link("AppRun", "usr/bin/app");
    assert_eq!(tree.facts().x11, Some(X11Rule::LoadsX11Only));

    let plugin = "usr/plugins/platforms/libqwayland-generic.so";
    tree.file(plugin, b"x");
    assert_eq!(tree.facts().x11, None);
    tree.remove(plugin);

    tree.elf("usr/lib/libSDL.so", &["libwayland-client.so.0"]);
    assert_eq!(tree.facts().x11, None);
    tree.remove("usr/lib/libSDL.so");

    // Electron draws on Wayland; an `Exec` that forces X11 still wins.
    tree.file("chrome-sandbox", b"x");
    tree.elf("electron-app", &[]);
    assert_eq!(tree.facts().x11, None);
    tree.file(
        "app.desktop",
        b"[Desktop Entry]\nName=App\nExec=env GDK_BACKEND=x11 AppRun\n",
    );
    assert_eq!(
        tree.facts().x11,
        Some(X11Rule::ExecForces("GDK_BACKEND=x11".to_owned()))
    );
}

#[test]
fn proposals_name_the_file() {
    let tree = Tree::new("proposals");
    assert!(tree.facts().proposals.is_empty());
    let rows = [
        (
            ProfileKey::Dri,
            vec!["libGL.so", "libEGL.so", "libvulkan.so", "libgbm.so"],
        ),
        (
            ProfileKey::Pulseaudio,
            vec![
                "libpulse.so",
                "libasound.so",
                "libpipewire-0.3.so",
                "libSDL2",
            ],
        ),
        (
            ProfileKey::Network,
            vec![
                "libcurl.so",
                "libssl.so",
                "libQt6Network",
                "libQt5Network",
                "libsoup",
            ],
        ),
    ];
    for (key, words) in rows {
        for word in words {
            tree.elf("usr/lib/liba.so", &[word]);
            let proposals = tree.facts().proposals;
            assert_eq!(proposals.len(), 1, "{word}");
            assert_eq!(
                (proposals[0].key, proposals[0].why.clone()),
                (key, format!("usr/lib/liba.so: {word}"))
            );
        }
    }
    tree.remove("usr/lib/liba.so");
    tree.file("chrome-sandbox", b"x");
    tree.elf("app", &[]);
    let proposals = tree.facts().proposals;
    let keys: Vec<_> = proposals.iter().map(|p| p.key).collect();
    assert_eq!(
        keys,
        [ProfileKey::Dri, ProfileKey::Pulseaudio, ProfileKey::Network]
    );
    assert!(
        proposals
            .iter()
            .all(|p| p.why == "Electron: chrome-sandbox")
    );
}

#[test]
fn updinfo_table() {
    let zsync = updinfo::parse("zsync|https://example.org:8443/a.zsync\0\0");
    assert_eq!(
        zsync,
        UpdateSource::Zsync {
            url: "https://example.org:8443/a.zsync".to_owned()
        }
    );
    assert_eq!(zsync.host(), Some("example.org:8443"));
    for tag in ["latest", "v1.2"] {
        let source = updinfo::parse(&format!("gh-releases-zsync|o|r|{tag}|App-*.zsync"));
        assert_eq!(
            source,
            UpdateSource::Github {
                owner: "o".to_owned(),
                repo: "r".to_owned(),
                tag: tag.to_owned(),
                pattern: "App-*.zsync".to_owned()
            }
        );
        assert_eq!(source.host(), Some("api.github.com"));
    }
    for line in [
        "pling-v1-zsync|https://example.org|1",
        "zsync|http://example.org/a",
        "zsync|https://user@example.org/a",
        "gh-releases-zsync|..|r|latest|x",
        "garbage",
        "",
    ] {
        let source = updinfo::parse(line);
        assert_eq!(
            source,
            UpdateSource::None {
                line: line.to_owned()
            }
        );
        assert_eq!(source.host(), None);
    }
    let empty = UpdateSource::None {
        line: String::new(),
    };
    assert_eq!(updinfo::parse("zsync|https://a/\x1b"), empty);
    assert_eq!(updinfo::parse(&"a".repeat(1025)), empty);
}

#[test]
fn zsync_header_relative_url_and_cap() {
    let header = "zsync: 0.6.2\nFilename: App-2.0.AppImage\nBlocksize: 4096\nLength: 10\n\
                  URL: App-2.0.AppImage\nSHA-1: a9993e364706816aba3e25717850c26c9cd0d89d\n\n";
    // The block sums after the header are not looked at.
    let mut file = header.as_bytes().to_vec();
    file.resize(200 << 10, 0xff);
    let control = zsync::parse_header(&file).unwrap();
    assert_eq!(
        (
            control.filename.as_str(),
            control.url.as_str(),
            control.length
        ),
        ("App-2.0.AppImage", "App-2.0.AppImage", 10)
    );
    assert_eq!(control.sha1, sha1::digest(&b"abc"[..]).unwrap());

    let at = "https://h.org/dl/x/app.zsync?q=/y";
    for (url, full) in [
        ("App.AppImage", Some("https://h.org/dl/x/App.AppImage")),
        ("/o/App", Some("https://h.org/o/App")),
        ("//cdn.org/App", Some("https://cdn.org/App")),
        ("https://cdn.org/App", Some("https://cdn.org/App")),
        ("http://cdn.org/App", None),
        ("file:///etc/passwd", None),
        ("", None),
    ] {
        assert_eq!(zsync::resolve(at, url).as_deref(), full, "{url}");
    }
    assert_eq!(zsync::resolve("http://h.org/a", "b"), None);
    assert_eq!(
        zsync::resolve("https://h.org", "b").as_deref(),
        Some("https://h.org/b")
    );

    let long = format!("Pad: {}\n{header}", "a".repeat(zsync::MAX_HEADER));
    assert!(zsync::parse_header(long.as_bytes()).is_err());
    for broken in [
        header.replace("SHA-1: a9", "SHA-1: zz"),
        header.replace("Filename: ", "Filename: ../"),
        header.replace("Length: 10\n", ""),
    ] {
        assert!(zsync::parse_header(broken.as_bytes()).is_err(), "{broken}");
    }
    let huge = header.replace("Length: 10", "Length: 3000000000");
    assert_eq!(
        zsync::parse_header(huge.as_bytes()).unwrap_err().reason(),
        "too_large"
    );
}

#[test]
fn sha1_fips_vectors() {
    let hex = |bytes: &[u8]| {
        sha1::digest(bytes)
            .unwrap()
            .iter()
            .fold(String::new(), |mut out, b| {
                let _ = write!(out, "{b:02x}");
                out
            })
    };
    assert_eq!(hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(
        hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );
    assert_eq!(
        hex(&vec![b'a'; 1_000_000]),
        "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
    );
}
