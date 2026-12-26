//! Client of systemd-resolved: its monitor stream, its cache and one lookup, all `\0`-framed varlink that
//! becomes address-name pairs.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::Value;

/// A message above this is skipped, not parsed.
pub const MAX_MESSAGE: usize = 64 * 1024;
const SUBSCRIBE: &[u8] =
    b"{\"method\":\"io.systemd.Resolve.Monitor.SubscribeQueryResults\",\"more\":true}\0";
const DUMP_CACHE: &[u8] = b"{\"method\":\"io.systemd.Resolve.Monitor.DumpCache\"}\0";
/// resolved keeps 4096 records per scope; a dump above this is refused whole.
const MAX_DUMP: usize = 4 * 1024 * 1024;
/// Pairs taken from one dump, the size of the name cache they go to.
const MAX_DUMP_PAIRS: usize = 16_384;
/// Aliases followed for one name, as resolved itself bounds a chain.
const MAX_ALIASES: usize = 16;
const DUMP_WAIT: Duration = Duration::from_secs(5);
const LOOKUP_WAIT: Duration = Duration::from_secs(10);
const TYPE_CNAME: u16 = 5;
/// `SD_RESOLVED_DNS`: DNS only, so a single-label or `.local` name is never asked to the local network.
const DNS_ONLY: u64 = 1;
const READ_TICK: Duration = Duration::from_millis(250);

/// Every address of one monitor message, under each name that was asked to reach it. When an
/// alias is answered in steps (part of the chain was cached) resolved reports the target as the question and
/// what was asked before in `collectedQuestions`; the name asked first comes last, so a cache that keeps the newest name shows that one.
#[must_use]
pub fn parse_message(bytes: &[u8]) -> Vec<(IpAddr, String)> {
    if bytes.len() > MAX_MESSAGE {
        return Vec::new();
    }
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return Vec::new();
    };
    let params = &value["parameters"];
    let mut names: Vec<&str> = Vec::new();
    for key in ["question", "collectedQuestions"] {
        let asked = params[key].as_array().into_iter().flatten().rev();
        for name in asked.filter_map(|question| question["name"].as_str()) {
            if !names.contains(&name) && names.len() <= MAX_ALIASES {
                names.push(name);
            }
        }
    }
    let addresses: Vec<IpAddr> = params["answer"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|answer| address_of(&answer["rr"]["address"]))
        .collect();
    names
        .iter()
        .flat_map(|name| addresses.iter().map(|a| (*a, (*name).to_owned())))
        .collect()
}

fn address_of(octets: &Value) -> Option<IpAddr> {
    let bytes: Vec<u8> = octets
        .as_array()?
        .iter()
        .map(|n| n.as_u64().and_then(|n| u8::try_from(n).ok()))
        .collect::<Option<_>>()?;
    address_from(&bytes)
}

fn address_from(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?)),
        _ => None,
    }
}

/// The part of a `DumpCache` reply calistod reads. Typed, because a generic value of the largest dump would
/// take most of the unit's `MemoryMax`.
#[derive(Deserialize)]
struct DumpReply {
    parameters: Dump,
}

#[derive(Deserialize)]
struct Dump {
    dump: Vec<Scope>,
}

#[derive(Deserialize)]
struct Scope {
    protocol: String,
    #[serde(default)]
    cache: Vec<CacheEntry>,
}

#[derive(Deserialize)]
struct CacheEntry {
    #[serde(default)]
    rrs: Option<Vec<RecordHolder>>,
}

#[derive(Deserialize)]
struct RecordHolder {
    #[serde(default)]
    rr: Option<Record>,
}

#[derive(Deserialize)]
struct Record {
    key: RecordKey,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    address: Option<Vec<u8>>,
}

#[derive(Deserialize)]
struct RecordKey {
    #[serde(rename = "type")]
    kind: u16,
    name: String,
}

/// The reply to `DumpCache`: every address the DNS scopes hold, under its own name and under each alias
/// that leads to it, the alias asked first last. Multicast scopes are left out: any host of the local
/// network can fill them.
///
/// # Errors
/// The reply is an error or has another shape.
pub fn parse_dump(bytes: &[u8]) -> io::Result<Vec<(IpAddr, String)>> {
    let reply: DumpReply = serde_json::from_slice(bytes)?;
    let mut addresses: HashMap<String, Vec<IpAddr>> = HashMap::new();
    let mut aliases: HashMap<String, String> = HashMap::new();
    for record in reply
        .parameters
        .dump
        .into_iter()
        .filter(|scope| scope.protocol == "dns")
        .flat_map(|scope| scope.cache)
        .filter_map(|entry| entry.rrs)
        .flatten()
        .filter_map(|holder| holder.rr)
    {
        let name = record.key.name.to_ascii_lowercase();
        if let Some(address) = record.address.as_deref().and_then(address_from) {
            addresses.entry(name).or_default().push(address);
        } else if record.key.kind == TYPE_CNAME
            && let Some(target) = record.name
        {
            aliases.insert(name, target.to_ascii_lowercase());
        }
    }
    // (aliases followed, name, where the chain ends)
    let mut chains: Vec<(usize, &str, &str)> = addresses
        .keys()
        .chain(aliases.keys())
        .map(|name| {
            let (mut steps, mut at) = (0, name);
            while steps < MAX_ALIASES
                && let Some(target) = aliases.get(at)
            {
                at = target;
                steps += 1;
            }
            (steps, name.as_str(), at.as_str())
        })
        .collect();
    chains.sort_unstable();
    Ok(chains
        .iter()
        .flat_map(|(_, name, end)| {
            let found = addresses.get(*end).into_iter().flatten();
            found.map(|address| (*address, (*name).to_owned()))
        })
        .take(MAX_DUMP_PAIRS)
        .collect())
}

/// The reply to `ResolveHostname` for `name`.
///
/// # Errors
/// The reply is not JSON, or it is an error: the name does not exist, there is no DNS server.
pub fn parse_lookup(bytes: &[u8], name: &str) -> io::Result<Vec<(IpAddr, String)>> {
    let value: Value = serde_json::from_slice(bytes)?;
    if let Some(error) = value["error"].as_str() {
        let error: String = error
            .chars()
            .filter(char::is_ascii_graphic)
            .take(100)
            .collect();
        return Err(io::Error::other(error));
    }
    Ok(value["parameters"]["addresses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|found| Some((address_of(&found["address"])?, name.to_owned())))
        .collect())
}

/// One varlink call on its own connection: the reply's bytes, bounded in size and time.
fn call(path: &Path, request: &[u8], max: usize, wait: Duration) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + wait;
    let mut stream = UnixStream::connect(path)?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(request)?;
    let mut reply = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(left))?;
        let read = match stream.read(&mut buffer) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => buffer.get(..n).unwrap_or_default(),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let end = read.iter().position(|byte| *byte == 0);
        let part = read.get(..end.unwrap_or(read.len())).unwrap_or_default();
        if reply.len() + part.len() > max {
            return Err(io::ErrorKind::InvalidData.into());
        }
        reply.extend_from_slice(part);
        if end.is_some() {
            return Ok(reply);
        }
    }
}

/// What resolved holds in its cache now, from the monitor socket; no query leaves the machine.
///
/// # Errors
/// The socket is missing, or the reply is late, too large or an error.
pub fn cached(monitor: &Path) -> io::Result<Vec<(IpAddr, String)>> {
    call(monitor, DUMP_CACHE, MAX_DUMP, DUMP_WAIT).and_then(|reply| parse_dump(&reply))
}

/// Asks resolved for the addresses of `name`; it answers from its cache or asks the system's DNS server.
///
/// # Errors
/// The socket is missing, or the reply is late, too large or an error.
pub fn lookup(resolve: &Path, name: &str) -> io::Result<Vec<(IpAddr, String)>> {
    let mut request = serde_json::to_vec(&serde_json::json!({
        "method": "io.systemd.Resolve.ResolveHostname",
        "parameters": { "name": name, "flags": DNS_ONLY },
    }))?;
    request.push(0);
    call(resolve, &request, MAX_MESSAGE, LOOKUP_WAIT).and_then(|reply| parse_lookup(&reply, name))
}

/// Splits a growing buffer into `\0`-terminated frames. A frame past the bound is dropped whole.
#[derive(Default)]
pub struct Framer {
    pending: Vec<u8>,
    skipping: bool,
}

impl Framer {
    pub fn push(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        for byte in chunk {
            if *byte == 0 {
                if !self.skipping && !self.pending.is_empty() {
                    frames.push(std::mem::take(&mut self.pending));
                }
                self.pending.clear();
                self.skipping = false;
            } else if !self.skipping {
                if self.pending.len() >= MAX_MESSAGE {
                    self.pending.clear();
                    self.skipping = true;
                } else {
                    self.pending.push(*byte);
                }
            }
        }
        frames
    }
}

/// One connection to the monitor.
pub struct Monitor {
    stream: UnixStream,
    framer: Framer,
}

impl Monitor {
    /// # Errors
    /// The socket is missing, refuses root, or does not take the subscription.
    pub fn connect(path: &Path) -> io::Result<Self> {
        let mut stream = UnixStream::connect(path)?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        stream.write_all(SUBSCRIBE)?;
        stream.set_read_timeout(Some(READ_TICK))?;
        Ok(Monitor {
            stream,
            framer: Framer::default(),
        })
    }

    /// Waits up to one tick for data. `Err` means the connection is gone.
    ///
    /// # Errors
    /// The peer closed the socket or the read failed.
    pub fn poll(&mut self) -> io::Result<Vec<(IpAddr, String)>> {
        let mut buffer = [0u8; 8192];
        match self.stream.read(&mut buffer) {
            Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => Ok(self
                .framer
                .push(buffer.get(..n).unwrap_or_default())
                .iter()
                .flat_map(|frame| parse_message(frame))
                .collect()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(Vec::new())
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{"continues":true,"parameters":{"answer":[{"ifindex":4,"raw":"x","rr":{"address":[160,79,104,10],"key":{"class":1,"name":"claude.ai","type":1}}},{"rr":{"address":[38,7,107,192,0,0,0,0,0,0,0,0,0,0,0,16],"key":{"class":1,"name":"claude.ai","type":28}}},{"rr":{"key":{"name":"cname","type":5},"name":"x"}}],"question":[{"class":1,"name":"claude.ai","type":1}],"state":"success"}}"#;

    #[test]
    fn a_answer_gives_the_question_name_for_each_address() {
        let pairs = parse_message(SAMPLE.as_bytes());
        assert_eq!(pairs.len(), 2);
        assert_eq!(
            pairs[0],
            ("160.79.104.10".parse().unwrap(), "claude.ai".to_owned())
        );
        assert_eq!(pairs[1].0, "2607:6bc0::10".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn junk_and_oversize_messages_give_nothing() {
        assert!(parse_message(b"not json").is_empty());
        assert!(parse_message(br#"{"parameters":{"ready":true}}"#).is_empty());
        let big = vec![b' '; MAX_MESSAGE + 1];
        assert!(parse_message(&big).is_empty());
        assert!(
            parse_message(br#"{"parameters":{"question":[{"name":"a"}],"answer":[{"rr":{"address":[1,2,3]}}]}}"#)
                .is_empty()
        );
        assert!(
            parse_message(br#"{"parameters":{"question":[{"name":"a"}],"answer":[{"rr":{"address":[1,2,3,999]}}]}}"#)
                .is_empty()
        );
    }

    #[test]
    fn an_alias_answer_carries_the_name_asked_first_last() {
        let pairs = parse_message(
            br#"{"parameters":{"state":"success","question":[{"class":1,"type":1,"name":"edge.example.net"}],"collectedQuestions":[{"class":1,"type":1,"name":"www.example.org"},{"class":1,"type":1,"name":"mid.example.net"}],"answer":[{"rr":{"key":{"class":1,"type":1,"name":"edge.example.net"},"address":[1,2,3,4]}}]}}"#,
        );
        let names: Vec<&str> = pairs.iter().map(|(_, name)| name.as_str()).collect();
        assert_eq!(
            names,
            ["edge.example.net", "mid.example.net", "www.example.org"]
        );
    }

    const DUMP: &str = r#"{"parameters":{"dump":[
        {"protocol":"mdns","ifindex":2,"cache":[{"key":{"class":1,"type":1,"name":"example.org"},"rrs":[{"rr":{"key":{"class":1,"type":1,"name":"example.org"},"address":[6,6,6,6]},"raw":"x"}],"until":1}]},
        {"protocol":"dns","ifindex":2,"cache":[
            {"key":{"class":1,"type":5,"name":"www.example.org"},"rrs":[{"rr":{"key":{"class":1,"type":5,"name":"WWW.example.org"},"name":"Edge.example.net"},"raw":"x"}],"until":1},
            {"key":{"class":1,"type":5,"name":"loop.example"},"rrs":[{"rr":{"key":{"class":1,"type":5,"name":"loop.example"},"name":"loop.example"},"raw":"x"}],"until":1},
            {"key":{"class":1,"type":28,"name":"none.example"},"type":"nodata","until":1},
            {"key":{"class":1,"type":1,"name":"edge.example.net"},"rrs":[{"rr":{"key":{"class":1,"type":1,"name":"edge.example.net"},"address":[1,2,3,4]},"raw":"x"}],"until":1}]}]}}"#;

    #[test]
    fn a_dump_names_an_address_by_every_alias_and_leaves_multicast_out() {
        let pairs = parse_dump(DUMP.as_bytes()).unwrap();
        let address: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(
            pairs,
            [
                (address, "edge.example.net".to_owned()),
                (address, "www.example.org".to_owned())
            ]
        );
        assert!(
            parse_dump(br#"{"error":"io.systemd.InteractiveAuthenticationRequired"}"#).is_err()
        );
        assert!(parse_dump(b"not json").is_err());
    }

    /// Answers one call with `reply` in small writes and returns what was asked.
    fn answer_once(
        dir: &Path,
        reply: Vec<u8>,
    ) -> (std::path::PathBuf, std::thread::JoinHandle<Vec<u8>>) {
        let path = dir.join("resolve");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let served = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut asked = Vec::new();
            let mut byte = [0u8; 1];
            while stream.read(&mut byte).unwrap() == 1 && byte[0] != 0 {
                asked.push(byte[0]);
            }
            for part in reply.chunks(1000) {
                if stream.write_all(part).is_err() {
                    break;
                }
            }
            asked
        });
        (path, served)
    }

    #[test]
    fn a_lookup_asks_for_the_name_and_reads_both_families() {
        let dir = crate::testutil::TempDir::new("resolve");
        let reply = br#"{"parameters":{"addresses":[{"family":2,"address":[104,20,26,136]},{"family":10,"address":[38,6,71,0,0,16,0,0,0,0,0,0,104,20,26,136]}],"name":"edge.example.net","flags":1}}"#;
        let (path, served) = answer_once(dir.path(), [reply.as_slice(), b"\0"].concat());
        let pairs = lookup(&path, "example.org").unwrap();
        assert_eq!(
            pairs,
            [
                ("104.20.26.136".parse().unwrap(), "example.org".to_owned()),
                (
                    "2606:4700:10::6814:1a88".parse().unwrap(),
                    "example.org".to_owned()
                )
            ]
        );
        let asked: Value = serde_json::from_slice(&served.join().unwrap()).unwrap();
        assert_eq!(asked["method"], "io.systemd.Resolve.ResolveHostname");
        assert_eq!(asked["parameters"]["name"], "example.org");
        assert_eq!(asked["parameters"]["flags"], 1);
    }

    #[test]
    fn a_lookup_that_fails_says_why() {
        let error = parse_lookup(
            br#"{"error":"io.systemd.Resolve.NoNameServers","parameters":{}}"#,
            "a.b",
        );
        assert_eq!(
            error.unwrap_err().to_string(),
            "io.systemd.Resolve.NoNameServers"
        );
    }

    #[test]
    fn a_reply_above_its_bound_is_refused() {
        let dir = crate::testutil::TempDir::new("resolve");
        let (path, served) = answer_once(dir.path(), vec![b' '; MAX_MESSAGE + 10_000]);
        assert_eq!(
            lookup(&path, "example.org").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        served.join().unwrap();
    }

    #[test]
    fn the_framer_joins_chunks_and_drops_an_oversized_frame() {
        let mut framer = Framer::default();
        assert!(framer.push(b"ab").is_empty());
        assert_eq!(
            framer.push(b"c\0de\0"),
            vec![b"abc".to_vec(), b"de".to_vec()]
        );
        let mut big = vec![b'x'; MAX_MESSAGE + 10];
        big.push(0);
        big.extend_from_slice(b"ok\0");
        assert_eq!(framer.push(&big), vec![b"ok".to_vec()]);
    }
}
