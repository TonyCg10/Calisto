//! Client of systemd-resolved's monitor socket: `\0`-framed varlink messages become address-name pairs.

use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde_json::Value;

/// A message above this is skipped, not parsed.
pub const MAX_MESSAGE: usize = 64 * 1024;
const SUBSCRIBE: &[u8] =
    b"{\"method\":\"io.systemd.Resolve.Monitor.SubscribeQueryResults\",\"more\":true}\0";
const READ_TICK: Duration = Duration::from_millis(250);

/// Address and question name of every A and AAAA record in one monitor message.
#[must_use]
pub fn parse_message(bytes: &[u8]) -> Vec<(IpAddr, String)> {
    if bytes.len() > MAX_MESSAGE {
        return Vec::new();
    }
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return Vec::new();
    };
    let params = &value["parameters"];
    let Some(name) = params["question"][0]["name"].as_str() else {
        return Vec::new();
    };
    let Some(answers) = params["answer"].as_array() else {
        return Vec::new();
    };
    answers
        .iter()
        .filter_map(|answer| {
            let octets = answer["rr"]["address"].as_array()?;
            let bytes: Vec<u8> = octets
                .iter()
                .map(|n| n.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect::<Option<_>>()?;
            let address = match bytes.len() {
                4 => IpAddr::from(<[u8; 4]>::try_from(bytes.as_slice()).ok()?),
                16 => IpAddr::from(<[u8; 16]>::try_from(bytes.as_slice()).ok()?),
                _ => return None,
            };
            Some((address, name.to_owned()))
        })
        .collect()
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
