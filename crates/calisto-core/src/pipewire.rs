//! `PipeWire` graph from `pw-dump` objects: which streams read a microphone, camera or screen.

use std::collections::HashMap;

use calisto_proto::SensorKind;
use serde_json::Value;

/// Nodes, clients and links kept at once; the rest are dropped.
const MAX_OBJECTS: usize = 4096;
/// Longest string kept from a property.
const MAX_PROP_CHARS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensorUse {
    pub kind: SensorKind,
    /// The stream node; part of the item key.
    pub node: u64,
    pub portal_app_id: Option<String>,
    pub pid: Option<u32>,
    pub binary: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Default, Clone)]
struct Node {
    media_class: Option<String>,
    client_id: Option<u64>,
}

#[derive(Debug, Default, Clone)]
struct Client {
    name: Option<String>,
    pid: Option<u32>,
    binary: Option<String>,
    portal_app_id: Option<String>,
}

#[derive(Debug, Default, Clone)]
struct Link {
    output: Option<u64>,
    input: Option<u64>,
    state: Option<String>,
}

#[derive(Debug, Default)]
pub struct Graph {
    nodes: HashMap<u64, Node>,
    clients: HashMap<u64, Client>,
    links: HashMap<u64, Link>,
    warned: bool,
}

fn text(props: &Value, key: &str) -> Option<String> {
    let value = props.get(key)?.as_str()?;
    Some(value.chars().take(MAX_PROP_CHARS).collect())
}

fn number(props: &Value, key: &str) -> Option<u64> {
    let value = props.get(key)?;
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|s| s.trim().parse().ok()))
}

impl Graph {
    fn len(&self) -> usize {
        self.nodes.len() + self.clients.len() + self.links.len()
    }

    /// Applies one `pw-dump` array: updates merge into what is known, `info: null` removes.
    pub fn apply(&mut self, objects: &[Value]) {
        for object in objects {
            let Some(id) = object.get("id").and_then(Value::as_u64) else {
                continue;
            };
            let Some(info) = object.get("info") else {
                continue;
            };
            if info.is_null() {
                self.nodes.remove(&id);
                self.clients.remove(&id);
                self.links.remove(&id);
                continue;
            }
            let kind = object.get("type").and_then(Value::as_str).unwrap_or("");
            if !matches!(
                kind,
                "PipeWire:Interface:Node" | "PipeWire:Interface:Client" | "PipeWire:Interface:Link"
            ) {
                continue;
            }
            let known = self.nodes.contains_key(&id)
                || self.clients.contains_key(&id)
                || self.links.contains_key(&id);
            if !known && self.len() >= MAX_OBJECTS {
                if !self.warned {
                    self.warned = true;
                    eprintln!(
                        "calisto: PipeWire graph over {MAX_OBJECTS} objects; dropping new ones"
                    );
                }
                continue;
            }
            match kind {
                "PipeWire:Interface:Node" => self.update_node(id, info),
                "PipeWire:Interface:Client" => self.update_client(id, info),
                _ => self.update_link(id, info),
            }
        }
    }

    fn update_node(&mut self, id: u64, info: &Value) {
        let node = self.nodes.entry(id).or_default();
        if let Some(props) = info.get("props") {
            node.media_class = text(props, "media.class");
            node.client_id = number(props, "client.id");
        }
    }

    fn update_client(&mut self, id: u64, info: &Value) {
        let client = self.clients.entry(id).or_default();
        if let Some(props) = info.get("props") {
            client.name = text(props, "application.name");
            client.pid =
                number(props, "application.process.id").and_then(|n| u32::try_from(n).ok());
            client.binary = text(props, "application.process.binary");
            client.portal_app_id =
                text(props, "pipewire.access.portal.app_id").filter(|id| !id.is_empty());
        }
    }

    fn update_link(&mut self, id: u64, info: &Value) {
        let link = self.links.entry(id).or_default();
        link.output = number(info, "output-node-id").or(link.output);
        link.input = number(info, "input-node-id").or(link.input);
        if let Some(state) = text(info, "state") {
            link.state = Some(state);
        }
    }

    /// Streams reading a sensor now, ascending by node id.
    #[must_use]
    pub fn uses(&self) -> Vec<SensorUse> {
        let mut found: Vec<SensorUse> = Vec::new();
        for link in self.links.values() {
            if !matches!(link.state.as_deref(), Some("active" | "paused")) {
                continue;
            }
            let (Some(source_id), Some(stream_id)) = (link.output, link.input) else {
                continue;
            };
            let (Some(source), Some(stream)) =
                (self.nodes.get(&source_id), self.nodes.get(&stream_id))
            else {
                continue;
            };
            let kind = match (stream.media_class.as_deref(), source.media_class.as_deref()) {
                (Some("Stream/Input/Audio"), Some("Audio/Source")) => SensorKind::Microphone,
                (Some("Stream/Input/Video"), Some("Video/Source")) => {
                    if self
                        .binary_of(source)
                        .is_some_and(|b| b.starts_with("xdg-desktop-portal"))
                    {
                        SensorKind::Screen
                    } else {
                        SensorKind::Camera
                    }
                }
                _ => continue,
            };
            if found.iter().any(|u| u.node == stream_id && u.kind == kind) {
                continue;
            }
            let client = stream.client_id.and_then(|c| self.clients.get(&c));
            found.push(SensorUse {
                kind,
                node: stream_id,
                portal_app_id: client.and_then(|c| c.portal_app_id.clone()),
                pid: client.and_then(|c| c.pid),
                binary: client.and_then(|c| c.binary.clone()),
                name: client.and_then(|c| c.name.clone()),
            });
        }
        found.sort_by_key(|u| u.node);
        found
    }

    fn binary_of(&self, node: &Node) -> Option<&str> {
        self.clients.get(&node.client_id?)?.binary.as_deref()
    }
}

/// Drains every complete top-level JSON array from `buffer`; a partial one stays.
/// Bytes outside arrays and arrays that do not parse are dropped.
pub fn parse_stream(buffer: &mut Vec<u8>) -> Vec<Vec<Value>> {
    let mut arrays = Vec::new();
    let mut consumed = 0;
    loop {
        let rest = &buffer[consumed..];
        let Some(start) = rest.iter().position(|&b| b == b'[') else {
            consumed = buffer.len();
            break;
        };
        let Some(end) = array_end(&rest[start..]) else {
            consumed += start;
            break;
        };
        if let Ok(array) = serde_json::from_slice::<Vec<Value>>(&rest[start..start + end]) {
            arrays.push(array);
        }
        consumed += start + end;
    }
    buffer.drain(..consumed);
    arrays
}

/// Length of the array that opens `bytes[0]`, when it closes inside `bytes`.
fn array_end(bytes: &[u8]) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (index, &byte) in bytes.iter().enumerate() {
        if in_string {
            match (escaped, byte) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => depth += 1,
            b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(index + 1);
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDLE: &str = include_str!("../tests/data/pw-dump-idle.json");
    const MICROPHONE: &str = include_str!("../tests/data/pw-dump-microphone.json");
    const CAMERA: &str = include_str!("../tests/data/pw-dump-camera.json");
    const SCREEN: &str = include_str!("../tests/data/pw-dump-screen.json");
    const FLATPAK: &str = include_str!("../tests/data/pw-dump-flatpak-client.json");

    fn graph_of(json: &str) -> Graph {
        let objects: Vec<Value> = serde_json::from_str(json).unwrap();
        let mut graph = Graph::default();
        graph.apply(&objects);
        graph
    }

    fn parse(json: &str) -> Vec<Value> {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn an_idle_graph_has_no_use() {
        assert!(graph_of(IDLE).uses().is_empty());
    }

    #[test]
    fn a_linked_input_stream_is_a_microphone() {
        let uses = graph_of(MICROPHONE).uses();
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0].kind, SensorKind::Microphone);
        assert_eq!(uses[0].node, 50);
        assert_eq!(uses[0].pid, Some(4301));
        assert_eq!(uses[0].binary.as_deref(), Some("recorder"));
        assert_eq!(uses[0].name.as_deref(), Some("Recorder"));
    }

    #[test]
    fn a_paused_link_to_a_camera_is_a_camera_with_a_textual_pid() {
        let uses = graph_of(CAMERA).uses();
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0].kind, SensorKind::Camera);
        assert_eq!(uses[0].pid, Some(4402));
    }

    #[test]
    fn an_internal_stream_is_ignored() {
        let internal = MICROPHONE.replace("Stream/Input/Audio", "Stream/Input/Audio/Internal");
        assert!(graph_of(&internal).uses().is_empty());
    }

    #[test]
    fn a_stream_from_a_portal_source_is_a_screen() {
        let uses = graph_of(SCREEN).uses();
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0].kind, SensorKind::Screen);
        assert_eq!(uses[0].binary.as_deref(), Some("sharer"));
    }

    #[test]
    fn a_flatpak_client_carries_its_application_id_and_no_pid() {
        let uses = graph_of(FLATPAK).uses();
        assert_eq!(uses[0].portal_app_id.as_deref(), Some("com.example.Chat"));
        // The sandbox pid is reported as is; the consumer must not resolve it.
        assert_eq!(uses[0].pid, Some(209));
    }

    #[test]
    fn removing_the_link_removes_the_use() {
        let mut graph = graph_of(MICROPHONE);
        assert_eq!(graph.uses().len(), 1);
        graph.apply(&parse(r#"[{"id":60,"info":null}]"#));
        assert!(graph.uses().is_empty());
    }

    #[test]
    fn an_inactive_link_is_not_a_use() {
        let mut graph = graph_of(MICROPHONE);
        graph.apply(&parse(
            r#"[{"id":60,"type":"PipeWire:Interface:Link","info":{"state":"init"}}]"#,
        ));
        assert!(graph.uses().is_empty());
    }

    #[test]
    fn the_graph_stops_growing_at_its_cap() {
        let mut graph = Graph::default();
        let objects: Vec<Value> = (0..MAX_OBJECTS as u64 + 50)
            .map(|id| {
                serde_json::json!({"id": id, "type": "PipeWire:Interface:Node", "info": {"props": {}}})
            })
            .collect();
        graph.apply(&objects);
        assert_eq!(graph.len(), MAX_OBJECTS);
    }

    #[test]
    fn parse_stream_returns_complete_arrays_and_keeps_the_rest() {
        let text = format!("{MICROPHONE}\n{CAMERA}\n");
        let bytes = text.as_bytes();
        for cut in [1, 17, MICROPHONE.len() + 5, bytes.len() - 3] {
            let mut buffer = bytes[..cut].to_vec();
            let mut arrays = parse_stream(&mut buffer);
            buffer.extend_from_slice(&bytes[cut..]);
            arrays.extend(parse_stream(&mut buffer));
            assert_eq!(arrays.len(), 2, "cut at {cut}");
            assert_eq!(arrays[0].len(), 4);
            assert!(buffer.iter().all(u8::is_ascii_whitespace));
        }
    }

    #[test]
    fn parse_stream_ignores_brackets_inside_strings_and_garbage() {
        let mut buffer =
            br#"noise [{"id":1,"info":{"props":{"node.name":"a]b\"["}}}] tail"#.to_vec();
        let arrays = parse_stream(&mut buffer);
        assert_eq!(arrays.len(), 1);
        assert!(buffer.is_empty());
    }
}
