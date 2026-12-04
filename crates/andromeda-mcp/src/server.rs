//! The stdio loop (T09 §4.1, §4.8).

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Value, json};

use crate::ControlApi;
use crate::protocol::{
    INVALID_PARAMS, Incoming, METHOD_NOT_FOUND, NOT_INITIALIZED, error, negotiate, parse, result,
};

/// What one tool call can see.
pub struct CallContext<'a> {
    pub api: &'a dyn ControlApi,
    pub config: &'a Config,
    /// The negotiated protocol version (`structuredContent` only with
    /// `2025-06-18`).
    pub protocol: &'static str,
    /// Set when the client cancelled the call; long-running tools poll it.
    pub cancelled: &'a AtomicBool,
}

/// A tool's handler: arguments (always a JSON object) to an MCP
/// `CallToolResult`.
pub type Handler = fn(&CallContext<'_>, &Value) -> Value;

/// One tool the server offers.
#[derive(Clone)]
pub struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
    pub read_only: bool,
    pub handler: Handler,
}

impl std::fmt::Debug for Tool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Tool")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Tool {
    /// The `tools/list` entry. No `outputSchema`: LISA validates
    /// `structuredContent` against it and fails the call on any mismatch
    /// (T09 §3).
    fn listing(&self) -> Value {
        json!({
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
            "annotations": {"readOnlyHint": self.read_only},
        })
    }
}

/// Server configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// `serverInfo.version`.
    pub version: String,
    /// `ANDROMEDA_SESSION` of the LISA process, when it is a single-session
    /// process (heartbeat, prompt, channel).
    pub session: Option<String>,
    /// Gateway and web token values to redact from every result (T09 §4.7).
    pub tokens: Vec<String>,
    /// The tools offered.
    pub tools: Vec<Tool>,
}

const INSTRUCTIONS: &str = "Andromeda system tools. Read the andromeda-system skill before changing \
the system. Human confirmation happens only in the Andromeda console or the host app, never in chat.";

type Writer = Arc<Mutex<Box<dyn Write + Send>>>;

fn send(writer: &Writer, message: &Value) {
    let mut line = message.to_string();
    line.push('\n');
    let mut out = writer.lock().unwrap_or_else(PoisonError::into_inner);
    let _ = out.write_all(line.as_bytes());
    let _ = out.flush();
}

/// Serves MCP on `input`/`output` until `input` ends.
///
/// # Errors
/// Returns the I/O error when `input` cannot be read.
pub fn serve(
    input: impl BufRead,
    output: impl Write + Send + 'static,
    config: Config,
    api: &Arc<dyn ControlApi>,
) -> std::io::Result<()> {
    let writer: Writer = Arc::new(Mutex::new(Box::new(output)));
    let config = Arc::new(config);
    let in_flight: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>> = Arc::default();
    let mut protocol: Option<&'static str> = None;
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        match parse(&line) {
            Incoming::Invalid { id, code, message } => send(&writer, &error(&id, code, &message)),
            Incoming::Notification { method, params } => {
                if method == "notifications/cancelled"
                    && let Some(id) = params.get("requestId")
                    && let Some(flag) = in_flight
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(&id.to_string())
                {
                    flag.store(true, Ordering::SeqCst);
                }
            }
            Incoming::Request { id, method, params } => match method.as_str() {
                "initialize" => {
                    let version = negotiate(params.get("protocolVersion").and_then(Value::as_str));
                    protocol = Some(version);
                    send(
                        &writer,
                        &result(
                            &id,
                            &json!({
                                "protocolVersion": version,
                                "capabilities": {"tools": {"listChanged": false}},
                                "serverInfo": {"name": "andromeda", "version": config.version},
                                "instructions": INSTRUCTIONS,
                            }),
                        ),
                    );
                }
                "ping" => send(&writer, &result(&id, &json!({}))),
                _ if protocol.is_none() => send(
                    &writer,
                    &error(&id, NOT_INITIALIZED, "the server has not been initialized"),
                ),
                "tools/list" => {
                    let tools: Vec<Value> = config.tools.iter().map(Tool::listing).collect();
                    send(&writer, &result(&id, &json!({"tools": tools})));
                }
                "tools/call" => call(
                    &writer,
                    &config,
                    api,
                    &in_flight,
                    protocol.unwrap_or(crate::PROTOCOL_VERSIONS[0]),
                    id,
                    &params,
                ),
                _ => send(&writer, &error(&id, METHOD_NOT_FOUND, "method not found")),
            },
        }
    }
    // Stdin closed: LISA has gone. Cancel whatever is still running so
    // long-running tools stop waiting (T09 §4.8).
    for flag in in_flight
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .values()
    {
        flag.store(true, Ordering::SeqCst);
    }
    Ok(())
}

fn call(
    writer: &Writer,
    config: &Arc<Config>,
    api: &Arc<dyn ControlApi>,
    in_flight: &Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
    protocol: &'static str,
    id: Value,
    params: &Value,
) {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        send(
            writer,
            &error(&id, INVALID_PARAMS, "tools/call needs a tool name"),
        );
        return;
    };
    let arguments = match params.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(value @ Value::Object(_)) => value.clone(),
        Some(_) => {
            send(
                writer,
                &error(&id, INVALID_PARAMS, "arguments must be an object"),
            );
            return;
        }
    };
    let Some(tool) = config.tools.iter().find(|tool| tool.name == name).cloned() else {
        send(
            writer,
            &error(&id, INVALID_PARAMS, &format!("unknown tool {name:?}")),
        );
        return;
    };
    let flag = Arc::new(AtomicBool::new(false));
    let key = id.to_string();
    in_flight
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key.clone(), Arc::clone(&flag));
    let writer = Arc::clone(writer);
    let config = Arc::clone(config);
    let api = Arc::clone(api);
    let in_flight = Arc::clone(in_flight);
    std::thread::spawn(move || {
        let context = CallContext {
            api: api.as_ref(),
            config: &config,
            protocol,
            cancelled: &flag,
        };
        let outcome = (tool.handler)(&context, &arguments);
        in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
        // A cancelled request gets no response (MCP cancellation rules).
        if !flag.load(Ordering::SeqCst) {
            send(&writer, &result(&id, &outcome));
        }
    });
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::time::Duration;

    use super::*;
    use crate::{ApiError, Method};

    struct NoApi;

    impl ControlApi for NoApi {
        fn request(&self, _: Method, _: &str, _: Option<&Value>) -> Result<Value, ApiError> {
            Err(ApiError {
                status: None,
                code: None,
                message: "no daemon in this test".into(),
                details: None,
            })
        }
    }

    /// Shared output buffer.
    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Sink {
        fn messages(&self) -> Vec<Value> {
            String::from_utf8(self.0.lock().unwrap().clone())
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }

    fn echo(context: &CallContext<'_>, arguments: &Value) -> Value {
        json!({"content": [{"type": "text", "text": arguments.to_string()}], "isError": false, "protocol": context.protocol})
    }

    fn slow(context: &CallContext<'_>, _: &Value) -> Value {
        while !context.cancelled.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        json!({"content": [], "isError": false})
    }

    fn config(tools: Vec<Tool>) -> Config {
        Config {
            version: "0.2.0".into(),
            session: None,
            tokens: Vec::new(),
            tools,
        }
    }

    fn tool(name: &'static str, handler: Handler) -> Tool {
        Tool {
            name,
            description: "test",
            input_schema: json!({"type": "object", "additionalProperties": false, "properties": {}}),
            read_only: true,
            handler,
        }
    }

    /// Input that pauses before reporting end of file, the way LISA keeps
    /// stdin open while calls run.
    struct DelayedEof {
        inner: Cursor<Vec<u8>>,
        paused: bool,
    }

    impl std::io::Read for DelayedEof {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let read = self.inner.read(buf)?;
            if read == 0 && !self.paused {
                self.paused = true;
                std::thread::sleep(Duration::from_millis(200));
            }
            Ok(read)
        }
    }

    fn run(lines: &[&str], tools: Vec<Tool>) -> Vec<Value> {
        let sink = Sink::default();
        let input = std::io::BufReader::new(DelayedEof {
            inner: Cursor::new(format!("{}\n", lines.join("\n")).into_bytes()),
            paused: false,
        });
        let api: Arc<dyn ControlApi> = Arc::new(NoApi);
        serve(input, sink.clone(), config(tools), &api).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        sink.messages()
    }

    const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"lisa","version":"0.1.0"}}}"#;

    /// T09 §4.1, the `initialize` response, locked.
    #[test]
    fn initialize_answers_as_documented() {
        let messages = run(&[INIT], vec![]);
        assert_eq!(
            messages[0],
            json!({"jsonrpc":"2.0","id":1,"result":{
                "protocolVersion":"2025-06-18",
                "capabilities":{"tools":{"listChanged":false}},
                "serverInfo":{"name":"andromeda","version":"0.2.0"},
                "instructions":"Andromeda system tools. Read the andromeda-system skill before changing the system. Human confirmation happens only in the Andromeda console or the host app, never in chat."}})
        );
        let older = run(
            &[
                r#"{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            ],
            vec![],
        );
        assert_eq!(older[0]["result"]["protocolVersion"], "2025-03-26");
        let unknown = run(
            &[
                r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
            ],
            vec![],
        );
        assert_eq!(unknown[0]["result"]["protocolVersion"], "2025-06-18");
    }

    #[test]
    fn the_protocol_surface_is_small_and_strict() {
        let messages = run(
            &[
                r#"{"jsonrpc":"2.0","id":0,"method":"tools/list"}"#,
                r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
                INIT,
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                "{garbage",
                r#"[{"jsonrpc":"2.0","id":3,"method":"ping"}]"#,
                r#"{"jsonrpc":"2.0","id":4,"method":"resources/list"}"#,
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/list"}"#,
                r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"nope"}}"#,
                r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo","arguments":[1]}}"#,
            ],
            vec![tool("echo", echo)],
        );
        let by_id = |id: Value| messages.iter().find(|m| m["id"] == id).cloned().unwrap();
        assert_eq!(
            by_id(json!(0))["error"]["code"],
            -32002,
            "nothing but ping before initialize"
        );
        assert_eq!(by_id(json!(1))["result"], json!({}));
        assert_eq!(
            messages
                .iter()
                .filter(|m| m["id"].is_null())
                .map(|m| m["error"]["code"].clone())
                .collect::<Vec<_>>(),
            [json!(-32700), json!(-32600)],
            "a parse error and a batch are answered, the server keeps going"
        );
        assert_eq!(by_id(json!(4))["error"]["code"], -32601);
        assert_eq!(
            by_id(json!(5))["result"]["tools"],
            json!([{"name":"echo","description":"test","inputSchema":{"type":"object","additionalProperties":false,"properties":{}},"annotations":{"readOnlyHint":true}}])
        );
        assert!(
            by_id(json!(5))["result"]["tools"][0]
                .get("outputSchema")
                .is_none()
        );
        assert_eq!(by_id(json!(6))["error"]["code"], -32602);
        assert_eq!(by_id(json!(7))["error"]["code"], -32602);
    }

    #[test]
    fn calls_run_and_answer_with_the_same_id() {
        let messages = run(
            &[
                INIT,
                r#"{"jsonrpc":"2.0","id":"x-9","method":"tools/call","params":{"name":"echo","arguments":{"a":1}}}"#,
            ],
            vec![tool("echo", echo)],
        );
        let answer = messages.iter().find(|m| m["id"] == "x-9").unwrap();
        assert_eq!(answer["result"]["content"][0]["text"], "{\"a\":1}");
        assert_eq!(answer["result"]["protocol"], "2025-06-18");
    }

    #[test]
    fn a_cancelled_call_gets_no_response_and_eof_cancels_the_rest() {
        let messages = run(
            &[
                INIT,
                r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"slow"}}"#,
                r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":10}}"#,
                r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"slow"}}"#,
            ],
            vec![tool("slow", slow)],
        );
        assert!(
            messages.iter().all(|m| m["id"] != 10 && m["id"] != 11),
            "{messages:?}"
        );
    }
}
