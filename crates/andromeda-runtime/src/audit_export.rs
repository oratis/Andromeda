//! `POST /v2/audit/export` (T03 §4.8; T03-14): operator and host only,
//! allowed during an emergency stop. `audit.exported` is written (synced)
//! first; then the records stream, read off the async threads.
//!
//! - **NDJSON**: a header line
//!   `{"export":{"v":1,"generated_at","filters","first_seq","anchor_prev","chain_verifiable"}}`,
//!   then the stored record lines **byte for byte**, then
//!   `{"export_end":{"records","last_seq","last_hash","sha256"}}`, where
//!   `sha256` covers every byte before that line and `last_hash` is what
//!   the next record's `prev` would be. Without a `kinds` filter the
//!   records are one unbroken run of the chain: `anchor_prev` is the first
//!   one's `prev`, each `prev` is the hash of the line before, and the
//!   export can be checked offline. `since` and `until` select a
//!   contiguous run (from the first record at or after `since` to the
//!   first at or after `until`), so a clock set back inside it does not
//!   break the chain. A `kinds` filter leaves gaps: `chain_verifiable` is
//!   then `false`.
//! - **CSV**: `seq,ts,kind,principal,session,call,change,generation,summary,data_json`
//!   (RFC 4180 quoting). A text cell that a spreadsheet would read as a
//!   formula (it starts with `=`, `+`, `-`, `@`, a tab or a CR) gets a
//!   leading `'`: the summary is the harness's text.
//!
//! A read error after the stream has started ends it without the end line:
//! an export without `export_end` is incomplete.

use andromeda_core::audit::previous_line_hash;
use andromeda_core::encoding::hex;
use andromeda_core::{AuditRecord, Principal};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::sync::mpsc;

use crate::audit::{AuditLog, AuditQuery};
use crate::audit_wire::{MAX_KINDS, bad, forbidden, valid_kind};
use crate::sessions::wire::WireError;
use crate::{AuditEvent, Durability};

/// Bytes gathered before a chunk is sent.
const CHUNK: usize = 64 * 1024;

/// `format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Ndjson,
    Csv,
}

/// The request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportRequest {
    pub format: Format,
    #[serde(default)]
    pub since: Option<DateTime<Utc>>,
    #[serde(default)]
    pub until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub kinds: Vec<String>,
    #[serde(default)]
    pub from_seq: Option<u64>,
    #[serde(default)]
    pub to_seq: Option<u64>,
}

impl ExportRequest {
    /// The body, checked.
    ///
    /// # Errors
    /// 400: it does not parse, or names an invalid kind, more than
    /// [`MAX_KINDS`] kinds, `since` after `until` or `from_seq` after
    /// `to_seq`.
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = serde_json::from_slice(body).map_err(|e| {
            bad(
                "invalid_body",
                format!("the request body does not parse: {e}"),
            )
        })?;
        if r.kinds.len() > MAX_KINDS {
            return Err(bad(
                "too_many_values",
                format!("kinds: at most {MAX_KINDS} values"),
            ));
        }
        if !r.kinds.iter().all(|k| valid_kind(k)) {
            return Err(bad(
                "invalid_value",
                "kinds: event names or prefixes like call.*",
            ));
        }
        if let (Some(a), Some(b)) = (r.since, r.until)
            && a > b
        {
            return Err(bad("since_after_until", "since is after until"));
        }
        if let (Some(a), Some(b)) = (r.from_seq, r.to_seq)
            && a > b
        {
            return Err(bad("from_after_to", "from_seq is after to_seq"));
        }
        Ok(r)
    }

    fn filters(&self) -> Value {
        json!({"since": self.since, "until": self.until, "kinds": self.kinds,
               "from_seq": self.from_seq, "to_seq": self.to_seq})
    }
}

/// A started export: the content type and its body in chunks. The
/// receiver may be dropped at any time; the reading stops.
#[derive(Debug)]
pub struct Export {
    pub content_type: &'static str,
    pub chunks: mpsc::Receiver<Result<Vec<u8>, String>>,
}

/// `POST /v2/audit/export` for `by`.
///
/// # Errors
/// 403 for any principal but operator and host; 400 for the body; 503
/// when `audit.exported` cannot be written (nothing is exported
/// unrecorded) or the log cannot be read.
pub async fn export(
    by: Principal,
    body: &[u8],
    audit: &AuditLog,
    now: DateTime<Utc>,
) -> Result<Export, WireError> {
    if !matches!(by, Principal::Operator | Principal::Host) {
        return Err(forbidden(
            "only an operator or the host exports the audit log",
        ));
    }
    let req = ExportRequest::parse(body)?;
    let unavailable = |e: crate::audit::AuditError| WireError {
        status: 503,
        code: "storage_unavailable",
        message: e.to_string(),
        details: None,
    };
    let mut event = AuditEvent::new(
        "audit.exported",
        by,
        format!("audit exported ({})", format_name(req.format)),
    );
    event.data = json!({"format": req.format, "filters": req.filters(), "by": by});
    audit
        .append(event, Durability::Sync, now)
        .await
        .map_err(unavailable)?;
    let published = audit.published().await.map_err(unavailable)?;
    let (tx, rx) = mpsc::channel(16);
    let content_type = match req.format {
        Format::Ndjson => "application/x-ndjson",
        Format::Csv => "text/csv",
    };
    tokio::task::spawn_blocking(move || {
        let mut out = Writer::new(tx, req.format);
        let read = published.each_line(req.from_seq.unwrap_or(1), |seq, line| {
            if req.to_seq.is_some_and(|to| seq > to) {
                return false;
            }
            out.offer(&req, now, seq, line)
        });
        match read {
            Ok(()) => out.finish(&req, now),
            Err(e) => {
                let _ = out.tx.blocking_send(Err(e.to_string()));
            }
        }
    });
    Ok(Export {
        content_type,
        chunks: rx,
    })
}

fn format_name(format: Format) -> &'static str {
    match format {
        Format::Ndjson => "ndjson",
        Format::Csv => "csv",
    }
}

/// The stream being written: chunking, the running sha256, the selection.
struct Writer {
    tx: mpsc::Sender<Result<Vec<u8>, String>>,
    format: Format,
    buf: Vec<u8>,
    hash: Sha256,
    /// `since` reached: the run has started.
    started: bool,
    /// The header is out (NDJSON) or the column row (CSV).
    headed: bool,
    records: u64,
    last: Option<(u64, String)>,
    /// The receiver went away.
    closed: bool,
}

impl Writer {
    fn new(tx: mpsc::Sender<Result<Vec<u8>, String>>, format: Format) -> Self {
        Self {
            tx,
            format,
            buf: Vec::with_capacity(CHUNK),
            hash: Sha256::new(),
            started: false,
            headed: false,
            records: 0,
            last: None,
            closed: false,
        }
    }

    fn write(&mut self, bytes: &[u8]) {
        self.hash.update(bytes);
        self.buf.extend_from_slice(bytes);
        if self.buf.len() >= CHUNK {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if self.buf.is_empty() || self.closed {
            return;
        }
        let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(CHUNK));
        if self.tx.blocking_send(Ok(chunk)).is_err() {
            self.closed = true;
        }
    }

    fn header(&mut self, req: &ExportRequest, now: DateTime<Utc>, first: Option<&AuditRecord>) {
        if self.headed {
            return;
        }
        self.headed = true;
        match self.format {
            Format::Ndjson => {
                let line = json!({"export": {
                    "v": 1,
                    "generated_at": now,
                    "filters": req.filters(),
                    "first_seq": first.map(|r| r.seq),
                    "anchor_prev": first.map(|r| r.prev.clone()),
                    "chain_verifiable": req.kinds.is_empty(),
                }});
                self.line(&line.to_string());
            }
            Format::Csv => {
                self.write(
                    b"seq,ts,kind,principal,session,call,change,generation,summary,data_json\r\n",
                );
            }
        }
    }

    fn line(&mut self, text: &str) {
        self.write(text.as_bytes());
        self.write(b"\n");
    }

    /// One stored line; whether to read on.
    fn offer(&mut self, req: &ExportRequest, now: DateTime<Utc>, seq: u64, line: &[u8]) -> bool {
        if self.closed {
            return false;
        }
        let Ok(record) = serde_json::from_slice::<AuditRecord>(line) else {
            return true;
        };
        if !self.started {
            if req.since.is_some_and(|s| record.ts < s) {
                return true;
            }
            self.started = true;
        }
        if req.until.is_some_and(|u| record.ts >= u) {
            return false;
        }
        let only_kinds = AuditQuery {
            kinds: req.kinds.clone(),
            ..AuditQuery::default()
        };
        if !only_kinds.matches(&record) {
            return true;
        }
        self.header(req, now, Some(&record));
        match self.format {
            Format::Ndjson => {
                self.write(line);
                self.write(b"\n");
            }
            Format::Csv => {
                let row = csv_row(&record);
                self.write(row.as_bytes());
            }
        }
        self.records += 1;
        self.last = Some((seq, previous_line_hash(line)));
        !self.closed
    }

    fn finish(mut self, req: &ExportRequest, now: DateTime<Utc>) {
        self.header(req, now, None);
        if self.format == Format::Ndjson {
            let sha = hex::encode(&self.hash.clone().finalize());
            let end = json!({"export_end": {
                "records": self.records,
                "last_seq": self.last.as_ref().map(|(s, _)| s),
                "last_hash": self.last.as_ref().map(|(_, h)| h),
                "sha256": sha,
            }});
            self.line(&end.to_string());
        }
        self.flush();
    }
}

/// One CSV row, RFC 4180, CRLF-terminated.
fn csv_row(r: &AuditRecord) -> String {
    let id = |v: Option<String>| v.unwrap_or_default();
    let principal = serde_json::to_value(r.principal)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    let cells = [
        r.seq.to_string(),
        r.ts.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
        r.kind.clone(),
        principal,
        id(r.session.map(|s| s.to_string())),
        id(r.call.map(|c| c.to_string())),
        id(r.change.map(|c| c.to_string())),
        id(r.generation.map(|g| g.to_string())),
        r.summary.clone(),
        r.data.to_string(),
    ];
    let mut row = cells
        .iter()
        .map(|c| csv_cell(c))
        .collect::<Vec<_>>()
        .join(",");
    row.push_str("\r\n");
    row
}

/// A cell, quoted when it must be; one a spreadsheet would take for a
/// formula is defused with a leading `'`.
fn csv_cell(value: &str) -> String {
    let defused = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{value}")
    } else {
        value.to_owned()
    };
    if defused.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", defused.replace('"', "\"\""))
    } else {
        defused
    }
}
