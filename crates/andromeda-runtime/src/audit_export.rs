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
//!   break the chain. A `kinds` filter leaves gaps, and a run that may
//!   cross a quarantine skips sequence numbers: `chain_verifiable` is then
//!   `false`.
//! - **CSV**: `seq,ts,kind,principal,session,call,change,generation,summary,data_json`
//!   (RFC 4180 quoting), then an end row: `seq` empty, `ts` the export's
//!   time, `kind` `export_end`, `data_json` the same object as NDJSON's
//!   `export_end` (its `sha256` covers every byte before that row). A text
//!   cell that a spreadsheet would read as a formula (it starts with `=`,
//!   `+`, `-`, `@`, a tab or a CR) gets a leading `'`: the kernel renders
//!   the summary, but from the action, whose command and paths the harness
//!   chose.
//!
//! Every stored line in the range is either exported or ends the export:
//! one that is not a readable record is never skipped
//! ([`Published::each_record`]). An error after the stream has started
//! sends what was read, then the error, and no end line: an export without
//! `export_end`, in either format, is incomplete.

use andromeda_core::audit::previous_line_hash;
use andromeda_core::encoding::hex;
use andromeda_core::{AuditRecord, Principal};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::sync::mpsc;

use crate::audit::{AuditError, AuditLog, AuditQuery, Published};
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
    let unavailable = |e: AuditError| WireError {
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
        let mut out = Writer::new(tx, &req);
        match stream(&published, &req, now, &mut out) {
            Ok(()) => out.finish(&req, now),
            Err(e) => out.fail(e.to_string()),
        }
    });
    Ok(Export {
        content_type,
        chunks: rx,
    })
}

/// Read the selected records into `out`. Blocking I/O.
fn stream(
    published: &Published,
    req: &ExportRequest,
    now: DateTime<Utc>,
    out: &mut Writer,
) -> Result<(), AuditError> {
    out.resumes = published.quarantine_resumes()?;
    published.each_record(req.from_seq.unwrap_or(1), |record, line| {
        if req.to_seq.is_some_and(|to| record.seq > to) {
            return false;
        }
        out.offer(req, now, record, line)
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
    /// `kinds`, built once.
    kinds: AuditQuery,
    /// [`Published::quarantine_resumes`].
    resumes: Vec<u64>,
    records: u64,
    last: Option<(u64, String)>,
    /// The receiver went away.
    closed: bool,
}

impl Writer {
    fn new(tx: mpsc::Sender<Result<Vec<u8>, String>>, req: &ExportRequest) -> Self {
        Self {
            tx,
            format: req.format,
            buf: Vec::with_capacity(CHUNK),
            hash: Sha256::new(),
            started: false,
            headed: false,
            kinds: AuditQuery {
                kinds: req.kinds.clone(),
                ..AuditQuery::default()
            },
            resumes: Vec::new(),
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
                // A quarantine after the first record that `to_seq` does
                // not rule out: the run may skip numbers there, which the
                // online `audit verify` reads as a break (#272 review).
                // `until` is not known to stop before it.
                let crosses = first.is_some_and(|f| {
                    self.resumes
                        .iter()
                        .any(|r| *r > f.seq && req.to_seq.is_none_or(|to| *r <= to))
                });
                let line = json!({"export": {
                    "v": 1,
                    "generated_at": now,
                    "filters": req.filters(),
                    "first_seq": first.map(|r| r.seq),
                    "anchor_prev": first.map(|r| r.prev.clone()),
                    "chain_verifiable": req.kinds.is_empty() && !crosses,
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

    /// One stored record and its line; whether to read on.
    fn offer(
        &mut self,
        req: &ExportRequest,
        now: DateTime<Utc>,
        record: &AuditRecord,
        line: &[u8],
    ) -> bool {
        if self.closed {
            return false;
        }
        if !self.started {
            if req.since.is_some_and(|s| record.ts < s) {
                return true;
            }
            self.started = true;
        }
        if req.until.is_some_and(|u| record.ts >= u) {
            return false;
        }
        if !self.kinds.matches(record) {
            return true;
        }
        self.header(req, now, Some(record));
        match self.format {
            Format::Ndjson => {
                self.write(line);
                self.write(b"\n");
            }
            Format::Csv => {
                let row = csv_row(record);
                self.write(row.as_bytes());
            }
        }
        self.records += 1;
        self.last = Some((record.seq, previous_line_hash(line)));
        !self.closed
    }

    /// The end line (NDJSON) or end row (CSV): the export is complete.
    fn finish(mut self, req: &ExportRequest, now: DateTime<Utc>) {
        self.header(req, now, None);
        let end = json!({
            "records": self.records,
            "last_seq": self.last.as_ref().map(|(s, _)| s),
            "last_hash": self.last.as_ref().map(|(_, h)| h),
            "sha256": hex::encode(&self.hash.clone().finalize()),
        });
        match self.format {
            Format::Ndjson => self.line(&json!({ "export_end": end }).to_string()),
            Format::Csv => {
                let row = csv_end_row(now, &end);
                self.write(row.as_bytes());
            }
        }
        self.flush();
    }

    /// What was read, then the error; no end line.
    fn fail(mut self, message: String) {
        self.flush();
        if !self.closed {
            let _ = self.tx.blocking_send(Err(message));
        }
    }
}

/// One CSV row, RFC 4180, CRLF-terminated.
fn csv_row(r: &AuditRecord) -> String {
    let id = |v: Option<String>| v.unwrap_or_default();
    let principal = serde_json::to_value(r.principal)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    csv_line(&[
        r.seq.to_string(),
        csv_ts(r.ts),
        r.kind.clone(),
        principal,
        id(r.session.map(|s| s.to_string())),
        id(r.call.map(|c| c.to_string())),
        id(r.change.map(|c| c.to_string())),
        id(r.generation.map(|g| g.to_string())),
        r.summary.clone(),
        r.data.to_string(),
    ])
}

/// The CSV end row (#272 review: a CSV cut short must look cut short):
/// `seq` empty, `ts` the export's time, `kind` `export_end`, `data_json`
/// the end object.
fn csv_end_row(now: DateTime<Utc>, end: &Value) -> String {
    let empty = String::new;
    csv_line(&[
        empty(),
        csv_ts(now),
        "export_end".to_owned(),
        empty(),
        empty(),
        empty(),
        empty(),
        empty(),
        empty(),
        end.to_string(),
    ])
}

fn csv_ts(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
}

fn csv_line(cells: &[String; 10]) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Every formula lead (`=`, `+`, `-`, `@`, tab, CR) is defused, and
    /// only at the start of the cell (#272 review: only `=` was tested).
    #[test]
    fn every_formula_lead_is_defused() {
        for (raw, cell) in [
            ("=1+1", "'=1+1"),
            ("+1", "'+1"),
            ("-1", "'-1"),
            ("@SUM(A1)", "'@SUM(A1)"),
            ("\tx", "'\tx"),
            ("\rx", "\"'\rx\""),
            ("a=1", "a=1"),
            ("1-2", "1-2"),
            ("{\"a\":1}", "\"{\"\"a\"\":1}\""),
        ] {
            assert_eq!(csv_cell(raw), cell, "{raw:?}");
        }
    }

    /// The reading stops once the receiver has gone (T03 §4.8): `offer`
    /// says to stop after the first chunk that cannot be sent.
    #[test]
    fn the_reading_stops_when_the_receiver_goes() {
        let (tx, rx) = mpsc::channel(16);
        drop(rx);
        let req = ExportRequest::parse(br#"{"format":"ndjson"}"#).unwrap();
        let now = "2026-12-04T00:00:00Z".parse().unwrap();
        let mut out = Writer::new(tx, &req);
        let line = serde_json::to_vec(&json!({
            "v": 1, "seq": 1, "ts": now, "prev": andromeda_core::audit::GENESIS_HASH,
            "kind": "service.started", "principal": "kernel", "session": null,
            "call": null, "change": null, "generation": null, "summary": "",
            "data": {"pad": "x".repeat(1000)},
        }))
        .unwrap();
        let record: AuditRecord = serde_json::from_slice(&line).unwrap();
        let mut offered = 0;
        while out.offer(&req, now, &record, &line) {
            offered += 1;
            assert!(offered < 1000, "still reading after the receiver left");
        }
        assert!(offered * line.len() < 2 * CHUNK, "{offered}");
        assert!(!out.offer(&req, now, &record, &line), "and stays stopped");
    }
}
