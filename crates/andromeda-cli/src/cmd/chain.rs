//! The audit chain check of `andromeda audit verify` (F06 §3.5) over an
//! NDJSON export (T03 §4.8, F06 §3.6): the header line, the stored record
//! lines byte for byte, the end line. Fed one line at a time, it keeps only
//! the previous line's hash, so a log of any length is checked in constant
//! memory.
//!
//! - Every record: it parses as an `AuditRecord` v1 (`parse_error`
//!   otherwise, and the chain goes on with that line's hash), its `seq` is
//!   the next one (`seq_duplicate`, `seq_gap`), and its `prev` is the
//!   sha256 of the line before it without the `\n` (`chain_broken`). Time
//!   going back and kinds this CLI does not know are counted as warnings.
//! - The first record chains to the header's `anchor_prev`; seq 1 to 64
//!   zeros. A start past seq 1 is `anchored` (pruned before it): what came
//!   before is the anchor's word, which an export cannot show.
//! - The export: a header of version 1 that says the chain is verifiable
//!   (no `kinds` filter), an end line whose `records`, `last_seq`,
//!   `last_hash` and `sha256` (of every line before it) agree with what was
//!   read, and nothing after it.
//! - `audit export` uses the same reader for completeness alone
//!   ([`Verifier::exported`]).

use andromeda_core::AuditRecord;
use andromeda_core::audit::{GENESIS_HASH, previous_line_hash};
use andromeda_core::encoding::hex;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::messages::ChainProblem;

/// Problems kept for the report; more are only counted.
const KEPT_PROBLEMS: usize = 100;

/// One problem: what, where, and for a mismatch what was expected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Problem {
    pub(crate) code: ChainProblem,
    /// The record's sequence number, when there is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) seq: Option<u64>,
    /// The line in the export, the header being line 1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) line: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) actual: Option<String>,
}

/// A warning and how often it came up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Warning {
    pub(crate) code: &'static str,
    pub(crate) count: u64,
}

/// The F06 §3.5 checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Checks {
    pub(crate) seq_continuous: bool,
    pub(crate) chain_intact: bool,
    /// `None`: not checked (a file, or nothing read).
    pub(crate) tail_matches_daemon: Option<bool>,
}

/// What `audit verify --json` prints (F06 §3.5; `segments` is the direct
/// check's, which reads files, not an export).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Report {
    pub(crate) ok: bool,
    pub(crate) records: u64,
    pub(crate) first_seq: Option<u64>,
    pub(crate) last_seq: Option<u64>,
    pub(crate) last_hash: Option<String>,
    pub(crate) anchored: bool,
    pub(crate) checks: Checks,
    pub(crate) problems: Vec<Problem>,
    /// Problems found beyond the ones listed.
    pub(crate) more_problems: u64,
    pub(crate) warnings: Vec<Warning>,
}

impl Report {
    /// Adds a problem found after the export was read (the tail check).
    pub(crate) fn add(&mut self, problem: Problem) {
        if self.problems.len() < KEPT_PROBLEMS {
            self.problems.push(problem);
        } else {
            self.more_problems += 1;
        }
        self.ok = false;
    }
}

/// Where the chain starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
    /// At the export's first record.
    First,
    /// `--from-seq N` online: the export starts at `N - 1`, whose hash
    /// starts the chain without its own `prev` being checked (F06 §3.5).
    After(u64),
    /// Record `N - 1` came and started the chain.
    Started,
}

/// Which checks have failed.
#[derive(Debug, Default)]
struct Failed {
    seq: bool,
    chain: bool,
}

/// Reads an export line by line.
pub(crate) struct Verifier {
    /// The line number of the last line fed.
    line: u64,
    /// Chain checks are on: a verifiable export with a header that parsed.
    chain: bool,
    start: Start,
    header: Option<Value>,
    expected_seq: Option<u64>,
    expected_prev: Option<String>,
    /// sha256 of every line before the end line, `\n` included.
    sha: Sha256,
    /// Record lines in the export, as the end line counts them.
    lines_read: u64,
    /// The last record line: its seq (when it parsed) and hash.
    last_line: Option<(Option<u64>, String)>,
    records: u64,
    first_seq: Option<u64>,
    last_ts: Option<DateTime<Utc>>,
    anchored: bool,
    ended: bool,
    problems: Vec<Problem>,
    more_problems: u64,
    failed: Failed,
    ts_regressions: u64,
    unknown_kinds: u64,
}

impl Verifier {
    /// A verifier for a whole export, or (`start_after = Some(N)`) one that
    /// starts with record `N - 1`, which only gives the chain its start.
    pub(crate) fn new(start_after: Option<u64>) -> Self {
        Self {
            line: 0,
            chain: true,
            start: start_after
                .filter(|start| *start > 1)
                .map_or(Start::First, Start::After),
            header: None,
            expected_seq: None,
            expected_prev: None,
            sha: Sha256::new(),
            lines_read: 0,
            last_line: None,
            records: 0,
            first_seq: None,
            last_ts: None,
            anchored: false,
            ended: false,
            problems: Vec::new(),
            more_problems: 0,
            failed: Failed::default(),
            ts_regressions: 0,
            unknown_kinds: 0,
        }
    }

    fn problem(&mut self, code: ChainProblem, seq: Option<u64>) -> &mut Self {
        self.mismatch(code, seq, None, None)
    }

    fn mismatch(
        &mut self,
        code: ChainProblem,
        seq: Option<u64>,
        expected: Option<String>,
        actual: Option<String>,
    ) -> &mut Self {
        match code {
            ChainProblem::SeqDuplicate | ChainProblem::SeqGap => self.failed.seq = true,
            ChainProblem::ChainBroken | ChainProblem::ParseError => self.failed.chain = true,
            _ => {}
        }
        if self.problems.len() < KEPT_PROBLEMS {
            self.problems.push(Problem {
                code,
                seq,
                line: Some(self.line),
                expected,
                actual,
            });
        } else {
            self.more_problems += 1;
        }
        self
    }

    /// Feeds the next line, without its `\n`.
    pub(crate) fn line(&mut self, line: &[u8]) {
        self.line += 1;
        if self.ended {
            if line.iter().all(u8::is_ascii_whitespace) {
                return;
            }
            self.problem(ChainProblem::TrailingData, None);
            return;
        }
        let parsed: Option<Value> = serde_json::from_slice(line).ok();
        if self.header.is_none() {
            self.header(parsed, line);
            return;
        }
        if let Some(end) = parsed
            .as_ref()
            .and_then(|value| value.as_object())
            .filter(|object| object.len() == 1)
            .and_then(|object| object.get("export_end"))
        {
            let end = end.clone();
            self.end(&end);
            return;
        }
        self.hash(line);
        self.lines_read += 1;
        self.record(line);
    }

    fn hash(&mut self, line: &[u8]) {
        self.sha.update(line);
        self.sha.update(b"\n");
    }

    fn header(&mut self, parsed: Option<Value>, line: &[u8]) {
        self.hash(line);
        let header = parsed.and_then(|value| value.get("export").cloned());
        let header = match header {
            Some(header) if header["v"] == 1 => header,
            other => {
                let actual = other.map(|header| header["v"].to_string());
                self.mismatch(ChainProblem::BadHeader, None, Some("1".to_owned()), actual);
                self.chain = false;
                self.header = Some(Value::Null);
                return;
            }
        };
        if header["chain_verifiable"] != true {
            self.problem(ChainProblem::NotVerifiable, None);
            self.chain = false;
        }
        self.expected_seq = header["first_seq"].as_u64();
        self.expected_prev = header["anchor_prev"].as_str().map(str::to_owned);
        self.header = Some(header);
    }

    fn record(&mut self, line: &[u8]) {
        let hash = previous_line_hash(line);
        let record = serde_json::from_slice::<AuditRecord>(line)
            .ok()
            .filter(|record| record.validate().is_ok());
        let seq = record.as_ref().map(|record| record.seq);
        self.last_line = Some((seq, hash.clone()));
        if !self.chain {
            return;
        }
        let Some(record) = record else {
            self.problem(ChainProblem::ParseError, None);
            self.expected_seq = self.expected_seq.map(|seq| seq + 1);
            self.expected_prev = Some(hash);
            return;
        };
        // `--from-seq N`: record N - 1 only starts the chain.
        if let Start::After(start) = self.start {
            if record.seq == start - 1 {
                self.expected_seq = Some(record.seq + 1);
                self.expected_prev = Some(hash);
                self.last_ts = Some(record.ts);
                self.start = Start::Started;
                return;
            }
            // Record N - 1 is not there (pruned, or quarantined): the
            // export's own start it is.
            self.start = Start::First;
        }
        self.check(&record, hash);
    }

    fn check(&mut self, record: &AuditRecord, hash: String) {
        let first = self.first_seq.is_none();
        if first {
            self.first_seq = Some(record.seq);
            // Seq 1 chains to 64 zeros, whatever the header says; a start
            // past it chains to a pruning anchor the export cannot show.
            if record.seq == 1 {
                self.expected_prev = Some(GENESIS_HASH.to_owned());
            } else {
                self.anchored = self.start == Start::First;
            }
            if self.start == Start::First && self.expected_seq.is_some_and(|seq| seq != record.seq)
            {
                let expected = self.expected_seq.map(|seq| seq.to_string());
                self.mismatch(
                    ChainProblem::HeaderMismatch,
                    Some(record.seq),
                    expected,
                    Some(record.seq.to_string()),
                );
            }
            self.expected_seq = Some(record.seq);
        }
        let expected_seq = self.expected_seq.unwrap_or(record.seq);
        if record.seq < expected_seq {
            self.mismatch(
                ChainProblem::SeqDuplicate,
                Some(record.seq),
                Some(expected_seq.to_string()),
                Some(record.seq.to_string()),
            );
        } else if record.seq > expected_seq {
            self.mismatch(
                ChainProblem::SeqGap,
                Some(record.seq),
                Some(expected_seq.to_string()),
                Some(record.seq.to_string()),
            );
        }
        if self.expected_prev.as_deref() != Some(record.prev.as_str()) {
            let expected = self.expected_prev.clone();
            self.mismatch(
                ChainProblem::ChainBroken,
                Some(record.seq),
                expected,
                Some(record.prev.clone()),
            );
        }
        if self.last_ts.is_some_and(|last| record.ts < last) {
            self.ts_regressions += 1;
        }
        if !known_kind(&record.kind) {
            self.unknown_kinds += 1;
        }
        self.last_ts = Some(record.ts);
        self.expected_prev = Some(hash);
        self.expected_seq = Some(record.seq + 1);
        self.records += 1;
    }

    fn end(&mut self, end: &Value) {
        self.ended = true;
        let sha = hex::encode(&self.sha.clone().finalize());
        // A last line that did not parse has no seq to compare.
        let (last_seq, last_hash) = match &self.last_line {
            Some((seq, hash)) => (seq.map(Value::from), Value::from(hash.as_str())),
            None => (Some(Value::Null), Value::Null),
        };
        let fields = [
            ("records", Some(Value::from(self.lines_read))),
            ("last_seq", last_seq),
            ("last_hash", Some(last_hash)),
            ("sha256", Some(Value::from(sha))),
        ];
        for (field, read) in fields {
            let Some(read) = read else { continue };
            if end[field] != read {
                self.mismatch(
                    ChainProblem::EndMismatch,
                    None,
                    Some(format!("{field} {}", plain(&read))),
                    Some(format!("{field} {}", plain(&end[field]))),
                );
            }
        }
    }

    /// The report; `incomplete` when the end line never came.
    pub(crate) fn finish(mut self) -> Report {
        if self.header.is_none() || !self.ended {
            self.line += 1;
            self.problem(ChainProblem::Incomplete, None);
        }
        let mut warnings = Vec::new();
        if self.ts_regressions > 0 {
            warnings.push(Warning {
                code: "ts_regression",
                count: self.ts_regressions,
            });
        }
        if self.unknown_kinds > 0 {
            warnings.push(Warning {
                code: "unknown_kind",
                count: self.unknown_kinds,
            });
        }
        let last = self.last_line.filter(|_| self.records > 0);
        Report {
            ok: self.problems.is_empty(),
            records: self.records,
            first_seq: self.first_seq,
            last_seq: last.as_ref().and_then(|(seq, _)| *seq),
            last_hash: last.map(|(_, hash)| hash),
            anchored: self.anchored,
            checks: Checks {
                seq_continuous: self.chain && !self.failed.seq,
                chain_intact: self.chain && !self.failed.chain,
                tail_matches_daemon: None,
            },
            problems: self.problems,
            more_problems: self.more_problems,
            warnings,
        }
    }

    /// For `audit export`: the problems that make the export itself
    /// incomplete or altered, as opposed to what the chain shows.
    pub(crate) fn exported(self) -> Result<Report, Problem> {
        let report = self.finish();
        // A selection (`kinds`) is a whole export too.
        match report
            .problems
            .iter()
            .find(|problem| problem.code.of_export() && problem.code != ChainProblem::NotVerifiable)
        {
            Some(problem) => Err(problem.clone()),
            None => Ok(report),
        }
    }
}

/// A JSON value as text, strings without quotes.
fn plain(value: &Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned)
}

/// Whether 00 §7 registers this kind (as this CLI knows it).
fn known_kind(kind: &str) -> bool {
    andromeda_runtime::audit::EVENT_KINDS.contains(&kind)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// A stored line for record `seq` chained to `prev`.
    fn stored(seq: u64, prev: &str, kind: &str, ts: &str) -> String {
        json!({"v": 1, "seq": seq, "ts": ts, "prev": prev, "kind": kind,
            "principal": "kernel", "session": null, "call": null, "change": null,
            "generation": null, "summary": format!("record {seq}"), "data": {}})
        .to_string()
    }

    /// An export of `count` chained records from `first` (chained to
    /// `anchor`), with its header and end line.
    fn export(first: u64, count: u64, anchor: &str) -> Vec<String> {
        let mut prev = anchor.to_owned();
        let mut records = Vec::new();
        for seq in first..first + count {
            let line = stored(seq, &prev, "daemon.started", "2026-12-03T15:00:00Z");
            prev = previous_line_hash(line.as_bytes());
            records.push(line);
        }
        seal(first, anchor, records)
    }

    /// Header and end line around `records`, the end line computed from
    /// them as andromedad does.
    fn seal(first: u64, anchor: &str, records: Vec<String>) -> Vec<String> {
        let header = json!({"export": {"v": 1, "generated_at": "2026-12-03T15:00:00Z",
            "filters": {}, "first_seq": first, "anchor_prev": anchor, "chain_verifiable": true}})
        .to_string();
        let mut sha = Sha256::new();
        sha.update(header.as_bytes());
        sha.update(b"\n");
        for line in &records {
            sha.update(line.as_bytes());
            sha.update(b"\n");
        }
        let last = records.last().map(|line| {
            let record: Value = serde_json::from_str(line).unwrap();
            (record["seq"].clone(), previous_line_hash(line.as_bytes()))
        });
        let end = json!({"export_end": {"records": records.len(),
            "last_seq": last.as_ref().map(|(seq, _)| seq.clone()),
            "last_hash": last.map(|(_, hash)| hash),
            "sha256": hex::encode(&sha.finalize())}})
        .to_string();
        let mut lines = vec![header];
        lines.extend(records);
        lines.push(end);
        lines
    }

    fn verify(lines: &[String], start_after: Option<u64>) -> Report {
        let mut verifier = Verifier::new(start_after);
        for line in lines {
            verifier.line(line.as_bytes());
        }
        verifier.finish()
    }

    fn codes(report: &Report) -> Vec<ChainProblem> {
        report.problems.iter().map(|problem| problem.code).collect()
    }

    #[test]
    fn a_whole_chain_from_genesis_passes() {
        let report = verify(&export(1, 5, GENESIS_HASH), None);
        assert!(report.ok, "{report:?}");
        assert_eq!(report.records, 5);
        assert_eq!((report.first_seq, report.last_seq), (Some(1), Some(5)));
        assert!(!report.anchored);
        assert!(report.checks.seq_continuous && report.checks.chain_intact);
        assert_eq!(report.warnings, []);
    }

    /// A start after pruning chains to the anchor and says so.
    #[test]
    fn a_pruned_start_is_anchored() {
        let report = verify(&export(1001, 3, &"a".repeat(64)), None);
        assert!(report.ok, "{report:?}");
        assert!(report.anchored);
        assert_eq!(report.first_seq, Some(1001));
    }

    /// Seq 1 must chain to 64 zeros, even when the header agrees with a
    /// forged `prev`.
    #[test]
    fn seq_one_chains_to_zeros_whatever_the_header_says() {
        let report = verify(&export(1, 2, &"b".repeat(64)), None);
        // `validate` refuses seq 1 with another prev: a parse error, so
        // the chain is not intact either way.
        assert!(!report.ok);
        assert!(!report.checks.chain_intact);
    }

    /// One byte changed in a record: its successor's `prev` no longer
    /// matches, and the end line's sha256 neither.
    #[test]
    fn an_edited_record_breaks_the_chain_and_the_export_hash() {
        let mut lines = export(1, 4, GENESIS_HASH);
        lines[2] = lines[2].replace("record 2", "record X");
        let report = verify(&lines, None);
        assert!(!report.ok);
        // The last record is untouched: only the export's sha256 differs.
        assert_eq!(
            codes(&report),
            [ChainProblem::ChainBroken, ChainProblem::EndMismatch]
        );
        assert_eq!(
            report.problems[1]
                .expected
                .as_deref()
                .map(|text| &text[..7]),
            Some("sha256 ")
        );
        assert_eq!(report.problems[0].seq, Some(3));
        assert_eq!(report.problems[0].line, Some(4));
        assert!(!report.checks.chain_intact);
        assert!(report.checks.seq_continuous);
    }

    /// An edit that is re-sealed (end line recomputed) still breaks the
    /// chain: the export's own hash proves nothing about the records.
    #[test]
    fn a_resealed_edit_still_breaks_the_chain() {
        let lines = export(1, 4, GENESIS_HASH);
        let mut records: Vec<String> = lines[1..lines.len() - 1].to_vec();
        records[1] = records[1].replace("record 2", "record X");
        let report = verify(&seal(1, GENESIS_HASH, records), None);
        assert_eq!(codes(&report), [ChainProblem::ChainBroken]);
    }

    /// A record taken out: a gap, and the next record's `prev` names the
    /// one that is gone.
    #[test]
    fn a_removed_record_is_a_gap_and_a_break() {
        let lines = export(1, 4, GENESIS_HASH);
        let mut records: Vec<String> = lines[1..lines.len() - 1].to_vec();
        records.remove(1);
        let report = verify(&seal(1, GENESIS_HASH, records), None);
        assert_eq!(
            codes(&report),
            [ChainProblem::SeqGap, ChainProblem::ChainBroken]
        );
        assert!(!report.checks.seq_continuous && !report.checks.chain_intact);
    }

    /// A record repeated is a duplicate.
    #[test]
    fn a_repeated_record_is_a_duplicate() {
        let lines = export(1, 3, GENESIS_HASH);
        let mut records: Vec<String> = lines[1..lines.len() - 1].to_vec();
        records.push(records[2].clone());
        let report = verify(&seal(1, GENESIS_HASH, records), None);
        assert_eq!(
            codes(&report),
            [ChainProblem::SeqDuplicate, ChainProblem::ChainBroken]
        );
    }

    /// Cut before the end line: incomplete, never a pass.
    #[test]
    fn an_export_without_its_end_is_incomplete() {
        let mut lines = export(1, 3, GENESIS_HASH);
        lines.pop();
        let report = verify(&lines, None);
        assert_eq!(codes(&report), [ChainProblem::Incomplete]);
        assert!(!report.ok);
        assert_eq!(verify(&[], None).problems[0].code, ChainProblem::Incomplete);
    }

    /// Lines after the end, a selection (`kinds`), and something that is
    /// not an export at all.
    #[test]
    fn what_is_not_a_whole_export_fails() {
        let mut lines = export(1, 2, GENESIS_HASH);
        lines.push(lines[1].clone());
        assert_eq!(codes(&verify(&lines, None)), [ChainProblem::TrailingData]);

        let mut lines = export(1, 2, GENESIS_HASH);
        lines[0] = lines[0].replace("\"chain_verifiable\":true", "\"chain_verifiable\":false");
        let report = verify(&lines, None);
        assert!(codes(&report).contains(&ChainProblem::NotVerifiable));
        assert!(!report.checks.chain_intact);

        let lines = vec![stored(
            1,
            GENESIS_HASH,
            "daemon.started",
            "2026-12-03T15:00:00Z",
        )];
        assert_eq!(
            codes(&verify(&lines, None)),
            [ChainProblem::BadHeader, ChainProblem::Incomplete]
        );
    }

    /// A line that is not a record is reported, and the chain goes on with
    /// its hash (so the next record breaks, as it should).
    #[test]
    fn an_unparsable_line_is_a_parse_error() {
        let lines = export(1, 3, GENESIS_HASH);
        let mut records: Vec<String> = lines[1..lines.len() - 1].to_vec();
        records[1] = "{\"not\": \"a record\"}".to_owned();
        let report = verify(&seal(1, GENESIS_HASH, records), None);
        assert_eq!(
            codes(&report),
            [ChainProblem::ParseError, ChainProblem::ChainBroken]
        );
    }

    /// `--from-seq 3`: record 2 starts the chain and is not counted.
    #[test]
    fn from_seq_starts_with_the_record_before() {
        let mut lines = export(1, 5, GENESIS_HASH);
        // As andromedad would export from seq 2: header anchor is 2's prev.
        let anchor: Value = serde_json::from_str(&lines[2]).unwrap();
        let records: Vec<String> = lines.drain(2..lines.len() - 1).collect();
        let lines = seal(2, anchor["prev"].as_str().unwrap(), records);
        let report = verify(&lines, Some(3));
        assert!(report.ok, "{report:?}");
        assert_eq!(report.records, 3);
        assert_eq!((report.first_seq, report.last_seq), (Some(3), Some(5)));
        assert!(!report.anchored);
    }

    /// Time going back and unknown kinds are warnings, not failures.
    #[test]
    fn clock_steps_and_new_kinds_are_warnings() {
        let one = stored(1, GENESIS_HASH, "daemon.started", "2026-12-03T15:00:00Z");
        let two = stored(
            2,
            &previous_line_hash(one.as_bytes()),
            "someday.new",
            "2026-12-03T14:00:00Z",
        );
        let report = verify(&seal(1, GENESIS_HASH, vec![one, two]), None);
        assert!(report.ok, "{report:?}");
        assert_eq!(
            report.warnings,
            [
                Warning {
                    code: "ts_regression",
                    count: 1
                },
                Warning {
                    code: "unknown_kind",
                    count: 1
                }
            ]
        );
    }

    /// Thousands of problems are counted, not all kept.
    #[test]
    fn problems_are_capped() {
        let records: Vec<String> = (1..=300)
            .map(|seq| {
                stored(
                    seq,
                    &"c".repeat(64),
                    "daemon.started",
                    "2026-12-03T15:00:00Z",
                )
            })
            .collect();
        let report = verify(&seal(2, &"c".repeat(64), records[1..].to_vec()), None);
        assert_eq!(report.problems.len(), KEPT_PROBLEMS);
        assert!(report.more_problems > 0);
    }
}
