//! T01-12: drift tests between `schemas/v2/*.schema.json` and the Rust wire types.
//!
//! A small validator below implements the JSON Schema subset those files use.
//! For every type, with full and minimal examples taken from the wire goldens:
//!
//! - the example validates and deserializes, and what Rust writes back
//!   validates with every declared property present;
//! - an unknown key at each object level is rejected by both serde and the
//!   schema, except inside the open maps a type declares;
//! - removing each key in turn is accepted by serde exactly when the schema
//!   accepts it, which pins required against optional;
//! - values at and just past each integer, length and count bound get the
//!   same answer from both;
//! - every string enum and every union tag list equals the Rust declaration,
//!   guarded by an exhaustive `match`.
//!
//! `pattern` is evaluated (with the `regex` crate, a dev-dependency; the
//! patterns here mean the same in it as in ECMA-262), and each identifier's
//! pattern and length bounds are compared with its Rust decoder value by
//! value (#322 review). `format` is an annotation: `date-time` is also a
//! `pattern`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{LazyLock, Mutex};

use andromeda_core::{
    Action, AuditRecord, Budget, BudgetDimension, CallRequest, CapabilitySignature,
    ChangeClassification, ChangeDirection, ConfirmationPolicy, Decision, DegradedReason, Effect,
    EgressControl, EnvPolicy, Envelope, ExecConstraints, ExecLimits, FileAccess, Grant,
    GrantSource, HarnessKind, HostPattern, IsolationAttestation, IsolationLevel, MachineBoundary,
    ModelPurpose, NetworkNeed, PackageManager, PackageOp, PackageOperations, PermissionMode,
    Posture, PostureKind, Principal, PrincipalSeparation, ProgramSelector, Reason, Resource, Ring,
    RiskLevel, SandboxFeature, SessionOrigin, TaintKind, TaintSource, TaintState, Usage,
    audit::GENESIS_HASH,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Number, Value, json};

const BASE: &str = "https://github.com/oratis/Andromeda/schemas/v2/";
const DRAFT: &str = "https://json-schema.org/draft/2020-12/schema";

macro_rules! schema_files {
    ($($name:literal),+ $(,)?) => {
        [$(($name, include_str!(concat!("../../../schemas/v2/", $name)))),+]
    };
}

const FILES: [(&str, &str); 15] = schema_files![
    "common.schema.json",
    "action.schema.json",
    "change-classification.schema.json",
    "resource.schema.json",
    "grant.schema.json",
    "budget.schema.json",
    "usage.schema.json",
    "envelope.schema.json",
    "call-request.schema.json",
    "decision.schema.json",
    "isolation-attestation.schema.json",
    "posture.schema.json",
    "taint-source.schema.json",
    "taint-state.schema.json",
    "audit-record.schema.json",
];

static SCHEMAS: LazyLock<Schemas> = LazyLock::new(|| {
    Schemas::new(FILES.iter().map(|(name, text)| {
        let schema = serde_json::from_str(text).unwrap_or_else(|e| panic!("{name}: {e}"));
        (*name, schema)
    }))
});

// ---------------------------------------------------------------------------
// A validator for the JSON Schema 2020-12 subset used in schemas/v2: type,
// enum, const, properties, required, additionalProperties, items, minItems,
// maxItems, uniqueItems, oneOf, anyOf, $ref (within a file or to a sibling
// file), minimum, maximum, minLength, maxLength and pattern. Any other keyword panics,
// so a schema cannot rely on a rule these tests silently skip.

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// What a decoder must accept.
    Wire,
    /// Also require every declared property: what Rust writes has them all.
    AllPresent,
}

struct Schemas(BTreeMap<&'static str, Value>);

impl Schemas {
    fn new(files: impl IntoIterator<Item = (&'static str, Value)>) -> Self {
        Self(files.into_iter().collect())
    }

    // `file#/pointer`, `file`, or `#/pointer` within `base`.
    fn resolve(&self, base: &'static str, reference: &str) -> (&'static str, &Value) {
        let (file, pointer) = reference.split_once('#').unwrap_or((reference, ""));
        let file = if file.is_empty() {
            base
        } else {
            let (name, _) = self
                .0
                .get_key_value(file)
                .unwrap_or_else(|| panic!("{base}: unresolved reference {reference}"));
            *name
        };
        let target = self.0[file]
            .pointer(pointer)
            .unwrap_or_else(|| panic!("{base}: unresolved reference {reference}"));
        (file, target)
    }

    fn errors(&self, reference: &str, instance: &Value, mode: Mode) -> Vec<String> {
        let (file, schema) = self.resolve("", reference);
        let mut walk = Walk {
            schemas: self,
            mode,
            errors: Vec::new(),
        };
        walk.check(file, schema, instance, "");
        walk.errors
    }

    fn accepts(&self, reference: &str, instance: &Value) -> bool {
        self.errors(reference, instance, Mode::Wire).is_empty()
    }
}

struct Walk<'a> {
    schemas: &'a Schemas,
    mode: Mode,
    errors: Vec<String>,
}

impl Walk<'_> {
    fn check(&mut self, file: &'static str, schema: &Value, instance: &Value, at: &str) {
        let Value::Object(keywords) = schema else {
            panic!("{file}: the schema applied at {at:?} is not an object");
        };
        for (keyword, arg) in keywords {
            let failure = match keyword.as_str() {
                // Annotations; `format` too (a `date-time` also has a `pattern`).
                "$schema" | "$id" | "$defs" | "title" | "description" | "format" => None,
                "pattern" => {
                    let pattern = arg.as_str().expect("pattern is a string");
                    instance
                        .as_str()
                        .filter(|text| !pattern_matches(pattern, text))
                        .map(|_| format!("does not match {pattern:?}"))
                }
                "$ref" => {
                    let reference = arg.as_str().expect("$ref is a string");
                    let (target_file, target) = self.schemas.resolve(file, reference);
                    self.check(target_file, target, instance, at);
                    None
                }
                "type" => (!has_type(arg, instance)).then(|| format!("is not of type {arg}")),
                "enum" => {
                    let listed = arg.as_array().expect("enum is an array");
                    (!listed.contains(instance)).then(|| format!("is not one of {arg}"))
                }
                "const" => (arg != instance).then(|| format!("is not {arg}")),
                "properties" => {
                    self.properties(file, arg, instance, at);
                    None
                }
                "required" => missing(arg, instance),
                "additionalProperties" => {
                    self.additional(file, keywords, arg, instance, at);
                    None
                }
                "items" => {
                    if let Value::Array(items) = instance {
                        for (index, item) in items.iter().enumerate() {
                            self.check(file, arg, item, &format!("{at}/{index}"));
                        }
                    }
                    None
                }
                "minItems" | "maxItems" | "uniqueItems" => array_bound(keyword, arg, instance),
                "minLength" | "maxLength" => length_bound(keyword, arg, instance),
                "minimum" | "maximum" => number_bound(keyword, arg, instance),
                "oneOf" | "anyOf" => {
                    let branches = arg.as_array().expect("a list of schemas");
                    let matched = branches
                        .iter()
                        .filter(|branch| self.matches(file, branch, instance, at))
                        .count();
                    let fits = if keyword == "oneOf" {
                        matched == 1
                    } else {
                        matched > 0
                    };
                    (!fits).then(|| format!("matches {matched} {keyword} branches"))
                }
                other => panic!(
                    "{file}: keyword {other:?} at {at:?} is outside the subset this validator implements"
                ),
            };
            if let Some(failure) = failure {
                self.errors.push(format!("{at:?} {failure}"));
            }
        }
    }

    fn matches(&self, file: &'static str, schema: &Value, instance: &Value, at: &str) -> bool {
        let mut branch = Walk {
            schemas: self.schemas,
            mode: self.mode,
            errors: Vec::new(),
        };
        branch.check(file, schema, instance, at);
        branch.errors.is_empty()
    }

    fn properties(&mut self, file: &'static str, declared: &Value, instance: &Value, at: &str) {
        let Value::Object(object) = instance else {
            return;
        };
        for (name, schema) in declared.as_object().expect("properties is an object") {
            match object.get(name) {
                Some(value) => self.check(file, schema, value, &format!("{at}/{name}")),
                None if self.mode == Mode::AllPresent => {
                    self.errors.push(format!("{at:?} does not have {name:?}"));
                }
                None => {}
            }
        }
    }

    fn additional(
        &mut self,
        file: &'static str,
        keywords: &Map<String, Value>,
        rule: &Value,
        instance: &Value,
        at: &str,
    ) {
        let Value::Object(object) = instance else {
            return;
        };
        let declared = keywords.get("properties").and_then(Value::as_object);
        for (name, value) in object {
            if declared.is_some_and(|declared| declared.contains_key(name)) {
                continue;
            }
            match rule {
                Value::Bool(true) => {}
                Value::Bool(false) => self.errors.push(format!("{at:?} has unknown key {name:?}")),
                schema => self.check(file, schema, value, &format!("{at}/{name}")),
            }
        }
    }
}

// JSON Schema's `pattern`: unanchored, as ECMA-262 `test` is.
fn pattern_matches(pattern: &str, text: &str) -> bool {
    static COMPILED: LazyLock<Mutex<BTreeMap<String, regex::Regex>>> =
        LazyLock::new(Mutex::default);
    let mut compiled = COMPILED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    compiled
        .entry(pattern.to_owned())
        .or_insert_with(|| {
            regex::Regex::new(pattern).unwrap_or_else(|e| panic!("pattern {pattern:?}: {e}"))
        })
        .is_match(text)
}

fn has_type(expected: &Value, instance: &Value) -> bool {
    let is = |name: &str| match name {
        "null" => instance.is_null(),
        "boolean" => instance.is_boolean(),
        "integer" => instance.is_u64() || instance.is_i64(),
        "number" => instance.is_number(),
        "string" => instance.is_string(),
        "array" => instance.is_array(),
        "object" => instance.is_object(),
        other => panic!("unknown type {other:?}"),
    };
    match expected {
        Value::String(name) => is(name),
        Value::Array(names) => names
            .iter()
            .any(|name| is(name.as_str().expect("a type name"))),
        other => panic!("type must be a name or a list of names, not {other}"),
    }
}

fn missing(required: &Value, instance: &Value) -> Option<String> {
    let Value::Object(object) = instance else {
        return None;
    };
    let absent: Vec<&str> = required
        .as_array()
        .expect("required is an array")
        .iter()
        .map(|name| name.as_str().expect("a property name"))
        .filter(|name| !object.contains_key(*name))
        .collect();
    (!absent.is_empty()).then(|| format!("lacks required {absent:?}"))
}

fn count(bound: &Value) -> usize {
    usize::try_from(bound.as_u64().expect("a count")).expect("a count fits in usize")
}

fn array_bound(keyword: &str, rule: &Value, instance: &Value) -> Option<String> {
    let Value::Array(items) = instance else {
        return None;
    };
    let fits = match keyword {
        "minItems" => items.len() >= count(rule),
        "maxItems" => items.len() <= count(rule),
        _ => {
            !rule.as_bool().expect("uniqueItems is a boolean")
                || items
                    .iter()
                    .enumerate()
                    .all(|(index, item)| !items[..index].contains(item))
        }
    };
    (!fits).then(|| format!("fails {keyword} {rule}"))
}

fn length_bound(keyword: &str, rule: &Value, instance: &Value) -> Option<String> {
    let Value::String(text) = instance else {
        return None;
    };
    // JSON Schema counts characters, as `chars().count()` does in the decoders.
    let length = text.chars().count();
    let fits = if keyword == "minLength" {
        length >= count(rule)
    } else {
        length <= count(rule)
    };
    (!fits).then(|| format!("fails {keyword} {rule}"))
}

fn number_bound(keyword: &str, rule: &Value, instance: &Value) -> Option<String> {
    let Value::Number(value) = instance else {
        return None;
    };
    let Value::Number(bound) = rule else {
        panic!("{keyword} must be a number");
    };
    let order = compare(value, bound);
    let fits = if keyword == "minimum" {
        order.is_ge()
    } else {
        order.is_le()
    };
    (!fits).then(|| format!("fails {keyword} {rule}"))
}

// Integers compare exactly across the whole u64 and i64 ranges.
fn compare(a: &Number, b: &Number) -> Ordering {
    let integer = |n: &Number| {
        n.as_u64()
            .map(i128::from)
            .or_else(|| n.as_i64().map(i128::from))
    };
    match (integer(a), integer(b)) {
        (Some(a), Some(b)) => a.cmp(&b),
        _ => a.as_f64().partial_cmp(&b.as_f64()).expect("finite numbers"),
    }
}

// ---------------------------------------------------------------------------
// The drift checks.

const UNKNOWN: &str = "drift_test_unknown";

// Runs every check on one type: `reference` names its schema, `open` names the
// map-valued keys (such as `vars`) whose objects take any key. The key checks
// also run on what Rust writes back, which has every optional field, so no
// field escapes them because an example left it out.
fn check_type<T: Serialize + DeserializeOwned>(reference: &str, examples: &[Value], open: &[&str]) {
    for example in examples {
        let errors = SCHEMAS.errors(reference, example, Mode::Wire);
        assert!(
            errors.is_empty(),
            "{reference} rejects {example}: {errors:?}"
        );
        let value: T = serde_json::from_value(example.clone())
            .unwrap_or_else(|e| panic!("serde rejects {example}: {e}"));
        let written = serde_json::to_value(&value).expect("the value serializes");
        let errors = SCHEMAS.errors(reference, &written, Mode::AllPresent);
        assert!(
            errors.is_empty(),
            "{reference} differs from what Rust writes, {written}: {errors:?}"
        );
        check_array_form::<T>(reference, &value);
        for document in [example, &written] {
            for pointer in objects(document) {
                check_unknown_key::<T>(reference, document, &pointer, open);
                check_each_key_removed::<T>(reference, document, &pointer);
            }
        }
    }
}

// Types whose derived decoders also take an object's values as a positional
// array (`["install", ...]` for `{"kind": ..., ...}`): serde's visitors for
// structs and internally tagged enums accept a sequence. Every schema says
// `type: object`, so this is where the decoder is more lenient than the
// schema (README, "What the schemas do not state"; #322 review). The list is
// checked: a type that starts or stops taking arrays fails until it is
// updated.
const ARRAY_FORMS: &[&str] = &[
    "Action",
    "CapabilitySignature",
    "ChangeClassification",
    "EnvPolicy",
    "ExecLimits",
    "Grant",
    "GrantSource",
    "HostPattern",
    "Resource",
    "SandboxFeature",
    "SessionOrigin",
];

// The root object's values in the order Rust writes them (struct fields as
// declared, an internally tagged enum's tag first), which is the order those
// visitors read a sequence in. `None` when the root is not an object.
fn positional<T: Serialize>(value: &T) -> Option<Value> {
    struct Ordered(Vec<Value>);
    struct Entries;
    impl<'de> serde::de::Visitor<'de> for Entries {
        type Value = Ordered;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Ordered, A::Error> {
            let mut values = Vec::new();
            while let Some((_, value)) = map.next_entry::<String, Value>()? {
                values.push(value);
            }
            Ok(Ordered(values))
        }
    }
    impl<'de> serde::Deserialize<'de> for Ordered {
        fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
            decoder.deserialize_map(Entries)
        }
    }
    let text = serde_json::to_string(value).expect("the value serializes");
    serde_json::from_str::<Ordered>(&text)
        .ok()
        .map(|ordered| Value::Array(ordered.0))
}

fn check_array_form<T: Serialize + DeserializeOwned>(reference: &str, value: &T) {
    let Some(array) = positional(value) else {
        return;
    };
    let name = std::any::type_name::<T>()
        .rsplit("::")
        .next()
        .unwrap_or_default();
    let by_serde = serde_json::from_value::<T>(array.clone()).is_ok();
    assert!(
        !SCHEMAS.accepts(reference, &array),
        "{reference} accepts the array {array}"
    );
    assert_eq!(
        by_serde,
        ARRAY_FORMS.contains(&name),
        "{name}: serde accepts {array}: {by_serde}; ARRAY_FORMS must list exactly the types that do"
    );
}

// (serde accepts, schema accepts)
fn verdicts<T: DeserializeOwned>(reference: &str, document: &Value) -> (bool, bool) {
    (
        serde_json::from_value::<T>(document.clone()).is_ok(),
        SCHEMAS.accepts(reference, document),
    )
}

fn check_unknown_key<T: DeserializeOwned>(
    reference: &str,
    example: &Value,
    pointer: &str,
    open: &[&str],
) {
    let mut extended = example.clone();
    object_at(&mut extended, pointer).insert(UNKNOWN.to_owned(), json!("x"));
    let segment = pointer.rsplit('/').next().unwrap_or_default();
    let accepted = open.contains(&segment);
    assert_eq!(
        verdicts::<T>(reference, &extended),
        (accepted, accepted),
        "{reference}: an unknown key at {pointer:?} of {example} (serde, schema)"
    );
}

fn check_each_key_removed<T: DeserializeOwned>(reference: &str, example: &Value, pointer: &str) {
    let keys: Vec<String> = example
        .pointer(pointer)
        .and_then(Value::as_object)
        .expect("an object")
        .keys()
        .cloned()
        .collect();
    for key in keys {
        let mut reduced = example.clone();
        object_at(&mut reduced, pointer).remove(&key);
        let (by_serde, by_schema) = verdicts::<T>(reference, &reduced);
        assert_eq!(
            by_serde, by_schema,
            "{reference}: without {pointer}/{key} in {example}, serde accepts: {by_serde}, schema accepts: {by_schema}"
        );
    }
}

fn object_at<'a>(document: &'a mut Value, pointer: &str) -> &'a mut Map<String, Value> {
    document
        .pointer_mut(pointer)
        .and_then(Value::as_object_mut)
        .expect("an object")
}

// JSON pointers of every object in `document`, the root included.
fn objects(document: &Value) -> Vec<String> {
    fn walk(value: &Value, at: &str, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                out.push(at.to_owned());
                for (key, child) in map {
                    let key = key.replace('~', "~0").replace('/', "~1");
                    walk(child, &format!("{at}/{key}"), out);
                }
            }
            Value::Array(items) => {
                for (index, child) in items.iter().enumerate() {
                    walk(child, &format!("{at}/{index}"), out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(document, "", &mut out);
    out
}

// The variants serde itself lists when it rejects `probe`.
fn serde_variants<T: DeserializeOwned>(probe: &Value) -> Vec<String> {
    let error = serde_json::from_value::<T>(probe.clone())
        .err()
        .expect("the probe is not a variant")
        .to_string();
    let (_, expected) = error
        .split_once(", expected ")
        .unwrap_or_else(|| panic!("no variant list in {error:?}"));
    expected
        .split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

// The string values a schema enum lists, in order.
fn schema_enum(reference: &str) -> Vec<String> {
    let (_, schema) = SCHEMAS.resolve("", reference);
    schema["enum"]
        .as_array()
        .unwrap_or_else(|| panic!("{reference} has no enum"))
        .iter()
        .map(|name| name.as_str().expect("a string").to_owned())
        .collect()
}

// The const tags of a union's oneOf branches, in order.
fn branch_tags(reference: &str, field: &str) -> Vec<String> {
    let (_, schema) = SCHEMAS.resolve("", reference);
    schema["oneOf"]
        .as_array()
        .unwrap_or_else(|| panic!("{reference} has no oneOf"))
        .iter()
        .map(|branch| {
            branch["properties"][field]["const"]
                .as_str()
                .unwrap_or_else(|| panic!("{reference}: a branch without a {field} tag"))
                .to_owned()
        })
        .collect()
}

// Names every variant of a string enum. The match is exhaustive, so a new
// variant fails to compile until it is listed here, and then in the schema.
macro_rules! variants {
    ($ty:ident: $($variant:ident),+ $(,)?) => {{
        fn _exhaustive(value: $ty) {
            match value {
                $($ty::$variant)|+ => (),
            }
        }
        vec![$($ty::$variant),+]
    }};
}

fn check_enum<T: Serialize + DeserializeOwned>(
    reference: &str,
    declared: &[T],
    listed_by_serde: bool,
) {
    let names: Vec<String> = declared
        .iter()
        .map(|variant| {
            let name = serde_json::to_value(variant).expect("the variant serializes");
            name.as_str().expect("written as a string").to_owned()
        })
        .collect();
    assert_eq!(schema_enum(reference), names, "{reference}");
    if listed_by_serde {
        let probe = json!("drift-test-unknown");
        assert_eq!(serde_variants::<T>(&probe), names, "{reference}");
    }
}

// The tag of every variant of a tagged union, by exhaustive match.
struct Tags<T> {
    field: &'static str,
    names: Vec<&'static str>,
    of: fn(&T) -> &'static str,
}

macro_rules! tags {
    ($ty:ty, $field:literal { $($pattern:pat => $name:literal),+ $(,)? }) => {
        Tags::<$ty> {
            field: $field,
            names: vec![$($name),+],
            of: |value| match value {
                $($pattern => $name),+
            },
        }
    };
}

// The schema's branches, serde's variant list and the exhaustive match agree,
// and every variant has an example.
fn check_tags<T: Serialize + DeserializeOwned>(
    reference: &str,
    tags: &Tags<T>,
    examples: &[Value],
) {
    let field = tags.field;
    assert_eq!(branch_tags(reference, field), tags.names, "{reference}");
    let probe = json!({ field: "drift-test-unknown" });
    assert_eq!(serde_variants::<T>(&probe), tags.names, "{reference}");
    let mut seen = BTreeSet::new();
    for example in examples {
        let value: T = serde_json::from_value(example.clone())
            .unwrap_or_else(|e| panic!("serde rejects {example}: {e}"));
        let name = (tags.of)(&value);
        assert_eq!(example[field], json!(name), "{example}");
        assert_eq!(serde_json::to_value(&value).unwrap()[field], json!(name));
        seen.insert(name);
    }
    let all: BTreeSet<&str> = tags.names.iter().copied().collect();
    assert_eq!(seen, all, "{reference}: every variant needs an example");
}

// ---------------------------------------------------------------------------
// Examples, from the goldens in v2_actions, v2_grants, v2_sessions, v2_budget,
// v2_isolation, v2_audit_taint and v2_classification.

const ID: &str = "7979a783-3202-4c37-81e0-5504bb5f6049";
const AT: &str = "2026-12-03T10:00:00Z";

fn execute_full() -> Value {
    json!({
        "kind": "execute", "program": "/bin/ls", "args": ["-la"], "cwd": "/workspace",
        "env": {"mode": "explicit", "vars": {"PROJECT_NAME": "m0"}},
        "network": "allowlist", "write_roots": ["/tmp"],
        "limits": {"wall_seconds": 65, "cpu_seconds": 60, "memory_bytes": 1_073_741_824_u64,
                   "max_processes": 64, "output_bytes": 1_048_576},
    })
}

fn execute_minimal() -> Value {
    json!({
        "kind": "execute", "program": "cargo", "args": [], "cwd": "/work",
        "env": {"mode": "minimal"}, "network": "none", "write_roots": [],
        "limits": {"wall_seconds": 30, "output_bytes": 8192},
    })
}

fn classification_full() -> Value {
    json!({
        "ring": "ring2", "direction": "loosen", "kinds": ["tool", "package"], "executable": true,
        "adds_egress": ["api.github.com", ".example.org"], "adds_secret_refs": ["github_token"],
        "packages": ["curl"],
    })
}

fn classification_minimal() -> Value {
    json!({
        "ring": "ring2", "direction": "neutral", "kinds": ["skill"], "executable": false,
        "adds_egress": [], "adds_secret_refs": [], "packages": [],
    })
}

fn harness_change(classification: &Value) -> Value {
    json!({
        "kind": "harness_change", "change": ID, "content_digest": "a".repeat(64),
        "classification": classification,
    })
}

fn actions() -> Vec<Value> {
    vec![
        json!({"kind": "reason"}),
        json!({"kind": "inspect", "path": "/data"}),
        json!({"kind": "read_file", "path": "/data"}),
        json!({"kind": "write_file", "path": "/data"}),
        json!({"kind": "create_directory", "path": "/data"}),
        json!({"kind": "move_file", "source": "/src", "destination": "/dst"}),
        json!({"kind": "delete_file", "path": "/data"}),
        json!({"kind": "parse_untrusted_content", "path": "/inbox"}),
        execute_full(),
        execute_minimal(),
        json!({"kind": "network_request", "host": "docs.example", "port": 443}),
        json!({"kind": "network_request", "host": "localhost"}),
        json!({"kind": "model_call", "provider": "openai", "model": "fixture", "purpose": "plan"}),
        json!({"kind": "system_change", "key": "timezone"}),
        json!({"kind": "package_change", "manager": "apt", "operation": "install",
               "packages": ["curl", "@org/a"]}),
        harness_change(&classification_full()),
        harness_change(&classification_minimal()),
        json!({"kind": "external_call", "service": "example", "operation": "publish"}),
    ]
}

fn resources() -> Vec<Value> {
    vec![
        json!({"type": "files", "root": "/work", "access": "read"}),
        json!({"type": "exec", "programs": {"list": ["/usr/bin/git", "cargo"]},
               "cwd_roots": ["/work"], "network": "gateway_only"}),
        json!({"type": "exec", "programs": "any", "cwd_roots": ["/work"], "network": "full"}),
        json!({"type": "network", "host": {"match": "exact", "host": "api.example.org"},
               "port": 443}),
        json!({"type": "network", "host": {"match": "suffix", "suffix": ".example.org"}}),
        json!({"type": "model", "provider": "acme", "models": ["claude-*", "exact"]}),
        json!({"type": "secret", "name": "api_key"}),
        json!({"type": "system_setting", "key": "locale"}),
        json!({"type": "package", "manager": "apt", "names": ["git", "make"],
               "operations": ["install", "upgrade"]}),
        json!({"type": "package", "manager": "other", "names": ["*"], "operations": ["remove"]}),
        json!({"type": "harness", "max_ring": "ring2", "kinds": ["memory", "schedule"],
               "allow_executable": false}),
        json!({"type": "external_service", "service": "chat", "operation": "reply"}),
    ]
}

fn budget_full() -> Value {
    json!({
        "uses": 1, "requests": 2, "tokens_in": 3, "tokens_out": 4,
        "cost_usd_micros": 9_007_199_254_740_993_u64, "wall_seconds": 6,
        "cpu_seconds": 7, "egress_bytes": u64::MAX,
    })
}

fn grant_full() -> Value {
    json!({
        "id": ID, "resource": {"type": "files", "root": "/workspace", "access": "read_write"},
        "issued_to": "harness", "session": ID, "issued_at": AT,
        "expires_at": "2026-12-03T11:00:00Z", "confirmation": "once_per_session",
        "budget": budget_full(), "source": {"from": "generation", "generation": 1},
        "signature": {"key_id": "0102030405060708", "sig": "ab".repeat(64)},
    })
}

fn grant_minimal() -> Value {
    json!({
        "id": ID, "resource": {"type": "secret", "name": "api_key"}, "issued_to": "operator",
        "issued_at": AT, "confirmation": "never", "source": {"from": "operator"},
        "signature": {"key_id": "kernel", "sig": "cd".repeat(64)},
    })
}

fn origins() -> Vec<Value> {
    vec![
        json!({"origin": "interactive"}),
        json!({"origin": "channel", "name": "inbox"}),
        json!({"origin": "heartbeat"}),
        json!({"origin": "task", "task": ID, "external_ref": "external"}),
        json!({"origin": "task", "task": ID, "external_ref": null}),
        json!({"origin": "task", "external_ref": "工".repeat(128)}),
        json!({"origin": "subagent", "parent": ID}),
    ]
}

fn envelopes() -> Vec<Value> {
    let full = json!({
        "id": ID, "session": ID, "issued_to": "harness", "generation": 7, "mode": "ask_mutating",
        "origin": {"origin": "task", "task": ID, "external_ref": "external"},
        "grants": [grant_full(), grant_minimal()], "budget": budget_full(),
        "posture_digest": "a".repeat(64), "issued_at": AT, "expires_at": "2026-12-03T11:00:00Z",
        "signature": {"key_id": "kernel", "sig": "cd".repeat(64)},
    });
    let minimal = json!({
        "id": ID, "session": ID, "issued_to": "harness", "generation": 1, "mode": "read_only",
        "origin": {"origin": "heartbeat"}, "grants": [], "budget": {},
        "posture_digest": "a".repeat(64), "issued_at": AT, "expires_at": "2026-12-03T11:00:00Z",
        "signature": {"key_id": "kernel", "sig": "cd".repeat(64)},
    });
    vec![full, minimal]
}

fn call_requests() -> Vec<Value> {
    let full = json!({
        "call": ID, "tool": "terminal",
        "actions": [{"kind": "reason"}, execute_full(), harness_change(&classification_minimal()),
                    {"kind": "network_request", "host": "docs.example", "port": 443}],
        "summary": "例行检查", "input_digest": "f".repeat(64),
    });
    let minimal = json!({
        "call": ID, "tool": "terminal", "actions": [{"kind": "reason"}],
        "summary": "", "input_digest": "f".repeat(64),
    });
    vec![full, minimal]
}

fn exec_constraints() -> Value {
    json!({
        "profile": "workspace",
        "limits": {"wall_seconds": 5, "cpu_seconds": 1, "memory_bytes": null,
                   "max_processes": null, "output_bytes": 1024},
        "network": "none", "write_roots": ["/workspace"],
    })
}

fn decisions() -> Vec<Value> {
    let reason = |code: &str| json!([{"code": code, "message": "fixture"}]);
    vec![
        json!({"call": ID, "effect": "allow", "risk": "l2_strong_isolation", "reasons": [],
               "approval": null, "constraints": exec_constraints(), "audit_seq": 1}),
        json!({"call": ID, "effect": "allow", "risk": "l0_reasoning", "reasons": [],
               "audit_seq": 2}),
        json!({"call": ID, "effect": "ask", "risk": "l2_strong_isolation",
               "reasons": reason("needs_confirmation"), "approval": ID, "constraints": null,
               "audit_seq": 3}),
        json!({"call": ID, "effect": "deny", "risk": "l2_strong_isolation",
               "reasons": reason("deny_rule"), "approval": null, "constraints": null,
               "audit_seq": 4}),
        json!({"call": ID, "effect": "deny", "risk": null, "reasons": reason("stopped"),
               "audit_seq": u64::MAX}),
    ]
}

fn features() -> Vec<Value> {
    let mut features: Vec<Value> = [
        "uid_separation",
        "no_new_privs",
        "rlimits",
        "cgroup_limits",
        "seccomp",
        "user_namespace",
        "mount_namespace",
        "network_namespace",
        "jail",
        "capsicum",
        "rctl",
        "personal_data_hidden",
    ]
    .iter()
    .map(|feature| json!({ "feature": feature }))
    .collect();
    features.push(json!({"feature": "landlock", "abi": 255}));
    features
}

fn postures() -> Vec<Value> {
    let full = json!({
        "kind": "personal", "boundary": "vm", "principal_separation": "degraded",
        "egress_control": "cooperative", "sandbox_backend": "linux-landlock",
        "sandbox_features": [{"feature": "uid_separation"}, {"feature": "landlock", "abi": 6},
                             {"feature": "personal_data_hidden"}],
        "personal_mounts": ["/mnt/host home", "/mnt/机主"], "cpu_limit_millis": 2000,
        "memory_limit_bytes": 6_442_450_944_u64,
        "degraded": [{"code": "egress_not_enforced", "message": "No enforced egress filter"}],
        "determined_at": "2026-12-03T15:00:02Z",
    });
    let minimal = json!({
        "kind": "disposable", "boundary": "container", "principal_separation": "full",
        "egress_control": "enforced", "sandbox_backend": "none", "sandbox_features": [],
        "personal_mounts": [], "degraded": [], "determined_at": "2026-12-03T15:00:02Z",
    });
    vec![full, minimal]
}

fn taint_sources() -> Vec<Value> {
    vec![
        json!({"kind": "web", "reference": "https://docs.example/page", "call": ID,
               "at": "2026-12-04T02:03:04Z"}),
        json!({"kind": "repository", "reference": "值".repeat(256), "at": "2026-12-04T02:03:04Z"}),
    ]
}

fn audit_records() -> Vec<Value> {
    vec![
        json!({"v": 1, "seq": 1, "ts": "2026-12-04T02:03:04Z", "prev": GENESIS_HASH,
               "kind": "call.authorized", "principal": "harness", "summary": "未评级",
               "data": {"effect": "deny", "risk": null}}),
        json!({"v": 1, "seq": 2, "ts": "2026-12-04T02:03:05Z", "prev": "a".repeat(64),
               "kind": "extension.event", "principal": "kernel", "session": ID, "call": ID,
               "change": ID, "generation": 3, "summary": "字".repeat(200),
               "data": {"nested": {"list": [1, 2]}}}),
    ]
}

// ---------------------------------------------------------------------------
// The validator's own tests: a validator that accepts everything fails them.

fn toy(schema: Value) -> Schemas {
    Schemas::new([
        ("toy.schema.json", schema),
        (
            "other.schema.json",
            json!({"$defs": {"small": {"type": "integer", "maximum": 9}}}),
        ),
    ])
}

#[test]
fn the_validator_rejects_what_each_keyword_forbids() {
    let schemas = toy(json!({
        "type": "object", "additionalProperties": false, "required": ["id"],
        "properties": {
            "id": {"type": "integer", "minimum": 1, "maximum": u64::MAX},
            "name": {"type": "string", "minLength": 1, "maxLength": 2},
            "tag": {"enum": ["a", "b"]},
            "fixed": {"const": [1]},
            "list": {"type": "array", "minItems": 1, "maxItems": 2, "uniqueItems": true,
                     "items": {"$ref": "#/$defs/flag"}},
            "small": {"$ref": "other.schema.json#/$defs/small"},
            "map": {"type": "object", "additionalProperties": {"type": "string"}},
            "nullable": {"type": ["integer", "null"]},
            "one": {"oneOf": [{"type": "integer"}, {"minimum": 0}]},
            "any": {"anyOf": [{"type": "string"}, {"type": "null"}]},
            "code": {"type": "string", "pattern": "^[a-z]{2}$"},
            "line": {"type": "string", "pattern": "^[^\\r\\n\\u0085]*$"},
        },
        "$defs": {"flag": {"type": "boolean"}},
    }));
    let accepts = |document: &Value| schemas.accepts("toy.schema.json", document);
    assert!(accepts(&json!({"id": 1})));
    assert!(accepts(&json!({
        "id": u64::MAX, "name": "工工", "tag": "b", "fixed": [1], "list": [true, false],
        "small": 9, "map": {"k": "v"}, "nullable": null, "one": -1, "any": null,
        "code": "ab", "line": "工 x",
    })));
    for bad in [
        json!([]),
        json!({}),
        json!({"id": 0}),
        json!({"id": -1}),
        json!({"id": 1.5}),
        json!({"id": "1"}),
        json!({"id": 1, "extra": 1}),
        json!({"id": 1, "name": ""}),
        json!({"id": 1, "name": "abc"}),
        json!({"id": 1, "tag": "c"}),
        json!({"id": 1, "fixed": [2]}),
        json!({"id": 1, "list": []}),
        json!({"id": 1, "list": [true, false, true]}),
        json!({"id": 1, "list": [true, true]}),
        json!({"id": 1, "list": [1]}),
        json!({"id": 1, "small": 10}),
        json!({"id": 1, "map": {"k": 1}}),
        json!({"id": 1, "nullable": "x"}),
        json!({"id": 1, "one": 1}),
        json!({"id": 1, "one": -1.5}),
        json!({"id": 1, "any": 1}),
        json!({"id": 1, "code": "abc"}),
        json!({"id": 1, "code": "Ab"}),
        json!({"id": 1, "line": "a\u{85}b"}),
        json!({"id": 1, "line": "a\rb"}),
    ] {
        assert!(!accepts(&bad), "accepted {bad}");
    }
    let errors = schemas.errors("toy.schema.json", &json!({"id": 1}), Mode::AllPresent);
    assert!(
        errors.iter().any(|error| error.contains("\"name\"")),
        "{errors:?}"
    );
}

#[test]
#[should_panic(expected = "outside the subset")]
fn the_validator_refuses_keywords_it_does_not_implement() {
    toy(json!({"not": {"type": "null"}})).accepts("toy.schema.json", &json!(1));
}

#[test]
#[should_panic(expected = "unresolved reference")]
fn the_validator_refuses_dangling_references() {
    toy(json!({"$ref": "#/$defs/missing"})).accepts("toy.schema.json", &json!(1));
}

// ---------------------------------------------------------------------------
// The schema files.

#[test]
fn every_schema_file_is_listed_and_well_formed() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/v2");
    let on_disk: BTreeSet<String> = std::fs::read_dir(&directory)
        .expect("schemas/v2 exists")
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".schema.json"))
        .collect();
    let listed: BTreeSet<String> = FILES.iter().map(|(name, _)| (*name).to_owned()).collect();
    assert_eq!(on_disk, listed, "every schema file needs drift tests here");
    for (name, schema) in &SCHEMAS.0 {
        assert_eq!(schema["$schema"], DRAFT, "{name}");
        assert_eq!(schema["$id"], format!("{BASE}{name}"), "{name}");
        lint(name, schema, "");
    }
}

// Every object schema states additionalProperties, lists only declared keys
// as required, and every reference resolves.
fn lint(file: &'static str, node: &Value, at: &str) {
    let Value::Object(keywords) = node else {
        panic!("{file}{at}: a schema must be an object");
    };
    if keywords.get("type") == Some(&json!("object")) {
        assert!(
            keywords.contains_key("additionalProperties"),
            "{file}{at}: an object schema must state additionalProperties"
        );
    }
    if let Some(required) = keywords.get("required") {
        let declared = keywords.get("properties").and_then(Value::as_object);
        for name in required.as_array().expect("required is an array") {
            let name = name.as_str().expect("a property name");
            assert!(
                declared.is_some_and(|declared| declared.contains_key(name)),
                "{file}{at}: {name} is required but not declared"
            );
        }
    }
    if let Some(reference) = keywords.get("$ref") {
        SCHEMAS.resolve(file, reference.as_str().expect("$ref is a string"));
    }
    for (keyword, arg) in keywords {
        match keyword.as_str() {
            "properties" | "$defs" => {
                for (name, schema) in arg.as_object().expect("a map of schemas") {
                    lint(file, schema, &format!("{at}/{keyword}/{name}"));
                }
            }
            "items" => lint(file, arg, &format!("{at}/items")),
            "additionalProperties" if arg.is_object() => {
                lint(file, arg, &format!("{at}/additionalProperties"));
            }
            "oneOf" | "anyOf" => {
                for (index, schema) in arg.as_array().expect("a list").iter().enumerate() {
                    lint(file, schema, &format!("{at}/{keyword}/{index}"));
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// The types.

#[test]
fn actions_match_their_schema() {
    check_type::<Action>("action.schema.json", &actions(), &["vars"]);
}

#[test]
fn change_classifications_match_their_schema() {
    let examples = [classification_full(), classification_minimal()];
    check_type::<ChangeClassification>("change-classification.schema.json", &examples, &[]);
}

#[test]
fn resources_and_grants_match_their_schemas() {
    check_type::<Resource>("resource.schema.json", &resources(), &[]);
    check_type::<Grant>("grant.schema.json", &[grant_full(), grant_minimal()], &[]);
}

#[test]
fn budgets_and_usage_match_their_schemas() {
    check_type::<Budget>("budget.schema.json", &[budget_full(), json!({})], &[]);
    let zero = json!({
        "uses": 0, "requests": 0, "tokens_in": 0, "tokens_out": 0, "cost_usd_micros": 0,
        "wall_seconds": 0, "cpu_seconds": 0, "egress_bytes": 0,
    });
    check_type::<Usage>("usage.schema.json", &[budget_full(), zero], &[]);
}

#[test]
fn envelopes_match_their_schema() {
    check_type::<Envelope>("envelope.schema.json", &envelopes(), &[]);
}

#[test]
fn call_requests_and_decisions_match_their_schemas() {
    check_type::<CallRequest>("call-request.schema.json", &call_requests(), &["vars"]);
    check_type::<Decision>("decision.schema.json", &decisions(), &[]);
}

#[test]
fn isolation_attestations_and_postures_match_their_schemas() {
    let attestations = [
        json!({"level": "micro_vm", "features": [{"feature": "cgroup_limits"},
               {"feature": "landlock", "abi": 6}], "boundary": "app_sandbox",
               "backend": "probe-fixture"}),
        json!({"level": "sandbox", "features": [], "boundary": "container", "backend": "fixture"}),
    ];
    check_type::<IsolationAttestation>("isolation-attestation.schema.json", &attestations, &[]);
    check_type::<Posture>("posture.schema.json", &postures(), &[]);
}

#[test]
fn taint_and_audit_records_match_their_schemas() {
    check_type::<TaintSource>("taint-source.schema.json", &taint_sources(), &[]);
    let states = [
        json!({"sources": taint_sources(), "dropped": u64::MAX}),
        json!({"sources": [], "dropped": 0}),
    ];
    check_type::<TaintState>("taint-state.schema.json", &states, &[]);
    check_type::<AuditRecord>(
        "audit-record.schema.json",
        &audit_records(),
        &["data", "nested"],
    );
}

#[test]
fn nested_definitions_match_their_types() {
    let sources = [
        json!({"from": "generation", "generation": 1}),
        json!({"from": "approval", "approval": ID}),
        json!({"from": "operator"}),
    ];
    check_type::<GrantSource>("grant.schema.json#/$defs/grant_source", &sources, &[]);
    check_type::<SessionOrigin>(
        "envelope.schema.json#/$defs/session_origin",
        &origins(),
        &[],
    );
    let feature = "isolation-attestation.schema.json#/$defs/sandbox_feature";
    check_type::<SandboxFeature>(feature, &features(), &[]);
    let policies = [
        json!({"mode": "minimal"}),
        json!({"mode": "explicit", "vars": {"PROJECT_NAME": "m0", "LANG": "C.UTF-8"}}),
    ];
    check_type::<EnvPolicy>("action.schema.json#/$defs/env_policy", &policies, &["vars"]);
    let hosts = [
        json!({"match": "exact", "host": "api.example.org"}),
        json!({"match": "suffix", "suffix": ".example.org"}),
    ];
    check_type::<HostPattern>("resource.schema.json#/$defs/host_pattern", &hosts, &[]);
    let selectors = [json!("any"), json!({"list": ["/usr/bin/git", "cargo"]})];
    let selector = "resource.schema.json#/$defs/program_selector";
    check_type::<ProgramSelector>(selector, &selectors, &[]);
    let operations = [json!(["install", "remove", "upgrade"]), json!(["upgrade"])];
    let operation = "resource.schema.json#/$defs/package_operations";
    check_type::<PackageOperations>(operation, &operations, &[]);
    let limits = [
        execute_full()["limits"].clone(),
        execute_minimal()["limits"].clone(),
    ];
    check_type::<ExecLimits>("action.schema.json#/$defs/exec_limits", &limits, &[]);
    let constraints = "decision.schema.json#/$defs/exec_constraints";
    check_type::<ExecConstraints>(constraints, &[exec_constraints()], &[]);
    let reason = json!({"code": "deny_rule", "message": ""});
    check_type::<Reason>("decision.schema.json#/$defs/reason", &[reason], &[]);
    let degraded = json!({"code": "future_code", "message": "explanation"});
    check_type::<DegradedReason>(
        "posture.schema.json#/$defs/degraded_reason",
        &[degraded],
        &[],
    );
    let signature = json!({"key_id": "0102030405060708", "sig": "ab".repeat(64)});
    let reference = "common.schema.json#/$defs/capability_signature";
    check_type::<CapabilitySignature>(reference, &[signature], &[]);
}

// ---------------------------------------------------------------------------
// Bounds: serde and the schema agree on values at and just past each bound.

fn check_values<T: DeserializeOwned>(
    reference: &str,
    example: &Value,
    pointer: &str,
    values: &[Value],
) {
    for value in values {
        let mut document = example.clone();
        *document.pointer_mut(pointer).expect("the field exists") = value.clone();
        let (by_serde, by_schema) = verdicts::<T>(reference, &document);
        assert_eq!(
            by_serde, by_schema,
            "{reference}: {pointer} = {value}, serde accepts: {by_serde}, schema accepts: {by_schema}"
        );
    }
}

#[test]
fn integer_bounds_match_the_rust_types() {
    let feature = json!({"feature": "landlock", "abi": 6});
    let reference = "isolation-attestation.schema.json#/$defs/sandbox_feature";
    let u8s = [json!(0), json!(255), json!(256), json!(-1), json!(1.5)];
    check_values::<SandboxFeature>(reference, &feature, "/abi", &u8s);
    let request = json!({"kind": "network_request", "host": "localhost", "port": 443});
    let u16s = [json!(0), json!(65_535), json!(65_536), json!(-1)];
    check_values::<Action>("action.schema.json", &request, "/port", &u16s);
    let u32s = [json!(0), json!(u32::MAX), json!(u64::from(u32::MAX) + 1)];
    let execute = execute_minimal();
    check_values::<Action>(
        "action.schema.json",
        &execute,
        "/limits/wall_seconds",
        &u32s,
    );
    let u64s = [json!(0), json!(u64::MAX), json!(-1), json!(1.5), json!("1")];
    check_values::<Budget>("budget.schema.json", &budget_full(), "/uses", &u64s);
    let generations = [json!(0), json!(1), json!(u64::MAX), json!(-1)];
    let envelope = &envelopes()[1];
    check_values::<Envelope>(
        "envelope.schema.json",
        envelope,
        "/generation",
        &generations,
    );
    let decision = &decisions()[1];
    let sequence = [json!(0), json!(1), json!(u64::MAX)];
    check_values::<Decision>("decision.schema.json", decision, "/audit_seq", &sequence);
    // seq 1 is the start of the chain, so it takes the all-zero predecessor.
    let records = audit_records();
    let sequence = [json!(0), json!(1), json!(2), json!(u64::MAX)];
    check_values::<AuditRecord>("audit-record.schema.json", &records[0], "/seq", &sequence);
    check_values::<AuditRecord>("audit-record.schema.json", &records[1], "/seq", &sequence);
    let versions = [json!(0), json!(1), json!(2), json!(256)];
    check_values::<AuditRecord>("audit-record.schema.json", &records[1], "/v", &versions);
}

#[test]
fn length_and_count_bounds_match_the_decoders() {
    let summaries = [json!("工".repeat(200)), json!("工".repeat(201)), json!("")];
    let request = &call_requests()[1];
    check_values::<CallRequest>("call-request.schema.json", request, "/summary", &summaries);
    let record = &audit_records()[1];
    check_values::<AuditRecord>("audit-record.schema.json", record, "/summary", &summaries);
    let references = [json!(""), json!("值".repeat(256)), json!("值".repeat(257))];
    let source = &taint_sources()[0];
    check_values::<TaintSource>(
        "taint-source.schema.json",
        source,
        "/reference",
        &references,
    );
    let origin = json!({"origin": "task", "external_ref": "x"});
    let reference = "envelope.schema.json#/$defs/session_origin";
    let refs = [json!(""), json!("工".repeat(128)), json!("工".repeat(129))];
    check_values::<SessionOrigin>(reference, &origin, "/external_ref", &refs);
    let grants = [
        Value::Array(vec![grant_minimal(); 256]),
        Value::Array(vec![grant_minimal(); 257]),
    ];
    check_values::<Envelope>("envelope.schema.json", &envelopes()[1], "/grants", &grants);
    let sources = |n: usize| {
        let source = |i: usize| json!({"kind": "file", "reference": i.to_string(), "at": AT});
        Value::Array((0..n).map(source).collect())
    };
    let state = json!({"sources": [], "dropped": 0});
    let counts = [sources(0), sources(64), sources(65)];
    check_values::<TaintState>("taint-state.schema.json", &state, "/sources", &counts);
    let operations = [
        json!([]),
        json!(["install", "install"]),
        json!(["remove", "install"]),
    ];
    let reference = "resource.schema.json#/$defs/package_operations";
    check_values::<PackageOperations>(reference, &json!(["install"]), "", &operations);
}

// The identifiers' patterns and length bounds, value by value against the
// Rust decoders (`FromStr` through `try_from`; #322 review): at, inside and
// just past each bound, and the characters each pattern allows or refuses.
#[test]
fn identifier_patterns_and_lengths_match_the_decoders() {
    use andromeda_core::{ItemName, ProviderId, SecretName, SessionId};
    let names = |limit: usize| {
        let mut values = vec![
            json!("a"),
            json!("a".repeat(limit)),
            json!("a".repeat(limit + 1)),
            json!(format!("a{}", "9".repeat(limit - 1))),
            json!(""),
            json!("1a"),
            json!("_a"),
            json!("-a"),
            json!("A"),
            json!("aB"),
            json!("a_b"),
            json!("a-b"),
            json!("a b"),
            json!("a.b"),
            json!("a\n"),
            json!("é"),
            json!("aé"),
        ];
        values.push(json!(format!("a{}", "_".repeat(limit))));
        values
    };
    let common = |name: &str| format!("common.schema.json#/$defs/{name}");
    check_values::<SecretName>(&common("secret_name"), &json!("a"), "", &names(64));
    check_values::<ItemName>(&common("item_name"), &json!("a"), "", &names(64));
    check_values::<ProviderId>(&common("provider_id"), &json!("a"), "", &names(32));

    let uuids = [
        json!(ID),
        json!(ID.to_uppercase()),
        json!(ID.replace('-', "")),
        json!(format!("{{{ID}}}")),
        json!(&ID[..35]),
        json!(format!("{ID}0")),
        json!("7979a783-3202-1c37-81e0-5504bb5f6049"),
        json!("7979a783-3202-4c37-c1e0-5504bb5f6049"),
        json!("7979a783-3202-4c37-71e0-5504bb5f6049"),
        json!("00000000-0000-0000-0000-000000000000"),
        json!("7979a783_3202_4c37_81e0_5504bb5f6049"),
    ];
    check_values::<SessionId>(&common("uuid_v4"), &json!(ID), "", &uuids);

    let package = json!({"kind": "package_change", "manager": "apt", "operation": "install",
        "packages": ["curl"]});
    let packages = [
        json!("a"),
        json!("@org/a"),
        json!("libstdc++6"),
        json!("a.b_c-d"),
        json!("A9"),
        json!("a".repeat(128)),
        json!("a".repeat(129)),
        json!(""),
        json!("-a"),
        json!(".a"),
        json!("+a"),
        json!("/a"),
        json!("a b"),
        json!("a:b"),
        json!("a*"),
        json!("aé"),
    ];
    check_values::<Action>("action.schema.json", &package, "/packages/0", &packages);

    let host = "resource.schema.json#/$defs/host_pattern";
    let suffix = json!({"match": "suffix", "suffix": ".example.org"});
    // At least two labels after the dot; label syntax beyond that is the
    // decoder's alone (README, "What the schemas do not state").
    let suffixes = [
        json!(".a.b"),
        json!(".EXAMPLE.org."),
        json!(".abc"),
        json!(".ab"),
        json!("..ab"),
        json!(".a..b"),
        json!("."),
        json!(""),
        json!("abcd"),
        json!("a.bc"),
    ];
    check_values::<HostPattern>(host, &suffix, "/suffix", &suffixes);
}

// Where the schema is deliberately stricter than the decoder: an authorize
// request decodes its actions as proposals, so a request with 0 or 17 actions,
// or with an action that breaks an invariant the schema can state, still
// decodes. `validate_actions` then turns it into a denial (T01 section 4.8),
// not a 400. The schema describes a request that can be allowed.
#[test]
fn call_shape_and_action_invariants_are_checked_after_decoding() {
    let mut request = call_requests()[1].clone();
    let empty_packages = json!({"kind": "package_change", "manager": "apt",
        "operation": "install", "packages": []});
    let mut no_kinds = classification_minimal();
    no_kinds["kinds"] = json!([]);
    for actions in [
        vec![],
        vec![json!({"kind": "reason"}); 17],
        vec![empty_packages],
        vec![harness_change(&no_kinds)],
    ] {
        request["actions"] = Value::Array(actions);
        let (by_serde, by_schema) = verdicts::<CallRequest>("call-request.schema.json", &request);
        assert!(by_serde && !by_schema, "{request}");
        let call: CallRequest = serde_json::from_value(request.clone()).unwrap();
        assert!(call.validate_actions().is_err());
    }
}

// ---------------------------------------------------------------------------
// Enum and tag lists.

#[test]
fn string_enums_list_the_rust_variants() {
    // Principal parses through FromStr, whose error names no variants.
    let principals = variants!(Principal: Operator, Host, Harness, Tool, Kernel, Viewer);
    check_enum("common.schema.json#/$defs/principal", &principals, false);
    let needs = variants!(NetworkNeed: None, GatewayOnly, Allowlist, Full);
    check_enum("action.schema.json#/$defs/network_need", &needs, true);
    let purposes = variants!(ModelPurpose: Chat, Plan, Execute, Triage, Summarize, Embed, Other);
    check_enum("action.schema.json#/$defs/model_purpose", &purposes, true);
    let managers = variants!(PackageManager: Apt, Pkg, Npm, Pip, Cargo, Other);
    check_enum("action.schema.json#/$defs/package_manager", &managers, true);
    let ops = variants!(PackageOp: Install, Remove, Upgrade);
    check_enum("action.schema.json#/$defs/package_op", &ops, true);
    let rings = variants!(Ring: Ring0, Ring1, Ring2);
    check_enum(
        "change-classification.schema.json#/$defs/ring",
        &rings,
        true,
    );
    let directions = variants!(ChangeDirection: Tighten, Loosen, Neutral);
    check_enum(
        "change-classification.schema.json#/$defs/change_direction",
        &directions,
        true,
    );
    let kinds = variants!(HarnessKind: Tool, Skill, Agent, Hook, Memory, Schedule, Channel,
        UiPanel, Service, Package, ModelProvider, ModelRoute, PolicyRule, HarnessParam,
        LisaConfig);
    check_enum(
        "change-classification.schema.json#/$defs/harness_kind",
        &kinds,
        true,
    );
    let access = variants!(FileAccess: Read, Write, ReadWrite);
    check_enum("resource.schema.json#/$defs/file_access", &access, true);
    let confirmations = variants!(ConfirmationPolicy: Never, OncePerSession, Always);
    check_enum(
        "grant.schema.json#/$defs/confirmation_policy",
        &confirmations,
        true,
    );
    let modes = variants!(PermissionMode: ReadOnly, AskMutating, Auto);
    check_enum("envelope.schema.json#/$defs/permission_mode", &modes, true);
    let effects = variants!(Effect: Allow, Deny, Ask);
    check_enum("decision.schema.json#/$defs/effect", &effects, true);
    let risks =
        variants!(RiskLevel: L0Reasoning, L1Sandboxed, L2StrongIsolation, L3ExternalSideEffect);
    check_enum("decision.schema.json#/$defs/risk_level", &risks, true);
    let levels = variants!(IsolationLevel: None, Sandbox, MicroVm, Brokered);
    check_enum(
        "isolation-attestation.schema.json#/$defs/isolation_level",
        &levels,
        true,
    );
    let boundaries = variants!(MachineBoundary: Container, Vm, Jail, AppSandbox, None, Unknown);
    check_enum(
        "isolation-attestation.schema.json#/$defs/machine_boundary",
        &boundaries,
        true,
    );
    let postures = variants!(PostureKind: Disposable, Personal);
    check_enum("posture.schema.json#/$defs/posture_kind", &postures, true);
    let egress = variants!(EgressControl: Enforced, Cooperative, None);
    check_enum("posture.schema.json#/$defs/egress_control", &egress, true);
    let separation = variants!(PrincipalSeparation: Full, Degraded);
    check_enum(
        "posture.schema.json#/$defs/principal_separation",
        &separation,
        true,
    );
    let taints = variants!(TaintKind: Web, Mail, Repository, ThirdPartyMcp, Channel, Desktop,
        File, Unknown);
    check_enum("taint-source.schema.json#/$defs/taint_kind", &taints, true);
}

#[test]
fn budget_dimensions_are_the_budget_and_usage_fields() {
    let dimensions = variants!(BudgetDimension: Uses, Requests, TokensIn, TokensOut,
        CostUsdMicros, WallSeconds, CpuSeconds, EgressBytes);
    check_enum(
        "budget.schema.json#/$defs/budget_dimension",
        &dimensions,
        true,
    );
    let names: BTreeSet<String> = schema_enum("budget.schema.json#/$defs/budget_dimension")
        .into_iter()
        .collect();
    for file in ["budget.schema.json", "usage.schema.json"] {
        let (_, schema) = SCHEMAS.resolve("", file);
        let fields: BTreeSet<String> = schema["properties"]
            .as_object()
            .expect("properties")
            .keys()
            .cloned()
            .collect();
        assert_eq!(fields, names, "{file}");
    }
}

#[test]
fn tagged_unions_list_the_rust_variants() {
    let action = tags!(Action, "kind" {
        Action::Reason => "reason",
        Action::Inspect { .. } => "inspect",
        Action::ReadFile { .. } => "read_file",
        Action::WriteFile { .. } => "write_file",
        Action::CreateDirectory { .. } => "create_directory",
        Action::MoveFile { .. } => "move_file",
        Action::DeleteFile { .. } => "delete_file",
        Action::ParseUntrustedContent { .. } => "parse_untrusted_content",
        Action::Execute { .. } => "execute",
        Action::NetworkRequest { .. } => "network_request",
        Action::ModelCall { .. } => "model_call",
        Action::SystemChange { .. } => "system_change",
        Action::PackageChange { .. } => "package_change",
        Action::HarnessChange { .. } => "harness_change",
        Action::ExternalCall { .. } => "external_call",
    });
    check_tags("action.schema.json", &action, &actions());
    let resource = tags!(Resource, "type" {
        Resource::Files { .. } => "files",
        Resource::Exec { .. } => "exec",
        Resource::Network { .. } => "network",
        Resource::Model { .. } => "model",
        Resource::Secret { .. } => "secret",
        Resource::SystemSetting { .. } => "system_setting",
        Resource::Package { .. } => "package",
        Resource::Harness { .. } => "harness",
        Resource::ExternalService { .. } => "external_service",
    });
    check_tags("resource.schema.json", &resource, &resources());
    let env = tags!(EnvPolicy, "mode" {
        EnvPolicy::Minimal => "minimal",
        EnvPolicy::Explicit { .. } => "explicit",
    });
    let policies = [
        json!({"mode": "minimal"}),
        json!({"mode": "explicit", "vars": {}}),
    ];
    check_tags("action.schema.json#/$defs/env_policy", &env, &policies);
    let source = tags!(GrantSource, "from" {
        GrantSource::Generation { .. } => "generation",
        GrantSource::Approval { .. } => "approval",
        GrantSource::Operator => "operator",
    });
    let sources = [
        json!({"from": "generation", "generation": 1}),
        json!({"from": "approval", "approval": ID}),
        json!({"from": "operator"}),
    ];
    check_tags("grant.schema.json#/$defs/grant_source", &source, &sources);
    let origin = tags!(SessionOrigin, "origin" {
        SessionOrigin::Interactive => "interactive",
        SessionOrigin::Channel { .. } => "channel",
        SessionOrigin::Heartbeat => "heartbeat",
        SessionOrigin::Task { .. } => "task",
        SessionOrigin::Subagent { .. } => "subagent",
    });
    check_tags(
        "envelope.schema.json#/$defs/session_origin",
        &origin,
        &origins(),
    );
    check_feature_tags();
}

#[test]
fn host_patterns_and_program_selectors_have_the_rust_forms() {
    // ProgramSelector is untagged: "any", or an object with a list. A third
    // form fails to compile here until the schema has a branch for it.
    fn _exhaustive(selector: &ProgramSelector) {
        match selector {
            ProgramSelector::Any | ProgramSelector::List(_) => (),
        }
    }
    let (_, selector) = SCHEMAS.resolve("", "resource.schema.json#/$defs/program_selector");
    assert_eq!(selector["oneOf"][0], json!({"const": "any"}));
    assert_eq!(selector["oneOf"][1]["required"], json!(["list"]));
    assert_eq!(selector["oneOf"].as_array().map(Vec::len), Some(2));
    // HostPattern wraps a private enum, so serde's own list stands in for the match.
    let hosts = serde_variants::<HostPattern>(&json!({"match": "drift-test-unknown"}));
    assert_eq!(hosts, ["exact", "suffix"]);
    assert_eq!(
        branch_tags("resource.schema.json#/$defs/host_pattern", "match"),
        hosts
    );
}

fn check_feature_tags() {
    let feature = tags!(SandboxFeature, "feature" {
        SandboxFeature::UidSeparation => "uid_separation",
        SandboxFeature::NoNewPrivs => "no_new_privs",
        SandboxFeature::Rlimits => "rlimits",
        SandboxFeature::CgroupLimits => "cgroup_limits",
        SandboxFeature::Landlock { .. } => "landlock",
        SandboxFeature::Seccomp => "seccomp",
        SandboxFeature::UserNamespace => "user_namespace",
        SandboxFeature::MountNamespace => "mount_namespace",
        SandboxFeature::NetworkNamespace => "network_namespace",
        SandboxFeature::Jail => "jail",
        SandboxFeature::Capsicum => "capsicum",
        SandboxFeature::Rctl => "rctl",
        SandboxFeature::PersonalDataHidden => "personal_data_hidden",
    });
    let reference = "isolation-attestation.schema.json#/$defs/sandbox_feature";
    check_tags(reference, &feature, &features());
}
