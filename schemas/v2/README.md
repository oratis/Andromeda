# v2 wire schemas (T01-12)

JSON Schema (draft 2020-12) for the external wire types of `andromeda-core`,
as defined in T01 §4 ([`docs/v0.2/dev/T01-core-contracts.md`](../../docs/v0.2/dev/T01-core-contracts.md)).
The Rust types are the source of truth. The drift test
[`v2_schemas.rs`](../../crates/andromeda-core/tests/v2_schemas.rs) fails when a
schema and its type disagree.

| File | Rust type |
|---|---|
| `action.schema.json` | `Action`, with `EnvPolicy`, `ExecLimits`, `NetworkNeed`, `ModelPurpose`, `PackageManager`, `PackageOp` |
| `change-classification.schema.json` | `ChangeClassification`, with `Ring`, `ChangeDirection`, `HarnessKind` |
| `resource.schema.json` | `Resource`, with `FileAccess`, `ProgramSelector`, `HostPattern`, `PackageOperations` |
| `grant.schema.json` | `Grant`, with `ConfirmationPolicy`, `GrantSource` |
| `budget.schema.json` | `Budget`, with `BudgetDimension` |
| `usage.schema.json` | `Usage` |
| `envelope.schema.json` | `Envelope`, with `PermissionMode`, `SessionOrigin` |
| `call-request.schema.json` | `CallRequest` |
| `decision.schema.json` | `Decision`, with `Effect`, `RiskLevel`, `Reason`, `ExecConstraints` |
| `isolation-attestation.schema.json` | `IsolationAttestation`, with `IsolationLevel`, `MachineBoundary`, `SandboxFeature` |
| `posture.schema.json` | `Posture`, with `PostureKind`, `EgressControl`, `PrincipalSeparation`, `DegradedReason` |
| `taint-source.schema.json` | `TaintSource`, with `TaintKind` |
| `taint-state.schema.json` | `TaintState` |
| `audit-record.schema.json` | `AuditRecord` |
| `common.schema.json` | Shared definitions only: the IDs and names of 00 §5, integer widths, timestamps, absolute paths, `Principal`, `CapabilitySignature` |

Files refer to each other with relative `$ref`s; each `$id` is the file's
path under `https://github.com/oratis/Andromeda/schemas/v2/`.

## The drift test

`cargo test -p andromeda-core --test v2_schemas` checks, for every type, with
full and minimal examples taken from the wire goldens in the other `v2_*` tests:

- the example validates and deserializes, and what Rust serializes back
  validates with every declared property present (a Rust field missing from
  the schema, or a schema property Rust does not have, fails);
- adding an unknown key at each object level is rejected by both serde and
  the schema, except inside open maps (`EnvPolicy` `vars`, `AuditRecord` `data`);
- removing each key in turn is accepted by serde exactly when the schema
  accepts it (required versus optional, including the cross-field rules the
  schemas state: a task origin needs `task` or `external_ref`, an `ask`
  decision needs `approval`, audit `seq` 1 needs the all-zero `prev`);
- the bounds the test lists are accepted or rejected by both, at and just
  past each one: the integer widths (`u8`, `u16`, `u32`, `u64`), the
  `summary`, taint `reference` and `external_ref` lengths, the grant, taint
  source and package-operation counts;
- each identifier's `pattern` and length bounds agree with its Rust decoder,
  value by value: `secret_name`, `item_name`, `provider_id`, `uuid_v4`,
  package names and host suffixes, with values at, inside and past each bound
  and the characters each pattern allows or refuses;
- the types whose decoders also take a positional array are exactly the
  list in the test (`ARRAY_FORMS`; see below);
- every string enum and union tag list equals the Rust variants, through an
  exhaustive `match`: a new variant fails to compile until the test and the
  schema list it.

The test carries its own validator for the keywords these files use (`type`,
`enum`, `const`, `properties`, `required`, `additionalProperties`, `items`,
`minItems`, `maxItems`, `uniqueItems`, `oneOf`, `anyOf`, `$ref`, `minimum`,
`maximum`, `minLength`, `maxLength`, `pattern`). Any other keyword makes it
panic, and a new file in this directory must be registered in the test.
`pattern` is evaluated with the `regex` crate (a dev-dependency); the patterns
here mean the same there as in ECMA-262. `format` is an annotation only: a
`date-time` also has a `pattern`.

## What the schemas do not state

The Rust decoders check more than a schema can say. Not in the schemas:
path normalization, argv byte limits, reserved environment names, host and
suffix label syntax (a suffix's leading dot and two labels are stated), ring and kind consistency, `expires_at` after `issued_at`,
unrated denial codes, duplicate taint sources, and signatures.

Four differences go the other way. The first three are on purpose:

- `CallRequest` decodes its actions as proposals: 0 or more than 16 actions,
  or an action that breaks an invariant, still decodes and is then denied by
  `validate_actions` (T01 §4.8). The schema describes a request that can be
  allowed.
- `ChangeClassification` states what `validate()` requires when an `Action` is
  decoded: nonempty `kinds`, valid package names, nonempty egress entries.
  Decoding a classification on its own does not run `validate()`.
- Timestamps must end in `Z` (00 §4.1), which is what Rust writes. Decoders
  other than `Posture.determined_at` also accept a numeric offset.
- Every schema says `type: object`, but serde's derived visitors for structs
  and internally tagged enums also take the values as a positional array
  (`["files", "/work", "read"]` for a `files` resource). Eleven types do:
  `Action`, `CapabilitySignature`, `ChangeClassification`, `EnvPolicy`,
  `ExecLimits`, `Grant`, `GrantSource`, `HostPattern`, `Resource`,
  `SandboxFeature` and `SessionOrigin`, decoded on their own or nested. Three
  nested fields read through `encoding::object` and refuse an array there:
  `Action::Execute.limits` and `ExecConstraints.limits` (`ExecLimits`), and
  `Envelope.signature` (`CapabilitySignature`). The values
  pass the same checks either way, and digests are taken over what Rust
  writes back (an object), so the array form decides nothing differently. It
  is a known leniency, not a contract: a client must send objects. The test
  pins the list (`ARRAY_FORMS`, which probes top-level types only); the three
  nested exceptions are pinned in `tests/v2_sessions.rs` by
  `request_and_decision_require_named_json_objects` (`Action::Execute.limits`,
  `Envelope.signature`) and `exec_constraints_limits_refuse_the_array_form`
  (`ExecConstraints.limits`).
