use andromeda_core::{
    Action, ActionPlanV2, CapabilityKeyring, CapabilitySigningKey, TaskId, VersionedActionPlan,
    verify_capability_signature,
};
use andromeda_runtime::FileTaskStore;
use serde_json::Value;
use std::fs;
use tempfile::tempdir;

// Captured verbatim from the desktop-v0.1-final release (68f09b5) using
// andromeda --state-dir <temporary directory> task create-inspection /tmp.
const RECORD: &[u8] = include_bytes!("fixtures/task-record-desktop-v0.1-final.json");
const TASK: &str = "cf7757c0-f1ee-4755-a2e8-1ebe0b174fae";

#[test]
fn archive_record_loads_through_the_store_and_its_plan_upgrades_explicitly() {
    let dir = tempdir().unwrap();
    let store = FileTaskStore::open(dir.path()).unwrap();
    let path = dir.path().join(format!("{TASK}.00000000000000000000.json"));
    fs::write(&path, RECORD).unwrap();
    let record = store.get(TASK.parse::<TaskId>().unwrap()).unwrap();
    let original: Value = serde_json::from_slice(RECORD).unwrap();
    let mut encoded = serde_json::to_vec_pretty(&record).unwrap();
    encoded.push(b'\n');
    assert_eq!(encoded, RECORD);
    let VersionedActionPlan::V1(decoded) =
        serde_json::from_value(original["plan"].clone()).unwrap()
    else {
        panic!("expected legacy plan")
    };
    assert_eq!(decoded, record.plan);

    let upgraded = ActionPlanV2::try_from(&decoded).unwrap();
    let old = &decoded.actions[0];
    let new = &upgraded.actions[0];
    assert_eq!(upgraded.intent, decoded.intent);
    assert_eq!(upgraded.task_id, decoded.task_id);
    assert_eq!(
        (new.id, &new.name, &new.depends_on, new.risk, new.recovery),
        (old.id, &old.name, &old.depends_on, old.risk, old.recovery)
    );
    assert_eq!(
        new.action,
        Action::Inspect {
            path: "/private/tmp".into()
        }
    );
    let wire = serde_json::to_value(upgraded).unwrap();
    assert_eq!(wire["schema_version"], 2);
    assert!(wire["actions"][0].get("required_capabilities").is_none());
    assert!(wire.get("capabilities").is_none());
    assert_eq!(fs::read(path).unwrap(), RECORD);

    // Produced by the archived signing implementation for this fixture,
    // using the same public test-only seed and key id.
    let key = CapabilitySigningKey::from_seed(&[42; 32]);
    let mut capability = record.capabilities[0].clone();
    let signature = key.sign(&capability, "fixture").unwrap();
    assert_eq!(
        signature.sig,
        "125abf45f01cfce1e4b6fa9688bab6c6b9a54a7bb0e431e4aec243b9c7f20166d43b665b93c30c8ad8ce2386dd067560069041f63d4b33f2651286b517579208"
    );
    capability.signature = Some(signature);
    let mut keyring = CapabilityKeyring::new();
    keyring
        .insert_hex("fixture", &key.verifying_key_hex())
        .unwrap();
    assert!(verify_capability_signature(&capability, &keyring).is_verified());
}
