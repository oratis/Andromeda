//! Tool call → T01 actions (T11 §4.6).
//!
//! T11-7 replaces this with the full `tool-map.toml` table. Until then every
//! tool is mapped by the table's last row, "unknown tool":
//! `ExternalCall { service: "lisa", operation: <tool> }`, which the kernel
//! rates L3 and does not allow without a grant — the gate fails closed for
//! everything it cannot describe precisely.

use std::path::Path;

use andromeda_core::Action;
use serde_json::Value;

/// The actions of one call, or `(reason code, message)` for a call the gate
/// refuses locally.
pub(crate) fn actions(
    tool: &str,
    _input: &Value,
    _cwd: &Path,
) -> Result<Vec<Action>, (String, String)> {
    if tool.parse::<andromeda_core::ItemName>().is_err() {
        return Err((
            "invalid_tool_name".to_owned(),
            format!("the tool name {tool:?} cannot be described to the policy engine"),
        ));
    }
    Ok(vec![Action::ExternalCall {
        service: "lisa".to_owned(),
        operation: tool.to_owned(),
    }])
}
