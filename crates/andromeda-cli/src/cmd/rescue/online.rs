//! Online mode (T10 §4.8): andromedad answers, so each step goes through
//! its endpoints. `status` is also all a non-root caller gets.

use serde_json::Value;

use crate::client::Method;
use crate::cmd::Context;
use crate::failure::CliError;
use crate::messages::{Msg, RescueMsg};
use crate::output::{Output, sanitize_line};

/// `rescue status` online: what `GET /v2/health` says (F06 §3.2).
pub(super) fn status(context: &Context) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    if output.json {
        let body = client
            .send_raw(Method::Get, "/v2/health", None)
            .map_err(|error| CliError::from_client(&error, &client, output))?;
        return Output::raw(&body);
    }
    let health = context.request(&client, Method::Get, "/v2/health", None)?;
    let text = |value: &Value| value.as_str().map(sanitize_line);
    output.line(&Msg::Rescue(RescueMsg::Header {
        direct: false,
        home: sanitize_line(&context.socket.display().to_string()),
    }))?;
    output.line(&Msg::Rescue(RescueMsg::Online {
        status: text(&health["status"]).unwrap_or_else(|| "?".to_owned()),
        generation: health["generation"]["current"]
            .as_u64()
            .or_else(|| health["generation"].as_u64()),
        stopped: health["stopped"]["active"].as_bool(),
        safe_mode: health["safe_mode"]["active"].as_bool(),
        tail_seq: health["audit"]["tail_seq"].as_u64(),
    }))
}
