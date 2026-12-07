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
        locked: false,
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

/// `rescue clear-safe-mode` online: restart the service the marker holds
/// (#311 ends safe mode only on a restart of that service), as andromedad
/// reports it in `/v2/health`; not in safe mode, nothing to clear. An
/// answer that does not say is not taken as "not in safe mode".
pub(super) fn clear_safe_mode(context: &Context) -> Result<(), CliError> {
    use crate::messages::RescueTarget;
    let output = context.output;
    let client = context.client();
    let health = context.request(&client, Method::Get, "/v2/health", None)?;
    let safe_mode = &health["safe_mode"];
    match safe_mode["active"].as_bool() {
        Some(true) => {}
        Some(false) => {
            return output.line(&Msg::Rescue(RescueMsg::NothingToClear {
                target: RescueTarget::SafeMode,
            }));
        }
        None => {
            return Err(super::failed(
                output,
                crate::failure::exit::RUNTIME,
                RescueMsg::SafeModeUnknown,
            ));
        }
    }
    let Some(service) = safe_mode["service"].as_str() else {
        return Err(super::failed(
            output,
            crate::failure::exit::RUNTIME,
            RescueMsg::SafeModeNoService,
        ));
    };
    crate::cmd::control::services(
        context,
        &crate::cmd::control::ServicesCommand::Restart {
            name: service.to_owned(),
        },
    )
}
