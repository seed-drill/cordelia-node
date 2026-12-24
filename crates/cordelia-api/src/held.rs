//! What a node that is held up answers.
//!
//! Who may ask at all is settled before a route is reached: the local API
//! is a socket that answers the node's own user alone (decision
//! 2026-12-23 (socket), rule 2; `cordelia-node/src/api_socket.rs`). There
//! is no token to check here.

use actix_web::HttpRequest;

use crate::error::ApiError;
use crate::state::AppState;

/// Refuse a request that a node which is held up does not answer, with
/// why it is held up (decision 2026-10-04 §10.1; decision 2026-11-10
/// (older kind), rules 6 and 9). Held up by its database, from a later
/// version or from before alpha.19, or by a step of it that did not
/// finish, a node answers every `GET` and nothing else:
/// what it would read is not its database, and it writes nothing there.
/// Every handler comes through here before it does anything, but two that
/// answer in either case: `/api/v1/health`, which reads nothing, and
/// `/api/v1/metrics/load`, which takes no lock (whether a node is held up
/// is read under one).
pub fn refuse_while_held(req: &HttpRequest, state: &AppState) -> Result<(), ApiError> {
    match state.held.why() {
        Some(held) if req.method() != actix_web::http::Method::GET => {
            Err(ApiError::Held(held.says().to_string()))
        }
        _ => Ok(()),
    }
}
