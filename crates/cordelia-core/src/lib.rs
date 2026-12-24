//! Shared types, traits, config, and error types for Cordelia.
//!
//! Spec: seed-drill/specs/configuration.md

pub mod claude_code;
pub mod config;
pub mod error;
pub mod flush;
pub mod load;
pub mod lock;
pub mod protocol;
pub mod revision;
pub mod secret_forms;
pub mod secrets;
pub mod sync_name;
pub mod types;

pub use config::Config;
pub use error::CordeliaError;
pub use types::{ChannelId, ItemId, NodeId};
