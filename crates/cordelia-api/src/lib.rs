//! REST API endpoints, Prometheus metrics, health checks.
//!
//! Spec: seed-drill/specs/channels-api.md
//!
//! Also here is what a device does under a channel from its secret
//! (decision 2026-10-04), as plain functions over the node's database:
//! what it holds of its person, who counts and how a statement is applied
//! ([`person`]); publishing in a name it holds, and reading one
//! ([`publish`]); the one door for an entry from outside ([`take`]);
//! adding a device, in its two halves ([`adding`]); the part of a change
//! that needs the phrase ([`change`]); leaving a phrase ([`leaving`]);
//! what a device says of its person ([`look`]); and what a device does at
//! a relay for the channels of its own ([`at_relays`]), which the node
//! asks when it has leave to use a connection; and a read of a channel of
//! its own with places of its own ([`own_read`], decision 2026-10-17),
//! which is what a device reads before a carried name is let go
//! ([`let_go`]).
//!
//! What a relay holds of a generation that was left comes in only where
//! a person asks: the one function that judges a version for such a
//! carry, and a person's word for it, given with the phrase ([`carry`]);
//! the node's half of `cordelia sync carry` ([`carrying`]); and recovery,
//! on a machine that follows no phrase ([`recover`]).
//!
//! The commands a person types reach those through the routes of
//! [`commands`]. The sync adapter reads and publishes through [`publish`],
//! says which names a device syncs through [`names`], and a device's
//! local API for the names it holds is [`local`], through the same path.
//!
//! Messages between the person's own agents are sent and read through
//! [`messages`], behind the sender ([`sender`]), the reader ([`reader`])
//! and the marks ([`marks`]). A menu shows a person their messages, once
//! they turned that on, through [`display`] (decision 2026-12-26 (a
//! display)).
//!
//! A repository's list of the devices that share its channel is read with
//! git through [`git_list`] (decision 2026-11-06 (joining)): which
//! repository a clone is, a read of the clone's copy of its list, and
//! never back, each with nothing of the person's reaching git. Following a
//! repository, `cordelia subscribe` in a clone, is [`following`]; the
//! node's read of each list it follows, and what it then does, is
//! [`members_read`]; what the status says of each, [`repository_status`].
//!
//! A personal node serves [`configure_device_routes`]. A node of any
//! other role serves [`configure_routes`]: its identity, status and
//! metrics. No node serves the Channels API of the older kind (decision
//! 2026-11-10 (older kind), rule 2). Every route is answered to the
//! node's own user alone: the node serves them on a socket that settles
//! that before a route is reached (decision 2026-12-23 (socket), rule 2;
//! `cordelia-node/src/api_socket.rs`), so nothing here asks who asks.

pub mod adding;
pub(crate) mod arrivals;
pub mod at_relays;
pub mod bounds;
pub mod carry;
pub mod carrying;
pub mod change;
pub mod commands;
pub(crate) mod cut;
pub use cut::{CutNow, may_have_dropped_links};
pub mod display;
pub mod error;
pub mod following;
pub mod forgetting;
pub mod found;
pub mod git_list;
pub mod handlers;
pub mod held;
pub mod history;
pub mod kem;
mod kept_answer;
mod kept_reading;
pub mod leaks;
pub mod leaving;
pub mod let_go;
pub mod lists;
pub mod local;
pub mod look;
pub mod marks;
pub mod members;
pub mod members_read;
pub mod messages;
pub mod metrics_listener;
pub mod names;
pub mod native_lock;
pub mod never;
pub mod own_read;
pub mod person;
pub(crate) mod planted;
pub mod publish;
pub mod reader;
pub mod recover;
pub mod repository_status;
pub mod secret_devices;
pub mod secret_names;
pub mod secrets;
pub mod sender;
#[cfg(test)]
mod several;
pub mod shared;
pub mod shared_anew;
pub mod shared_messages;
pub mod shared_pass;
pub mod shared_routes;
pub mod shared_sender;
pub mod shared_status;
pub mod sharing;
pub mod sharing_routes;
pub mod state;
pub mod swept;
pub mod sync;
pub mod take;
pub mod types;
pub mod undealt;

use actix_web::web;

use native_lock::setup;

/// Configure the routes of a node that is not a personal node: a relay or
/// a bootnode. Of the Channels API it serves its identity alone (decision
/// 2026-11-10 (older kind), rule 2).
pub fn configure_routes(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api/v1/channels").route("/identity", web::post().to(handlers::identity)),
    );

    // Status (GET, operations.md §8)
    cfg.route("/api/v1/status", web::get().to(handlers::status));
    // Prometheus metrics (GET, outside /channels scope per spec §3.15)
    cfg.route("/api/v1/metrics", web::get().to(handlers::metrics));
    // The counters of the scale test, read with no lock (decision
    // 2026-10-22 §1.1, rule 3).
    cfg.route(
        "/api/v1/metrics/load",
        web::get().to(handlers::metrics_load),
    );
    shared_routes(cfg);
}

/// Configure the routes of a personal node (decision 2026-10-04 §10,
/// §16). It carries no channel of the older kind, so none of the Channels
/// API of that kind is served: no subscribing, no groups, no direct
/// channels, no keys to rotate. What it serves under the same paths is
/// the local API for the names it holds ([`local`]), whose publish goes
/// through the path that the sync adapter's goes through and says what
/// it was published over.
pub fn configure_device_routes(cfg: &mut web::ServiceConfig) {
    // How much of a request's body is read as JSON, and no more: what a
    // command hands the node is sized against it (§16).
    cfg.app_data(
        web::JsonConfig::default().limit(cordelia_core::protocol::LOCAL_API_BODY_MAX_BYTES),
    );
    cfg.service(
        web::scope("/api/v1/channels")
            .route("/publish", web::post().to(local::publish))
            .route("/entries", web::post().to(local::entries))
            .route("/delete-key", web::post().to(local::delete_key))
            .route("/identity", web::post().to(local::identity)),
    );
    // Status and metrics (GET): of the device's own
    // channels, and of nothing of the older kind.
    cfg.route("/api/v1/status", web::get().to(local::status));
    cfg.route("/api/v1/metrics", web::get().to(local::metrics));
    cfg.route(
        "/api/v1/metrics/load",
        web::get().to(handlers::metrics_load),
    );
    // Messages between the person's own agents (decision 2026-10-09
    // §4.2, and the sixth of decision 2026-10-25, rule 2), and a person's
    // display of them (decision 2026-12-26 (a display), section 3): a
    // personal node's.
    cfg.service(
        web::scope("/api/v1/messages")
            .route("/summary", web::post().to(messages::summary))
            .route("/announced", web::post().to(messages::announced))
            .route("/read", web::post().to(messages::read))
            .route("/send", web::post().to(messages::send))
            .route("/log", web::post().to(messages::log))
            .route("/allow", web::post().to(messages::allow))
            .route("/display", web::post().to(display::switch))
            .route("/display/log", web::post().to(display::log))
            .route("/display/mark", web::post().to(display::mark)),
    );
    // The names of a person's secrets (decision 2026-12-22 (secrets)): a
    // personal node's. None takes a value, and none has one to give.
    cfg.service(
        web::scope("/api/v1/secrets")
            .route("/list", web::post().to(secrets::list))
            .route("/references", web::post().to(secrets::references))
            .route("/add", web::post().to(secrets::add))
            .route("/accept", web::post().to(secrets::accept))
            .route("/to-do", web::post().to(secrets::to_do))
            .route("/done", web::post().to(secrets::is_done))
            .route("/remove", web::post().to(secrets::remove))
            .route("/ran", web::post().to(secrets::ran))
            .route("/known", web::post().to(secrets::know))
            .route("/stopped", web::post().to(secrets::stopped))
            .route("/clear", web::post().to(secrets::clear))
            .route("/names", web::post().to(secrets::names))
            // The values that Cordelia keeps itself (decision 2026-12-22 (native lock),
            // rule 5).
            .route("/value/held", web::post().to(native_lock::values::held))
            .route("/value/set", web::post().to(native_lock::values::set))
            // To set this device up for the secrets that Cordelia keeps itself
            // (decision 2026-12-22 (native lock), rule 3). What it keeps comes in
            // one call, which has a bound of its own.
            .route("/setup/read", web::post().to(setup::read))
            .route("/setup/held", web::post().to(setup::held))
            .service(
                web::resource("/setup/keep")
                    .app_data(
                        web::JsonConfig::default()
                            .limit(cordelia_core::protocol::SECRET_SETUP_BODY_MAX_BYTES),
                    )
                    .route(web::post().to(setup::keep_all)),
            ),
    );
    // Making, sharing and taking a shared channel (decision 2026-10-10
    // §5.6): a personal node's.
    cfg.service(
        web::scope("/api/v1/shared")
            .route("/new", web::post().to(sharing_routes::new))
            .route("/share", web::post().to(sharing_routes::share))
            .route("/accept", web::post().to(sharing_routes::accept))
            .route("/label", web::post().to(sharing_routes::label))
            .route("/rename", web::post().to(sharing_routes::rename))
            .route("/drop", web::post().to(sharing_routes::drop))
            .route("/anew", web::post().to(sharing_routes::anew))
            .route("/move", web::post().to(sharing_routes::move_to))
            .route("/stay", web::post().to(sharing_routes::stay))
            .route("/list", web::post().to(sharing_routes::list))
            .route("/seen", web::post().to(sharing_routes::seen))
            // Subscribing and messages in a shared channel (§4, §5.6).
            .route(
                "/subscribe",
                web::post().to(crate::shared_routes::subscribe),
            )
            // Following a repository: `subscribe` in a clone (decision
            // 2026-11-06 (joining), rule 2).
            .route("/follow", web::post().to(crate::shared_routes::follow))
            .route("/unfollow", web::post().to(crate::shared_routes::unfollow))
            .route(
                "/unsubscribe",
                web::post().to(crate::shared_routes::unsubscribe),
            )
            .route("/read", web::post().to(crate::shared_routes::read))
            .route("/send", web::post().to(crate::shared_routes::send))
            .route("/summary", web::post().to(crate::shared_routes::summary))
            .route("/log", web::post().to(crate::shared_routes::log)),
    );
    shared_routes(cfg);
}

/// The routes that a node of any role serves.
fn shared_routes(cfg: &mut web::ServiceConfig) {
    // A person's devices, under a recovery phrase (decision 2026-10-04 §5
    // to §8). No route takes a phrase, and none asks a yes: the command
    // does both, at a terminal.
    cfg.service(
        web::scope("/api/v1/devices")
            .route("/list", web::post().to(commands::list))
            .route("/clear", web::post().to(commands::clear))
            .route("/add/look", web::post().to(commands::add_look))
            .route("/add", web::post().to(commands::add))
            .route("/accept", web::post().to(commands::accept))
            .route("/leave", web::post().to(commands::leave))
            .route("/leave/sent", web::post().to(commands::leave_sent))
            .route("/leave/back", web::post().to(commands::leave_back))
            .route("/forget", web::post().to(commands::forget)),
    );
    cfg.route("/api/v1/phrase/make", web::post().to(commands::phrase_make));
    cfg.service(
        web::scope("/api/v1/change")
            .route("/prepare", web::post().to(commands::change_prepare))
            .route("/secrets", web::post().to(commands::change_secrets))
            .route("/make", web::post().to(commands::change_make)),
    );
    // A carry that a person asks for (decision 2026-10-04 §7.3): of one
    // name, from the generations that the device left.
    // With the recovery phrase, which the command is typed and the node
    // never sees: what a removed key signed (`/from`), and what the
    // command read in a generation that this device never held
    // (`/phrase/look`, `/read`, `/handed`). What comes in by those comes
    // in under a word that the phrase signed.
    cfg.service(
        web::scope("/api/v1/carry")
            .route("", web::post().to(carrying::carry))
            .route("/from/look", web::post().to(carrying::from_look))
            .route("/from", web::post().to(carrying::from_take))
            .route("/phrase/look", web::post().to(carrying::phrase_look))
            .route("/sessions", web::post().to(carrying::sessions_now))
            .route("/read", web::post().to(carrying::read_proved))
            .route("/read/part", web::post().to(carrying::read_part))
            .route("/handed", web::post().to(carrying::handed_take)),
    );

    // Recovery (decision 2026-10-04 §9): the phrase is typed at the
    // command, which hands the node the change entry that it made, the
    // secrets of the generations before, which the machine keeps, and a
    // word for the look.
    cfg.service(
        web::scope("/api/v1/recover")
            .route("/look", web::post().to(recover::look))
            .route("/make", web::post().to(recover::make))
            .route("/progress", web::post().to(recover::progress)),
    );

    // Sync adapters (decision 2026-09-30-agent-memory-sync §4.5)
    cfg.service(
        web::scope("/api/v1/sync")
            .route("/claude", web::post().to(sync::claude))
            .route("/map", web::post().to(sync::map))
            .route("/unmap", web::post().to(sync::unmap))
            .route("/never", web::post().to(sync::never))
            .route("/status", web::post().to(sync::sync_status)),
    );
    // Local history (decision 2026-09-30-agent-memory-sync §4.5b)
    cfg.service(
        web::scope("/api/v1/history")
            .route("/list", web::post().to(history::list_handler))
            .route("/show", web::post().to(history::show_handler))
            .route("/restore", web::post().to(history::restore_handler))
            .route("/drop", web::post().to(history::drop_handler)),
    );

    // Health check (GET, operations.md §8)
    cfg.route("/api/v1/health", web::get().to(handlers::health));

    // Connected peers (GET)
    cfg.route("/api/v1/peers", web::get().to(handlers::peers));
}
