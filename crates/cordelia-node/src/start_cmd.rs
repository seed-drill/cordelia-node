//! `cordelia start`: the node's run, its loop, local history and the sync adapter loop.
//! Moved out of `main.rs` whole.

use super::*;

use cordelia_network::connection::Sockets;
use cordelia_node::api_socket::{self, NotListening};

/// The name of the file in a node's data directory that the node holds a
/// lock on for as long as it runs.
pub(crate) const NODE_LOCK: &str = "node.lock";

/// What became of a try at the lock on a data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Lock {
    /// This node holds it.
    Held,
    /// Another node holds it: this one does not start.
    AnotherNode,
    /// It could not be taken, for any other reason, as the system says
    /// it: the node starts without it.
    NotTaken(String),
}

/// What a node makes of the system's answer to its try at the lock
/// (decision 2026-10-04 §10.1). **Only that another node holds the lock
/// keeps this one from starting.** Any other failure, whatever it is,
/// leaves the node with no lock, and it starts all the same: a volume
/// that knows no locks is one where a node must still run.
pub(crate) fn lock_tried(tried: Result<(), std::fs::TryLockError>) -> Lock {
    match tried {
        Ok(()) => Lock::Held,
        Err(std::fs::TryLockError::WouldBlock) => Lock::AnotherNode,
        Err(std::fs::TryLockError::Error(e)) => Lock::NotTaken(e.to_string()),
    }
}

/// Try the lock on `file`, and where another holds it, try again every
/// few milliseconds until `wait` has passed (decision 2026-10-04 §10.1):
/// a command that asks the lock holds it for a moment only
/// ([`lock_of`]), and a node started in that moment is not stopped by it.
/// Whatever else the system answers is answered at once.
pub(crate) fn lock_tried_within(file: &std::fs::File, wait: std::time::Duration) -> Lock {
    let until = std::time::Instant::now() + wait;
    loop {
        match lock_tried(file.try_lock()) {
            Lock::AnotherNode if std::time::Instant::now() < until => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            tried => return tried,
        }
    }
}

/// The node goes on with no lock on its data directory: it says so in
/// its log, once, with why the lock could not be taken.
pub(crate) fn goes_on_with_no_lock(data_dir: &std::path::Path, why: &str) -> Option<std::fs::File> {
    tracing::warn!(
        "the lock on the data directory {} could not be taken ({why}): the node goes on \
         without it, and nothing stops a second node from being started on that directory",
        data_dir.display()
    );
    None
}

/// Take the lock that says a node is running on the data directory
/// `data_dir` (decision 2026-10-04 §10.1): an advisory lock on a file
/// there, which the system lets go of when the process ends, however it
/// ends. The file that is returned holds it, and is kept for the life of
/// the process.
///
/// Where another process holds it for longer than
/// [`cordelia_core::protocol::NODE_LOCK_WAIT_MS`], a node is running on
/// that directory: this one says so, and has changed nothing. (A command
/// that asks the lock holds it for a moment only, and is waited out.) The
/// file holds nothing, and is left where it is when the node stops.
///
/// **Nothing else keeps the node from starting** ([`lock_tried`]). Where
/// the lock cannot be taken for any other reason (the volume knows no
/// such lock, or the file cannot be opened), the node says so once and
/// goes on without it: `None` is returned.
pub(crate) fn lock_data_dir(data_dir: &std::path::Path) -> anyhow::Result<Option<std::fs::File>> {
    let path = data_dir.join(NODE_LOCK);
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = match options.open(&path) {
        Ok(file) => file,
        Err(e) => return Ok(goes_on_with_no_lock(data_dir, &e.to_string())),
    };
    let wait = std::time::Duration::from_millis(cordelia_core::protocol::NODE_LOCK_WAIT_MS);
    match lock_tried_within(&file, wait) {
        Lock::Held => Ok(Some(file)),
        Lock::AnotherNode => {
            anyhow::bail!("{}", another_node_says(data_dir, std::env::consts::OS))
        }
        Lock::NotTaken(why) => Ok(goes_on_with_no_lock(data_dir, &why)),
    }
}

/// What a node says where another runs on its data directory `data_dir`,
/// on the system named. It is most often the service, which a person who
/// types `cordelia start` may not know of: the words name `cordelia
/// status` and the command that restarts the service there.
pub(crate) fn another_node_says(data_dir: &std::path::Path, os: &str) -> String {
    format!(
        "another node runs on the data directory {}, and a data directory is for one node only. \
         Nothing was changed. That node is probably the service. Run cordelia status to see. To \
         restart it:\n  {}\nOr give this node its own directory.",
        data_dir.display(),
        restart_command(os)
    )
}

/// What a node says where it cannot listen on the socket of its local API
/// in `data_dir` (decision 2026-12-23 (socket), rule 4), and so does not
/// start.
pub(crate) fn cannot_listen_says(data_dir: &std::path::Path, why: &NotListening) -> String {
    let socket = api_socket::path_of(data_dir);
    let socket = socket.display();
    match why {
        NotListening::AnotherNode => another_node_says(data_dir, std::env::consts::OS),
        NotListening::AnotherUsers(user) => format!(
            "The socket {socket} belongs to another user of this machine (user ID {user}), who \
             started a node here. The node cannot tell if that node still runs. If it does not, \
             remove {} and {socket}. Then start the node again.",
            data_dir.join(NODE_LOCK).display()
        ),
        NotListening::NotASocket => format!(
            "The node needs the path {socket} for its socket, and something else is there. \
             Cordelia did not make it, so it was left as it is. Move it away, then start the node \
             again."
        ),
        NotListening::Refused(why) => format!(
            "The node cannot make its socket at {socket}: {why}. The data directory must be yours \
             to write in, on a disk that can hold a socket."
        ),
    }
}

/// What a node says where the address of its metrics listener cannot be
/// bound (#105). It names where the address was set: the file, or the
/// variable.
pub(crate) fn metrics_cannot_listen_says(
    addr: std::net::SocketAddr,
    why: &std::io::Error,
    metrics: &config::MetricsConfig,
) -> String {
    let (named, off) = metrics.set_by();
    format!(
        "The metrics listener cannot listen at {addr}: {why}. Change {named}. To turn the \
         listener off, {off}."
    )
}

/// What a node says where its metrics listener listens at an address that
/// is not loopback (#105). Anyone who can reach that address reads the
/// counts, with no token.
pub(crate) fn metrics_beyond_this_machine_says(
    addr: std::net::SocketAddr,
    metrics: &config::MetricsConfig,
) -> Option<String> {
    let (named, _) = metrics.set_by();
    cordelia_api::metrics_listener::beyond_this_machine(&addr).then(|| {
        format!(
            "The metrics listener listens at {addr}, which other machines can reach. Anyone \
             who reaches it reads the counts, with no token. Keep it behind a firewall, or set \
             {named} to a loopback address."
        )
    })
}

/// `cordelia start`. Where the log is JSON, a node that fails, as one
/// that cannot start, says why in the log, as one JSON line, and exits
/// with 1. Nothing is then written as text, so that a log store reads
/// every line (#105). Before the log is set up, as where its format is
/// refused, the reason is written as text.
pub(crate) fn cmd_start(config_path: &str) -> anyhow::Result<()> {
    let mut log_is_json = false;
    match start_node(config_path, &mut log_is_json) {
        Err(e) if log_is_json => {
            tracing::error!(error = %format!("{e:#}"), "the node failed");
            std::process::exit(1)
        }
        other => other,
    }
}

fn start_node(config_path: &str, log_is_json: &mut bool) -> anyhow::Result<()> {
    let config_file = config::expand_tilde(config_path);
    let mut config = Config::load(&config_file)?;
    config.apply_env_overrides();
    let data_dir = config.data_dir();

    // Logging is set up before anything else is done, so that what the
    // schema's steps say when the database is opened is in the log. A
    // format that this version does not take is refused here, and a
    // metrics address next, before anything is bound or written (#105).
    let log_format = config.logging.log_format()?;
    init_tracing(&config.logging.level, log_format, &data_dir);
    *log_is_json = log_format == config::LogFormat::Json;
    let metrics_addr = config.metrics.address()?;

    // Verify init has been run
    let identity_path = data_dir.join("identity.key");
    if !identity_path.exists() {
        anyhow::bail!("The node is not initialised. Run cordelia init first.");
    }

    let identity = NodeIdentity::from_file(&identity_path)?;

    let p2p_port = config.node.p2p_port;

    // The metrics listener, where one is set, is bound before anything is
    // written (#105): a node that cannot listen where it was told to
    // changes nothing.
    let metrics_listener = metrics_addr
        .map(|addr| {
            std::net::TcpListener::bind(addr)
                .map_err(|e| anyhow::anyhow!(metrics_cannot_listen_says(addr, &e, &config.metrics)))
        })
        .transpose()?;

    // A data directory is one node's (decision 2026-10-04 §10.1): the
    // lock on it is taken before the database is opened, and is held for
    // as long as the process lives. A second node on the same directory
    // says so here and changes nothing.
    let one_node = lock_data_dir(&data_dir)?;

    // A data directory that others can read, write or enter is set to
    // its owner's alone, with the configuration file in it, and the log
    // says so once. It is done here, with the lock held, and before the
    // socket is made in it.
    #[cfg(unix)]
    if let Some(says) = keep_private(&data_dir, &config_file) {
        tracing::warn!("{says}");
    }

    // The socket of the local API is made under the lock, and before the
    // database is opened (decision 2026-12-23 (socket), rule 4): a node
    // that cannot listen has changed nothing of its data.
    let api_listener = api_socket::listen(&data_dir, one_node.is_some())
        .map_err(|why| anyhow::anyhow!(cannot_listen_says(&data_dir, &why)))?;

    // Open database. One from a later version is refused (decision
    // 2026-10-04 §10.1), and so is one from before alpha.19 (decision
    // 2026-11-10 (older kind), rule 6). A personal node then stays up,
    // over a database of its own in memory, and says so in its status:
    // nothing of the one on disk is read or changed, and under a service
    // that restarts what stops, stopping would be a loop. A node of any
    // other role carries what other nodes hand it, and does not start
    // without its database: it says why, and stops.
    let db_path = data_dir.join("cordelia.db");
    let (conn, open_held) = open_the_nodes_database(&db_path, &config)?;

    let version = env!("CARGO_PKG_VERSION");
    let role = &config.network.role;
    let log_level = &config.logging.level;
    let hot_min = config.governor.hot_min;
    let hot_max = config.governor.hot_max;
    let warm_min = config.governor.warm_min;
    let warm_max = config.governor.warm_max;

    // A daemon prints no banner: the log says that it started.
    tracing::info!(
        version,
        %role,
        %log_level,
        hot_min,
        hot_max,
        warm_min,
        warm_max,
        "node starting"
    );

    let personal = config.network.role == "personal";

    // Build app state
    let identity_arc = std::sync::Arc::new(identity);

    let state = web::Data::new(cordelia_api::state::AppState {
        load: Default::default(),
        db: cordelia_core::lock::TimedLock::new(conn),
        identity: NodeIdentity::from_seed(*identity_arc.seed())?,
        home_dir: data_dir.clone(),
        started_at: std::time::Instant::now(),
        sync_errors: std::sync::atomic::AtomicU64::new(0),
        peers_hot: std::sync::atomic::AtomicU64::new(0),
        peers_warm: std::sync::atomic::AtomicU64::new(0),
        // The P2P loop is started below, with this state.
        networked: true,
        peers: Default::default(),
        relays: Default::default(),
        sync_control: Default::default(),
        own_channels: Default::default(),
        secrets: Default::default(),
        held: Default::default(),
        history: Default::default(),
    });
    // How many messages a folder's agent sends in an hour (decision
    // 2026-10-09 §6): the configuration may lower it, and was refused on
    // loading where it raised it.
    state
        .own_channels
        .set_per_folder_per_hour(config.messages.per_folder_per_hour as usize);
    cordelia_api::bounds::set_usual(config.messages.hold());
    // Read as the node starts, and not again (decision 2026-12-22
    // (secrets), rule 10).
    state.secrets.set(config.secrets.enabled);

    // A node whose database is from a later version, or from before
    // alpha.19, is held up for as long as it runs, and touches nothing. A
    // personal node that is not judges the change entries it kept, before
    // its sync loop and its first pass are started (decision 2026-10-24
    // (removal), rule 12; decision 2026-11-10 (older kind), rule 9).
    let held = open_held.is_some();
    if personal && !held {
        open_leaks(&state, &data_dir, config.secrets.enabled);
    }
    match open_held {
        Some(why) => state.held.hold(why),
        None if personal => {
            judge_kept_at_start(&state);
            cordelia_api::secret_names::at_start(&state);
        }
        None => {}
    }

    // A personal node keeps local history of what sync replaces.
    if personal && !held {
        start_history(&state, &config.history);
    }

    // A personal node checks and opens what its store holds of its
    // personal channel once, with the lock let go, on a thread of its
    // own: a read of it under the lock then checks only what was stored
    // since, from the first one after start. A node that is held up
    // reads nothing ahead.
    cordelia_api::names::read_ahead_at_start(state.clone().into_inner(), personal);

    // Start the tokio/actix runtime with graceful shutdown
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(async {
        let api = api_socket::path_of(&data_dir);
        tracing::info!(api = %api.display(), p2p_port, "starting node");

        // ── P2P transport ──────────────────────────────────────────
        let accepts_inbound = config.network.accepts_inbound();
        let sockets = p2p_sockets(&identity_arc, &config.network, p2p_port)?;
        let dials_ipv6 = match &sockets {
            Sockets::Listens(endpoint) => {
                let p2p_local = endpoint.local_addr()?;
                tracing::info!(%p2p_local, "P2P endpoint listening");
                p2p_local.is_ipv6()
            }
            Sockets::Dials(dialler) => {
                let ipv6 = dialler.dials_ipv6();
                tracing::info!(
                    ipv6,
                    "P2P endpoint dials out only, from a new socket each time; nothing listens"
                );
                ipv6
            }
        };
        // The port others can dial, sent in the handshake: none if this
        // node does not listen.
        let advertised_port = if accepts_inbound { p2p_port as u16 } else { 0 };

        // ── Connection manager ─────────────────────────────────────
        let roles = p2p::handshake_roles(&config.network.role);
        let allow_private = config.network.allow_private_addresses;
        let conn_mgr = cordelia_network::connection::ConnectionManager::new(
            identity_arc.clone(),
            sockets,
            roles,
            advertised_port,
        );

        // ── The relays this node dials ───────────────────────────────
        // Its configured relays or, for a personal node that names none,
        // the default ones, each with the key that must answer (decision
        // 2026-09-30 §4.6); none for a bootnode. The P2P loop dials them
        // and keeps trying the ones that are not connected, so starting
        // never waits on a relay that is unreachable.
        let configured: Vec<(String, Option<String>)> = config
            .network
            .bootnodes
            .iter()
            .map(|b| (b.addr.clone(), b.key.clone()))
            .collect();
        let relays = cordelia_network::bootstrap::relays_dialled(&config.network.role, &configured)
            .map_err(|e| anyhow::anyhow!("network.bootnodes: {e}"))?;
        for relay in &relays {
            if relay.key.is_none() {
                tracing::warn!(
                    relay = %relay.host,
                    "no key is configured for this relay: whichever node answers there is accepted"
                );
            }
        }
        tracing::info!(count = relays.len(), "relays configured");

        // ── P2P background loop ─────────────────────────────────────
        // Owns the ConnectionManager. Accepts inbound connections and
        // updates peer counts in the shared AppState atomics.
        let p2p_state = state.clone();
        let p2p_shutdown = tokio::sync::watch::channel(false);
        let mut p2p_shutdown_rx = p2p_shutdown.1.clone();
        let role_for_p2p = config.network.role.clone();

        // ── Sync adapter (decision 2026-09-30 §4.5) ─────────────────
        // Runs while a Claude Code directory is configured. A change of
        // setting takes effect at once: it wakes the loop, and a cycle
        // that was already running stops (see `SyncControl`).
        if config.network.role == "personal" {
            if state.held.why().is_none() {
                messages_at_start(&state);
            }
            tokio::spawn(run_sync_loop(state.clone()));
        }

        // Relays are configured by name, so the names are resolved again
        // while the node runs, not only at startup.
        let relay_addrs = p2p::RelayAddrs::default();
        // The relays as the configuration names them, whether or not a
        // name resolves: what the node is set up with.
        let relays_set_up = relays.clone();
        // Whether each relay can be reached, on a device (decision
        // 2026-10-19 §1): shared by its passes, its dials and the
        // lookups of its relays' names.
        let reach =
            (config.network.role == "personal").then(|| {
                cordelia_node::device_entries::Reach::new(
                    cordelia_node::device_entries::Clock::system(),
                )
            });
        // A device that dials IPv4 and IPv6 dials a relay at both
        // (decision 2026-12-31, rules 1 and 6). A relay's own dials have one
        // address for each name.
        let both = config.network.role == "personal" && dials_ipv6;
        if !relays.is_empty() {
            tokio::spawn(p2p::keep_relays_resolved(
                relays,
                relay_addrs.clone(),
                both,
                reach.clone(),
            ));
        }

        let p2p_handle = tokio::spawn(async move {
            p2p::p2p_loop(
                conn_mgr,
                p2p_state,
                &mut p2p_shutdown_rx,
                p2p::LoopConfig {
                    allow_private_addresses: allow_private,
                    role: p2p::Role::of(&role_for_p2p),
                    gov_config: config.governor.clone(),
                    relays_set_up,
                    relay_addrs,
                    max_storage_bytes: config.node.max_storage_bytes,
                    relay_ask_again: std::time::Duration::from_secs(
                        config.replication.relay_ask_again_secs.clamp(1, 86_400),
                    ),
                    most_proved: config.limits.most_proved_on_a_connection(),
                    reach,
                    members_read: config.members.read_interval(),
                },
            )
            .await;
        });

        // ── HTTP API ───────────────────────────────────────────────
        // A personal node serves the local API of a device, and no node
        // the Channels API of the older kind (decision 2026-11-10 (older
        // kind), rule 2). It is served on the socket that was made before
        // the database was opened, to the node's own user alone, and on
        // nothing else (decision 2026-12-23 (socket), rules 1 and 2).
        let serves_a_device = config.network.role == "personal";
        let metrics_state = state.clone();
        let server = api_socket::serve(api_listener, move |routes| {
            routes.app_data(state.clone());
            match serves_a_device {
                true => cordelia_api::configure_device_routes(routes),
                false => cordelia_api::configure_routes(routes),
            }
        })?;

        let server_handle = server.handle();
        let p2p_shutdown_tx = p2p_shutdown.0;

        // ── The metrics listener (#105) ────────────────────────────
        // Where one is set: GET /metrics, with no token, and nothing else,
        // on a thread of its own. It holds METRICS_MAX_CONNECTIONS at
        // once, each for one stream timeout at most
        // (cordelia_api::metrics_listener). It is stopped with the node. A
        // scrape takes no lock of the database, so no work waits for it.
        let metrics = match metrics_listener {
            Some(listener) => {
                let listen = listener.local_addr()?;
                let started = cordelia_api::handlers::started_at_unix(&metrics_state);
                let listening = cordelia_api::metrics_listener::start(listener, move || {
                    cordelia_api::handlers::scrape_text(&metrics_state, started)
                })?;
                tracing::info!(%listen, "metrics listener started");
                if let Some(says) = metrics_beyond_this_machine_says(listen, &config.metrics) {
                    tracing::warn!("{says}");
                }
                Some(listening)
            }
            None => None,
        };

        tracing::info!("P2P layer ready, accepting connections");

        // The node runs until it is told to stop, or one of its parts ends
        // by itself. Then every part is told to stop, and the node waits
        // for them a bounded time, whatever one of them is waiting for.
        let stopped = run_until_stopped(
            server,
            p2p_handle,
            async {
                shutdown_signal().await;
                tracing::info!("shutdown signal received, stopping");
            },
            move || {
                let _ = p2p_shutdown_tx.send(true);
                // Gracefully: a request being handled finishes, and what is
                // still open after one stream timeout is closed. So, as a
                // rule, the process does not end in the middle of a request.
                // actix-server before 2.9.1 could wait for ever here (#99).
                // The server's own future says when it has stopped.
                tokio::spawn(server_handle.stop(true));
                // A scrape has nothing to finish that a scraper needs.
                drop(metrics);
            },
            std::time::Duration::from_secs(cordelia_core::protocol::NODE_STOP_TIMEOUT_SECS),
        )
        .await;

        match &stopped.server {
            None => tracing::warn!("the HTTP server did not stop in time; exiting without it"),
            Some(Err(e)) => tracing::error!(error = %e, "the HTTP server failed"),
            Some(Ok(())) => {}
        }
        match &stopped.p2p {
            None => tracing::warn!("the P2P loop did not stop in time; exiting without it"),
            Some(Err(e)) => tracing::error!(error = %e, "the P2P loop failed"),
            Some(Ok(())) => tracing::info!("P2P shutdown complete"),
        }
        stopped.result()
    });
    // Tasks still running are dropped. Work that cannot be interrupted (a
    // sync cycle, a database write) is given one stream timeout to finish,
    // and is then left as a crash would leave it.
    runtime.shutdown_timeout(std::time::Duration::from_secs(
        cordelia_core::protocol::STREAM_TIMEOUT_SECS,
    ));
    result
}

/// How a node's run ended.
pub(crate) struct Stopped<S, P> {
    /// Whether the node was told to stop. If it was not, one of its parts
    /// ended by itself, and that stopped the node.
    pub(crate) told: bool,
    /// What the HTTP server finished with, if it finished in time.
    pub(crate) server: Option<S>,
    /// What the peer-to-peer loop finished with, if it finished in time.
    pub(crate) p2p: Option<P>,
}

impl<E: std::fmt::Display, F: std::fmt::Display> Stopped<Result<(), E>, Result<(), F>> {
    /// What the node exits with: success only if it was told to stop, and
    /// both its parts stopped in time and without failing.
    ///
    /// A node that stopped because one of its parts ended has failed, and
    /// whatever runs it starts it again. One that gave up on a part did
    /// stop, but not cleanly, and says so.
    pub(crate) fn result(self) -> anyhow::Result<()> {
        let mut wrong = Vec::new();
        if !self.told {
            wrong.push("A part of the node stopped, but nothing told the node to stop".to_string());
        }
        match self.server {
            None => wrong.push("The HTTP server did not stop in time".into()),
            Some(Err(e)) => wrong.push(format!("The HTTP server failed: {e}")),
            Some(Ok(())) => {}
        }
        match self.p2p {
            None => wrong.push("The P2P loop did not stop in time".into()),
            Some(Err(e)) => wrong.push(format!("The P2P loop failed: {e}")),
            Some(Ok(())) => {}
        }
        if wrong.is_empty() {
            Ok(())
        } else {
            Err(anyhow::anyhow!(wrong.join(". ")))
        }
    }
}

/// Run a node's two parts until the node is told to stop (`told`), or one
/// of them ends by itself. Then tell them to stop (`stop`), and wait for
/// what is still running: `at_most` in all, and no more.
///
/// A node that waited for ever for one of its parts would never exit. One
/// did: its HTTP server never finished stopping (#99). And a node that ran
/// on without one of its parts would look alive and do nothing.
pub(crate) async fn run_until_stopped<S, P>(
    server: impl std::future::Future<Output = S>,
    p2p: impl std::future::Future<Output = P>,
    told: impl std::future::Future<Output = ()>,
    stop: impl FnOnce(),
    at_most: std::time::Duration,
) -> Stopped<S, P> {
    tokio::pin!(server, p2p, told);
    let (mut server_out, mut p2p_out) = (None, None);
    let was_told = tokio::select! {
        biased;
        _ = &mut told => true,
        out = &mut server => {
            server_out = Some(out);
            false
        }
        out = &mut p2p => {
            p2p_out = Some(out);
            false
        }
    };
    if !was_told {
        let part = if server_out.is_some() {
            "HTTP server"
        } else {
            "P2P loop"
        };
        tracing::error!(
            part,
            "a part of the node ended, though the node was not told to stop; stopping the node"
        );
    }
    stop();
    let out_of_time = tokio::time::sleep(at_most);
    tokio::pin!(out_of_time);
    while server_out.is_none() || p2p_out.is_none() {
        tokio::select! {
            out = &mut server, if server_out.is_none() => server_out = Some(out),
            out = &mut p2p, if p2p_out.is_none() => p2p_out = Some(out),
            _ = &mut out_of_time => break,
        }
    }
    Stopped {
        told: was_told,
        server: server_out,
        p2p: p2p_out,
    }
}

/// The P2P (QUIC) sockets of a node, as `[network]` has them.
///
/// A personal node only dials out (decision 2026-09-30 §4.6): it has no
/// listener, and a new socket for each address that it dials, at whichever
/// port the system gives (decision 2027-01-01, rule 1). **Where `listen_addr`
/// names no address, `0.0.0.0` as `init` writes it or `[::]`, it dials IPv4
/// and IPv6** (decision 2027-01-01, rule 3): a network can have either one
/// alone. An address that it names is kept. A node that listens has the socket
/// that its configuration says: on `[::]` a personal node would be open to
/// IPv6, where no home router hides it.
pub(crate) fn p2p_sockets(
    identity: &NodeIdentity,
    network: &config::NetworkConfig,
    p2p_port: u16,
) -> anyhow::Result<Sockets> {
    use cordelia_network::transport::{self, Dialler};
    let bind = p2p_bind_addr(&network.listen_addr, p2p_port)?;
    let dials_as_a_device = network.role == "personal" && bind.ip().is_unspecified();
    match (network.accepts_inbound(), dials_as_a_device) {
        (true, _) => transport::create_endpoint(identity, bind).map(Sockets::from),
        (false, true) => Dialler::anywhere(identity).map(Sockets::from),
        (false, false) => Dialler::at(identity, bind.ip()).map(Sockets::from),
    }
    .map_err(|e| anyhow::anyhow!("P2P transport: {e}"))
}

/// The address to bind the P2P (QUIC) socket to: the host of
/// `network.listen_addr` (resolved, so a name like Fly's
/// `fly-global-services` works) with the node's P2P port. The port always
/// comes from `node.p2p_port` so CORDELIA_P2P_PORT keeps working.
pub(crate) fn p2p_bind_addr(
    listen_addr: &str,
    p2p_port: u16,
) -> anyhow::Result<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    let host = match listen_addr.rsplit_once(':') {
        Some((host, _port)) if !host.is_empty() => host,
        _ => "0.0.0.0",
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    (host, p2p_port)
        .to_socket_addrs()
        .map_err(|e| anyhow::anyhow!("cannot resolve listen_addr host {host:?}: {e}"))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("listen_addr host {host:?} resolved to no address"))
}

// ── Local history ──────────────────────────────────────────────────

/// Set up local history as the configuration has it (decision 2026-09-30
/// §4.5b). Turned off, what was kept is removed. Otherwise the records
/// that were pending when the node last stopped are marked, and what is
/// over the size is dropped. What is too old goes once another node has
/// agreed what time it is (decision 2026-12-23 (forgetting), rule 1; the
/// sync loop).
///
/// A store that cannot be prepared is still set: it keeps nothing, so the
/// sync adapter makes no change that needs a text kept, and says why.
pub(crate) fn start_history(state: &cordelia_api::state::AppState, config: &config::HistoryConfig) {
    use cordelia_storage::history::{Start, Store};
    let now = cordelia_api::state::at_age(state.sync_control.by_age());
    let (store, interrupted, swept) = match Store::start(
        &state.home_dir,
        config.days,
        config.max_bytes,
        now,
    ) {
        Start::Off(removed) => {
            match removed {
                Ok(()) => tracing::info!("history: turned off"),
                Err(e) => {
                    tracing::warn!(error = %e, "history: turned off, but what was kept could not be removed")
                }
            }
            return;
        }
        Start::On {
            store,
            interrupted,
            swept,
        } => (store, interrupted, swept),
    };
    match interrupted {
        Ok(0) => {}
        Ok(interrupted) => tracing::warn!(
            records = interrupted,
            "history: the node stopped part-way through these changes; their texts are kept"
        ),
        Err(e) => {
            tracing::error!(error = %e, "history: cannot be written; sync replaces nothing until it can")
        }
    }
    match swept {
        Ok(swept) if swept.aged + swept.over > 0 => tracing::info!(
            aged = swept.aged,
            over = swept.over,
            "history: dropped old records"
        ),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "history: could not drop old records"),
    }
    state.history.open(Some(store));
}

// ── Sync adapter loop ──────────────────────────────────────────────

/// The one adapter the sync loop holds: the one in `slot` while `is_for`
/// says it is for the Claude Code directory that is set, and otherwise a
/// new one from `make`, in its place.
pub(crate) fn adapter_for<A>(
    slot: &mut Option<A>,
    is_for: impl Fn(&A) -> bool,
    make: impl FnOnce() -> A,
) -> &mut A {
    if !slot.as_ref().is_some_and(is_for) {
        *slot = None;
    }
    slot.get_or_insert_with(make)
}

/// What is done once in every `every`: when it was last due, or when the
/// count began.
pub(crate) struct Every {
    pub(crate) since: std::time::Instant,
    pub(crate) every: std::time::Duration,
}

impl Every {
    pub(crate) fn from(since: std::time::Instant, every: std::time::Duration) -> Self {
        Self { since, every }
    }

    /// Whether it is due at `now`: `every` has passed since it last was.
    /// Asked again before another has passed, it is not.
    pub(crate) fn is_due(&mut self, now: std::time::Instant) -> bool {
        let due = now.duration_since(self.since) >= self.every;
        if due {
            self.since = now;
        }
        due
    }
}

/// A personal node judges the change entries it kept, at every start
/// that is not held up, before its sync loop and its first pass are
/// started (decision 2026-10-24 (removal), rule 12; decision 2026-11-10
/// (older kind), rule 9): where schema step 22 marked it, it notes the
/// time of each, and a device in a fork applies rule 8 to the entry it
/// kept apart: it goes on, moves (rule 9), or stays closed. Once: the
/// mark goes with the judging. What it came to is said in the log. One
/// that cannot be judged is said, and judged again at the next start. A
/// device in a fork stays closed meanwhile, as a device in a fork is
/// closed; one in no fork goes on as it was, with the times of its
/// changes not yet noted, so that a cut finds no time and cuts all of a
/// removed key's in such a generation, which fails safe (rule 2).
pub(crate) fn judge_kept_at_start(state: &cordelia_api::state::AppState) {
    let judged = {
        let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
        cordelia_api::person::judge_kept(&db, &state.identity, chrono::Utc::now().timestamp())
    };
    match judged {
        Ok(Some(shown)) => tracing::info!(
            ?shown,
            "the change kept apart is judged by what this device knows of removals"
        ),
        Ok(None) => {}
        Err(e) => tracing::warn!(
            error = %e,
            "could not judge the change entries kept: they are judged again at the next start"
        ),
    }
}

/// What a personal node does of messages at its start, where it is not
/// held up, before its first pass and before any route of messages
/// answers (decision 2026-10-25, rules 1 and 2): the
/// start is counted, so that a bound set from now on is known to be of
/// this start; and the lists of a person's reads and of bounds that the
/// store held from before step 20 are read once, where the device stands
/// applied (at its first pass after it does, where it does not).
pub(crate) fn messages_at_start(state: &cordelia_api::state::AppState) {
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = cordelia_api::bounds::started(&db) {
        tracing::warn!(error = %e, "messages: could not count this start");
    }
    let now = state.sync_control.now();
    match cordelia_api::reader::read_held_lists(&db, &state.identity, now) {
        Ok(true) => tracing::info!("messages: read the lists held from before this version"),
        Ok(false) => {}
        Err(e) => tracing::warn!(error = %e, "messages: could not read the lists held"),
    }
    // And the lists of shared marks held from before step 31 (decision
    // 2026-10-10 §14), before the first pass.
    match cordelia_api::reader::read_held_shared_lists(&db, &state.identity, now) {
        Ok(true) => tracing::info!("messages: read the lists of shared marks held"),
        Ok(false) => {}
        Err(e) => tracing::warn!(error = %e, "messages: could not read the lists of shared marks"),
    }
}

/// Have the leak check know, from before the first cycle, what is kept of the
/// values that ran here, and the files that it stops (decision 2026-12-22
/// (secrets), rule 7). With no key, no run gives it a value, and none starts.
/// The log says why there is none, and the status is red where the check knew
/// a value or stops a file.
fn open_leaks(state: &cordelia_api::state::AppState, data_dir: &std::path::Path, on: bool) {
    let key = secret_cmd::key_at_start(data_dir, on).unwrap_or_else(|e| {
        tracing::warn!(error = %e, "secrets: the key of the leak check could not be read or made");
        None
    });
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = state.secrets.leaks.open(&db, key) {
        tracing::error!(error = %e, "secrets: could not read what the leak check knows");
    }
}

/// Forget what the leak check knows of values that ran here long ago
/// (decision 2026-12-22 (secrets), rule 7;
/// [`cordelia_api::leaks::Leaks::sweep`]).
fn sweep_leaks(state: &cordelia_api::state::AppState, by_age: Option<i64>) {
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = state.secrets.leaks.sweep(&db, by_age) {
        tracing::warn!(error = %e, "secrets: could not forget the values that ran here long ago");
    }
}

/// Whether the node may run a cycle now (decision 2026-10-04 §10.1): a
/// node that is held up, by a database from a later version or from
/// before alpha.19, runs none for as long as it runs.
pub(crate) fn may_cycle(state: &cordelia_api::state::AppState) -> bool {
    state.held.why().is_none()
}

/// Every `CYCLE_SECS`, as soon as a sync setting changes, and as soon as
/// a pass has stored an entry of a name that the store did not hold, run
/// one adapter cycle (if sync is on) off the async runtime, and store its
/// report for `cordelia sync status`. Once in every
/// `HISTORY_SWEEP_INTERVAL_SECS` it sweeps local history first.
///
/// A node that is held up runs no cycle ([`may_cycle`]).
pub(crate) async fn run_sync_loop(state: web::Data<cordelia_api::state::AppState>) {
    use cordelia_storage::meta;
    use cordelia_sync::claude::ClaudeAdapter;

    let adapter: std::sync::Arc<Mutex<Option<ClaudeAdapter>>> =
        std::sync::Arc::new(Mutex::new(None));
    let mut timer = CycleTimer::every(std::time::Duration::from_secs(
        cordelia_sync::claude::CYCLE_SECS,
    ));
    let mut sweep = Every::from(
        std::time::Instant::now(),
        std::time::Duration::from_secs(cordelia_core::protocol::HISTORY_SWEEP_INTERVAL_SECS),
    );

    // Whether another node had agreed to a time at an earlier turn.
    let mut agreed = false;

    loop {
        timer.next_turn(&state.sync_control).await;
        let state = state.clone();
        let adapter = adapter.clone();
        // Once in every hour, and as soon as another node has agreed what
        // time it is: nothing was too old before.
        let by_age = state.sync_control.by_age();
        let first = by_age.is_some() && !std::mem::replace(&mut agreed, by_age.is_some());
        let sweep = sweep.is_due(std::time::Instant::now()) || first;
        // Each turn of the loop is counted as it begins and as it ends,
        // whether or not sync is on: a command that asks for a cycle
        // waits for one that began after it asked (decision 2026-10-04
        // §7.1, step 1).
        let cycle = state.sync_control.cycle_begins();
        let counted = state.clone();
        // Whether the turn went to its end: a cycle that stopped where
        // the settings changed under it, or that could not be run, did
        // not, and a command that waited for it is told so (decision
        // 2026-10-04 §7.1, step 1).
        let to_its_end = tokio::task::spawn_blocking(move || {
            // Each take of the lock in a turn is of the sync cycle
            // (decision 2026-10-22 §1.1, rule 4).
            let _cycle = cordelia_core::lock::taking(cordelia_core::load::Kind::Cycle);
            // In its own turn, whether or not sync is on: history ages
            // either way.
            if sweep {
                state.history.sweep(by_age);
            }
            if !may_cycle(&state) {
                return false;
            }
            if sweep {
                sweep_leaks(&state, by_age);
            }
            let (dir, generation) = match state.db.lock() {
                Ok(db) => (
                    meta::get(&db, meta::SYNC_CLAUDE_DIR).ok().flatten(),
                    state.sync_control.generation_under(&db),
                ),
                Err(_) => return false,
            };
            let Ok(mut slot) = adapter.lock() else {
                return false;
            };
            let Some(dir) = dir else {
                // Sync was just turned off: this person's other devices
                // stop listing what this one synced. If the settings
                // change under it, the adapter is kept, and the next turn
                // looks again.
                if slot.is_some() {
                    match cordelia_sync::claude::withdraw(&state, generation) {
                        Ok(false) => return false,
                        Ok(true) => {}
                        Err(e) => {
                            tracing::warn!(error = %e, "sync: could not withdraw this device's names");
                        }
                    }
                    *slot = None;
                }
                return true;
            };
            // One adapter, for the directory that is set, as it is stored:
            // a cycle of any other does nothing.
            let running = adapter_for(
                &mut slot,
                |held: &ClaudeAdapter| held.is_for(&dir),
                || {
                    let home = std::env::var_os("HOME")
                        .map(std::path::PathBuf::from)
                        .unwrap_or_default();
                    tracing::info!("sync adapter started");
                    ClaudeAdapter::new(dir.as_str().into(), home, &state.identity.public_key())
                },
            );
            // The report carries the settings count it was made under: a
            // setting changed during the cycle makes it a report from
            // before the change.
            let report = running.run_cycle(&state);
            for e in &report.errors {
                tracing::warn!(error = %e, "sync cycle error");
            }
            let now = chrono::Utc::now();
            let changed = report.folders.iter().any(|f| f.published + f.pulled > 0);
            let json = serde_json::to_value(&report).unwrap_or_default();
            if let Ok(db) = state.db.lock() {
                if report_stands(&report, state.sync_control.generation_under(&db)) {
                    let stored = cordelia_api::sync::store_report(&state, &db, json, now);
                    if let Err(e) = stored {
                        tracing::warn!(error = %e, "sync: the cycle's report could not be written");
                    }
                    // By the node's own clock: a status says by it
                    // whether the cycle has stalled.
                    state
                        .sync_control
                        .report_stored(std::time::Instant::now());
                }
                if changed {
                    let _ = meta::set(&db, meta::SYNC_CLAUDE_LAST_CHANGE, &now.to_rfc3339());
                }
            }
            !report.stopped
        })
        .await
        .unwrap_or(false);
        if !to_its_end {
            counted.sync_control.cycle_was_cut_short(cycle);
        }
        counted.sync_control.cycle_ended(cycle);
        timer.turn_ended();
    }
}

/// When the sync loop takes its next turn: once its timer has run a
/// cycle's time, or as soon as it is woken. The timer runs from the end
/// of the last turn, whatever began it, so that a turn that a wake began
/// just before a tick is not followed at the tick by one more with
/// nothing to do.
pub(crate) struct CycleTimer {
    pub(crate) interval: tokio::time::Interval,
}

impl CycleTimer {
    /// A timer of `period`, whose first turn is at once.
    pub(crate) fn every(period: std::time::Duration) -> Self {
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self { interval }
    }

    /// Wait for the next turn: a tick, or a wake of `control`.
    pub(crate) async fn next_turn(&mut self, control: &cordelia_api::state::SyncControl) {
        tokio::select! {
            _ = self.interval.tick() => {}
            _ = control.woken() => {}
        }
    }

    /// A turn has ended: the next tick is a whole period from now.
    pub(crate) fn turn_ended(&mut self) {
        self.interval.reset();
    }
}

/// What status says beside home memory (`~`) that other devices sync and
/// this one does not: the command that maps it here, or why there is none.
/// A home directory has one name on a device. `here` is the name this
/// device's home is mapped under, and `last` the name it last synced
/// under. Where either is another name than `~`, mapping home as `~`
/// would take it to another channel than the one it is in, or left.
pub(crate) fn home_memory_elsewhere(here: Option<&str>, last: Option<&str>) -> String {
    let home = cordelia_sync::claude::HOME_NAME;
    match (here, last) {
        (Some(here), _) => format!("home memory on this device syncs as {here}"),
        (None, Some(last)) if last != home => {
            format!("home memory on this device last synced as {last}")
        }
        _ => "cordelia sync map ~ --home".to_string(),
    }
}

/// Whether a cycle's report is a report of what syncs now, to be kept for
/// `cordelia sync status`. One from a cycle that stopped saw only some of
/// the folders, and one made under settings that have changed since (`now`
/// is the count of changes as it stands) saw the wrong ones. The change
/// that did either has already woken the next cycle.
pub(crate) fn report_stands(report: &cordelia_sync::claude::CycleReport, now: u64) -> bool {
    !report.stopped && report.generation == now
}
