//! `cordelia peers`, `channels` and `stats`: what the node sees and holds.
//! Moved out of `main.rs` whole.

use super::*;

pub(crate) fn cmd_peers(config_path: &str, json: bool) -> anyhow::Result<()> {
    let resp = api_get(config_path, "/api/v1/peers")?;
    if json {
        println!("{}", out::json(&resp)?);
        return Ok(());
    }
    let peers = resp["peers"].as_array().cloned().unwrap_or_default();
    if peers.is_empty() {
        println!("No peers are connected.");
    } else {
        println!(
            "{:<67} {:<8} {:<5} {:<22} {:>10} {:>9}",
            "KEY", "ROLE", "STATE", "ADDRESS", "CONNECTED", "IDLE"
        );
        for p in &peers {
            let text = |k: &str| p[k].as_str().unwrap_or("-");
            let secs = |k: &str| format_uptime(p[k].as_u64().unwrap_or(0));
            println!(
                "{:<67} {:<8} {:<5} {:<22} {:>10} {:>9}",
                text("key"),
                text("role"),
                text("state"),
                text("address"),
                secs("connected_secs"),
                secs("idle_secs"),
            );
        }
    }
    // A configured relay that is not connected is the answer to "why does
    // this device have fewer relays than that one".
    let missing: Vec<&serde_json::Value> = resp["relays"]
        .as_array()
        .map(|relays| {
            relays
                .iter()
                .filter(|r| r["state"] != "connected")
                .collect()
        })
        .unwrap_or_default();
    if !missing.is_empty() {
        println!("\nConfigured relays that are not connected:");
        for r in missing {
            println!("  {}", relay_line(r));
        }
    }
    Ok(())
}

/// One line saying where a configured relay stands. Whatever answered at
/// its address may have chosen words in the reason: it is one line all the
/// same (decision 2026-10-04 §16).
pub(crate) fn relay_line(r: &serde_json::Value) -> String {
    let host = r["host"].as_str().unwrap_or("-");
    let ago = |k: &str| r[k].as_u64().map(format_uptime);
    let mut line = format!("{host}  {}", r["state"].as_str().unwrap_or("-"));
    if let Some(t) = ago("unreachable_secs") {
        line.push_str(&format!(" for {t}"));
    }
    if let Some(t) = ago("last_tried_secs") {
        line.push_str(&format!(", last tried {t} ago"));
    }
    if let Some(why) = r["error"].as_str() {
        line.push_str(&format!(" ({})", history_cmd::printable(why)));
    }
    line
}

// ── cordelia channels ─────────────────────────────────────────────

pub(crate) fn cmd_channels(config_path: &str) -> anyhow::Result<()> {
    let config_file = config::expand_tilde(config_path);
    let mut config = Config::load(&config_file)?;
    config.apply_env_overrides();
    let data_dir = config.data_dir();

    let identity_path = data_dir.join("identity.key");
    if !identity_path.exists() {
        anyhow::bail!("The node is not initialised. Run cordelia init first.");
    }

    let conn = open_to_read(&config)?;

    // No node carries a channel of the older kind (decision 2026-11-10
    // (older kind), rule 1): what a device has is the names that it
    // holds, each with its channel from the person's secret, and a relay
    // the channels it holds.
    if config.network.role == "personal" {
        for line in names_held(&conn)? {
            println!("{line}");
        }
        return Ok(());
    }
    println!(
        "Channels:  {} stored",
        cordelia_storage::relay::count_held(&conn)?
    );
    Ok(())
}

/// What `cordelia channels` says on a personal node: the names that the
/// device holds, each with how many entries it stores of the name's
/// channel and when it stored the last; or, where it holds none, the way
/// to hold one.
pub(crate) fn names_held(conn: &rusqlite::Connection) -> anyhow::Result<Vec<String>> {
    let names = cordelia_storage::person::names(conn)?;
    if names.is_empty() {
        return Ok(vec![
            "No names yet. A device has a name when it is under a recovery phrase and you map \
             a folder to that name. Run cordelia sync map <folder> <name> to map one."
                .to_string(),
        ]);
    }
    let mut lines = vec![format!("{:<40} {:>8}   LAST STORED", "NAME", "ENTRIES")];
    for held in names {
        let (entries, last) = cordelia_storage::usage::stored_of_channel(conn, &held.channel)?;
        let last = last
            .and_then(|at| chrono::DateTime::from_timestamp(at, 0))
            .map_or_else(|| "-".to_string(), |at| at.to_rfc3339());
        lines.push(format!("{:<40} {:>8}   {last}", held.name, entries));
    }
    Ok(lines)
}

// ── cordelia stats ────────────────────────────────────────────────

pub(crate) fn cmd_stats(config_path: &str, json: bool) -> anyhow::Result<()> {
    let config_file = config::expand_tilde(config_path);
    let mut config = Config::load(&config_file)?;
    config.apply_env_overrides();
    let data_dir = config.data_dir();

    let identity_path = data_dir.join("identity.key");
    if !identity_path.exists() {
        anyhow::bail!("The node is not initialised. Run cordelia init first.");
    }

    let db_path = data_dir.join("cordelia.db");
    let conn = open_to_read(&config)?;

    let db_size = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    // No node carries a channel of the older kind (decision 2026-11-10
    // (older kind), rule 3): what a node stores is the entries of channels
    // from their secrets, counted as a device counts them. A device's
    // channels are the names it holds, and a relay's the channels it
    // holds.
    let personal = config.network.role == "personal";
    let now = chrono::Utc::now().timestamp();
    let channels = match personal {
        true => cordelia_storage::person::names(&conn)?.len() as u64,
        false => cordelia_storage::relay::count_held(&conn)?,
    };
    let usage = cordelia_storage::usage::snapshot_of_a_device(&conn, now)?;
    let cap = config.node.max_storage_bytes;
    // What a relay holds, by what its entries are counted at, against its
    // cap (decision 2026-10-04 §2.5): an operator sees its room.
    let of_entries = match personal {
        true => None,
        false => {
            let (entries, content_bytes) = cordelia_storage::usage::stored_of_own(&conn)?;
            Some(EntriesHeld {
                used: cordelia_storage::relay::used_bytes(&conn)?,
                channels: cordelia_storage::relay::count_held(&conn)?,
                entries,
                content_bytes,
            })
        }
    };

    if json {
        let mut out = serde_json::json!({
            "database_bytes": db_size,
            "storage_max_bytes": cap,
            "channels_subscribed": channels,
            "items_stored": usage.items_stored,
            "content_bytes_stored": usage.bytes_stored,
            "peers_seen": {
                "1d": { "node": usage.peers_1d, "relay": usage.relays_1d },
                "7d": { "node": usage.peers_7d, "relay": usage.relays_7d },
            },
            // Of the week's peers, those seen before it and those first
            // seen in it (issue #39).
            "peers_returning": { "7d": { "node": usage.peers_7d_returning } },
            "peers_new": { "7d": { "node": usage.peers_7d_new } },
            "channels_active": {
                "1d": usage.channels_active_1d,
                "7d": usage.channels_active_7d,
            },
        });
        if let Some(held) = &of_entries {
            // At the top too, for the tools that read it there before the
            // older kind went: the same as under `entries`.
            out["storage_used_bytes"] = serde_json::json!(held.used);
            out["entries"] = serde_json::json!({
                "storage_used_bytes": held.used,
                "storage_max_bytes": cap,
                "channels_held": held.channels,
                "entries_stored": held.entries,
                "content_bytes_stored": held.content_bytes,
            });
        }
        println!("{}", out::json(&out)?);
        return Ok(());
    }

    println!("Database:         {}", format_bytes(db_size));
    if config.network.role == "relay"
        && let Some(held) = &of_entries
    {
        println!("{}", storage_line(cap, held));
    }
    println!(
        "Stored:           {} entries, {} of encrypted content",
        usage.items_stored,
        format_bytes(usage.bytes_stored)
    );
    match personal {
        true => println!("Names:            {channels}"),
        false => println!("Channels:         {channels} stored"),
    }
    println!(
        "Peers seen:       {} in the last day, {} in the last week (plus {} and {} relays)",
        usage.peers_1d, usage.peers_7d, usage.relays_1d, usage.relays_7d
    );
    // Only a relay's peers are devices: a device's are its relays, which
    // the count leaves out (issue #39).
    if config.network.role == "relay" {
        println!("{}", returning_line(&usage));
    }
    println!(
        "Active channels:  {} in the last day, {} in the last week",
        usage.channels_active_1d, usage.channels_active_7d
    );

    Ok(())
}

/// What `cordelia stats` says on a relay of the week's peers that are no
/// relay: how many came before the week too, and how many are new (issue
/// #39).
pub(crate) fn returning_line(usage: &cordelia_storage::usage::Usage) -> String {
    format!(
        "Returning:        {} of this week's {} peers came before this week. {} are new.",
        usage.peers_7d_returning, usage.peers_7d, usage.peers_7d_new
    )
}

/// What a relay holds of the channels from their secrets (decision
/// 2026-10-04 §2.5).
pub(crate) struct EntriesHeld {
    /// What its entries are counted at: what this kind's cap is set
    /// against.
    pub(crate) used: u64,
    /// How many channels it holds.
    pub(crate) channels: u64,
    /// How many entries, and the bytes of their content.
    pub(crate) entries: u64,
    pub(crate) content_bytes: u64,
}

/// What `cordelia stats` says of a relay's room: what it holds against
/// its cap (decision 2026-10-04 §2.5).
pub(crate) fn storage_line(cap: u64, held: &EntriesHeld) -> String {
    format!(
        "Storage:          {} used of {} allowed ({} {}, {} {})",
        format_bytes(held.used),
        format_bytes(cap),
        held.channels,
        if held.channels == 1 {
            "channel"
        } else {
            "channels"
        },
        held.entries,
        if held.entries == 1 {
            "entry"
        } else {
            "entries"
        },
    )
}

/// `1.5 MB`, `12.0 KB`.
pub(crate) fn format_bytes(bytes: u64) -> String {
    if bytes > 1_048_576 {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    } else {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    }
}

pub(crate) fn cmd_pubkey(config_path: &str) -> anyhow::Result<()> {
    let config_file = config::expand_tilde(config_path);
    let mut config = Config::load(&config_file)?;
    config.apply_env_overrides();
    let data_dir = config.data_dir();

    let identity_path = data_dir.join("identity.key");
    if !identity_path.exists() {
        anyhow::bail!("The node is not initialised. Run cordelia init first.");
    }

    let identity = NodeIdentity::from_file(&identity_path)?;
    let pk_bech32 = cordelia_crypto::bech32::encode_public_key(&identity.public_key())?;
    println!("{pk_bech32}");
    Ok(())
}
