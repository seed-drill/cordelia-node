//! Configuration parsing for config.toml.
//!
//! Spec: seed-drill/specs/configuration.md
//! All parameters have defaults -- an empty config file is valid.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::CordeliaError;

/// Top-level configuration (mirrors config.toml structure).
///
/// A configuration that still sets `[swarm]`, `network.trusted_peers`,
/// `network.push_policy`, `governor.ema_alpha`, `governor.dial_policy` or
/// the keys of `[replication]` but `relay_ask_again_secs` loads: nothing
/// reads them, and they are not kept (decision 2026-11-10 (older kind),
/// rule 2). So does one that sets what the local API had while it was on
/// a port, whatever it sets it to: `node.http_port`, `api.bind_address`
/// and `api.token_path` (decision 2026-12-23 (socket), rule 6).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub identity: IdentityConfig,
    pub node: NodeConfig,
    pub network: NetworkConfig,
    pub governor: GovernorConfig,
    pub replication: ReplicationConfig,
    pub limits: LimitsConfig,
    pub history: HistoryConfig,
    pub messages: MessagesConfig,
    /// Not written where nothing of it is set: no deployment sets it.
    #[serde(skip_serializing_if = "MembersConfig::is_unset")]
    pub members: MembersConfig,
    pub logging: LoggingConfig,
    /// Off where nothing of it is set, and then not written (#105).
    #[serde(skip_serializing_if = "MetricsConfig::is_unset")]
    pub metrics: MetricsConfig,
    /// Off where nothing of it is set, and then not written (decision
    /// 2026-12-22 (secrets), rule 10).
    #[serde(skip_serializing_if = "SecretsConfig::is_unset")]
    pub secrets: SecretsConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IdentityConfig {
    pub entity_id: String,
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeConfig {
    pub p2p_port: u16,
    pub data_dir: String,
    pub max_storage_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub listen_addr: String,
    pub role: String,
    /// No longer used: a node learns of no relay from DNS. Kept so that
    /// configurations that set it still load.
    pub dns_discovery: String,
    #[serde(default)]
    pub bootnodes: Vec<BootnodeConfig>,
    /// Allow private/RFC-1918 addresses in peer sharing (for Docker/test envs).
    #[serde(default)]
    pub allow_private_addresses: bool,
    /// Whether to accept inbound connections. Unset, a personal node does
    /// not, and has no listening socket (decision 2026-09-30 §4.6); every
    /// other role does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<bool>,
}

/// The roles this version takes for `network.role` (decision 2026-10-17
/// §5): a person's device, a relay, and a bootnode. A configuration with
/// any other role is refused when it is loaded.
pub const ROLES: &[&str] = &["personal", "relay", "bootnode"];

impl NetworkConfig {
    /// Refuse a role that this version does not know (decision 2026-10-17
    /// §5): a node of no known role would load, and be none of them.
    fn check(&self) -> Result<(), CordeliaError> {
        if ROLES.contains(&self.role.as_str()) {
            return Ok(());
        }
        let taken: Vec<String> = ROLES.iter().map(|role| format!("\"{role}\"")).collect();
        Err(CordeliaError::Config(format!(
            "[network] role is {:?}: this version takes {}",
            self.role,
            taken.join(", ")
        )))
    }

    /// Whether this node listens for inbound connections. A personal node
    /// only dials out, unless it is told to listen.
    pub fn accepts_inbound(&self) -> bool {
        self.listen.unwrap_or(self.role != "personal")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootnodeConfig {
    /// Where the relay is dialled: `host:port`.
    pub addr: String,
    /// The relay's public key (`cordelia_pk1...`). When set, any other key
    /// answering at `addr` is refused. The default relays' keys are
    /// compiled in and need not be given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GovernorConfig {
    pub hot_min: u32,
    pub hot_max: u32,
    pub hot_min_relays: u32,
    pub warm_min: u32,
    pub warm_max: u32,
    pub cold_max: u32,
    pub tick_interval_secs: u32,
    pub churn_interval_secs: u32,
    pub churn_jitter_secs: u32,
    pub churn_fraction: f64,
    pub min_warm_tenure_secs: u32,
    pub hysteresis_secs: u32,
    pub keepalive_timeout_secs: u32,
    pub stale_threshold_secs: u32,
    pub max_connection_retries: u32,
    pub clear_failure_delay_secs: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ReplicationConfig {
    /// How long a relay waits before it asks a device again which channels
    /// it holds, and before it takes again a channel it dropped.
    pub relay_ask_again_secs: u64,
}

/// Local history: the text of a memory file as it was before sync replaced
/// or removed it (decision 2026-09-30 §4.5b). Read when the node starts.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HistoryConfig {
    /// How long a kept text stays. 0 turns history off and removes what
    /// is kept.
    pub days: u32,
    /// The most that is kept. Over it, the oldest records go first.
    pub max_bytes: u64,
}

/// Messages between the person's own agents (decision 2026-10-09 §6).
/// Read when the node starts.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MessagesConfig {
    /// The most messages the agent of one folder sends in an hour. It may
    /// lower AGENT_MESSAGES_PER_FOLDER_PER_HOUR and may not raise it: the
    /// device's limit and the ring are sized on that. 0 turns sending off
    /// for every folder of the device. Over it, the configuration is
    /// refused when it is loaded.
    pub per_folder_per_hour: u32,
    /// How long `msg read` and `msg send` wait for git to say which
    /// folder they run in, in milliseconds (decision 2026-10-09 §3.1):
    /// STREAM_TIMEOUT_SECS where it is not set. The command's, not the
    /// node's. No deployment sets it: a test lowers it. From 1 to
    /// STREAM_TIMEOUT_SECS; outside, the configuration is refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_wait_ms: Option<u64>,
    /// How long `msg read` and `msg send` wait for the node to answer
    /// what they ask it, in milliseconds (decision 2026-10-09 §4.3, step
    /// 3): as long as they wait for its version where it is not set
    /// ([`MESSAGES_ANSWER_WAIT_MAX_MS`]). The command's, not the node's. No
    /// deployment sets it: a test lowers it. From 1 to that; outside, the
    /// configuration is refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer_wait_ms: Option<u64>,
    /// How many messages between two agents that no person has read stop
    /// this device sending between them, where `cordelia msg allow` sets
    /// no other bound: AGENT_MESSAGE_PAIR_HOLD_DEFAULT where it is not
    /// set. From 1 to AGENT_MESSAGE_RING; outside, the configuration is
    /// refused. It holds for the person's own agents and for shared
    /// channels alike.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold: Option<u8>,
}

impl MessagesConfig {
    /// The usual hold of this device (`[messages] hold`).
    pub fn hold(&self) -> u8 {
        self.hold
            .unwrap_or(protocol::AGENT_MESSAGE_PAIR_HOLD_DEFAULT as u8)
    }
}

/// The most `[messages] answer_wait_ms` may be, and what `msg read` and
/// `msg send` wait where it is not set: as long as a command that changes
/// something waits for the node to say its version (`VERSION_ASKED_FOR`
/// in the binary, which a test there holds equal to this).
pub const MESSAGES_ANSWER_WAIT_MAX_MS: u64 = 30_000;

impl MessagesConfig {
    /// Refuse a limit above the protocol's own, and a wait of the commands
    /// outside its range (decision 2026-10-09 §6).
    fn check(&self) -> Result<(), CordeliaError> {
        let waits = [
            (
                "git_wait_ms",
                self.git_wait_ms,
                protocol::STREAM_TIMEOUT_SECS * 1000,
            ),
            (
                "answer_wait_ms",
                self.answer_wait_ms,
                MESSAGES_ANSWER_WAIT_MAX_MS,
            ),
        ];
        if let Some(hold) = self.hold
            && !(1..=protocol::AGENT_MESSAGE_RING).contains(&usize::from(hold))
        {
            return Err(CordeliaError::Config(format!(
                "[messages] hold is {hold}. It can be from 1 to {}.",
                protocol::AGENT_MESSAGE_RING
            )));
        }
        for (key, wait, most) in waits {
            if let Some(wait) = wait
                && !(1..=most).contains(&wait)
            {
                return Err(CordeliaError::Config(format!(
                    "[messages] {key} is {wait}. It can be from 1 to {most}. Set it only for a \
                     test, so that the test does not wait."
                )));
            }
        }
        if self.per_folder_per_hour as usize > protocol::AGENT_MESSAGES_PER_FOLDER_PER_HOUR {
            return Err(CordeliaError::Config(format!(
                "[messages] per_folder_per_hour is {}. It can be from 0 to {}. It can make a \
                 folder's limit lower, but not higher.",
                self.per_folder_per_hour,
                protocol::AGENT_MESSAGES_PER_FOLDER_PER_HOUR
            )));
        }
        Ok(())
    }
}

/// The lists of the repositories a device follows (decision 2026-11-06
/// (joining), rule 3). Read when the node starts. No deployment sets it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MembersConfig {
    /// How often the node reads each list it follows, in seconds:
    /// MEMBERS_READ_INTERVAL_SECS where it is not set. No deployment sets
    /// it: a test lowers it, so that a join need not wait ten minutes for
    /// each read. From 1 to MEMBERS_READ_INTERVAL_SECS; outside, the
    /// configuration is refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_interval_secs: Option<u64>,
}

impl MembersConfig {
    /// How often the node reads each list it follows.
    pub fn read_interval(&self) -> std::time::Duration {
        std::time::Duration::from_secs(
            self.read_interval_secs
                .unwrap_or(protocol::MEMBERS_READ_INTERVAL_SECS),
        )
    }

    /// Whether nothing of it is set.
    fn is_unset(&self) -> bool {
        self.read_interval_secs.is_none()
    }

    /// Refuse a read interval outside its range: it may only be lowered.
    fn check(&self) -> Result<(), CordeliaError> {
        let most = protocol::MEMBERS_READ_INTERVAL_SECS;
        match self.read_interval_secs {
            Some(secs) if !(1..=most).contains(&secs) => Err(CordeliaError::Config(format!(
                "[members] read_interval_secs is {secs}. It can be from 1 to {most}. Set it \
                 only for a test, so that the test does not wait."
            ))),
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LimitsConfig {
    pub max_inbound_connections: u32,
    pub max_connections_per_ip: u32,
    pub max_item_bytes: u64,
    pub writes_per_channel_per_minute: u32,
    /// The most channels whose keys one connection proves: what a relay
    /// remembers for a connection, and what a device sends on one. It
    /// can only be set lower than MAX_CHANNELS_PROVED_ON_A_CONNECTION,
    /// which is what both ends go by. No deployment sets it: a test
    /// lowers it, on a relay and on its devices alike.
    pub channels_proved_on_a_connection: u32,
}

impl LimitsConfig {
    /// The most channels whose keys one connection proves, as it is
    /// used: what is configured, no fewer than 2 and no more than the
    /// protocol's own bound.
    pub fn most_proved_on_a_connection(&self) -> usize {
        (self.channels_proved_on_a_connection as usize)
            .clamp(2, protocol::MAX_CHANNELS_PROVED_ON_A_CONNECTION)
    }
}

/// What the node writes to its log, and how (#105). `output` is not
/// read: the node writes its log to stdout, and whatever runs it keeps it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    pub level: String,
    /// `text`, or `json`: one JSON object a line.
    pub format: String,
    pub output: String,
    /// Whether `CORDELIA_LOG_FORMAT` set `format`, so that a refusal of it
    /// names the variable and not the file (#105).
    #[serde(skip)]
    pub format_from_env: bool,
}

/// How the node writes each line of its log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    /// Text for a person. In colour only at a terminal.
    Text,
    /// One JSON object a line, never in colour, for a log store.
    Json,
}

impl LoggingConfig {
    /// Refuse a log format that this version does not write (#105). It is
    /// asked when the node starts, after the environment is read.
    pub fn log_format(&self) -> Result<LogFormat, CordeliaError> {
        match self.format.as_str() {
            "text" => Ok(LogFormat::Text),
            "json" => Ok(LogFormat::Json),
            other => Err(CordeliaError::Config(format!(
                "{} is {other:?}. This version takes \"text\" or \"json\".",
                match self.format_from_env {
                    true => "CORDELIA_LOG_FORMAT",
                    false => "[logging] format",
                }
            ))),
        }
    }
}

/// A listener of the node's counts, apart from the API (#105). Off where
/// `listen` is not set. It needs no token, and it serves nothing else.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsConfig {
    /// Where it listens: an address and a port, such as 127.0.0.1:9475.
    /// Whoever can reach that address reads the counts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    /// Whether `CORDELIA_METRICS_LISTEN` set `listen`, so that what the
    /// node says of it names the variable and not the file (#105).
    #[serde(skip)]
    pub listen_from_env: bool,
    /// Whether the file set `listen` too, where the variable set it in
    /// its place: to turn the listener off, both are taken away.
    #[serde(skip)]
    pub file_listens_too: bool,
}

impl MetricsConfig {
    /// Whether nothing of it is set.
    fn is_unset(&self) -> bool {
        self.listen.is_none()
    }

    /// Where the address was set, as a person names it, and how to turn
    /// the listener off there (#105).
    pub fn set_by(&self) -> (&'static str, &'static str) {
        match (self.listen_from_env, self.file_listens_too) {
            (false, _) => ("[metrics] listen", "remove it"),
            (true, false) => ("CORDELIA_METRICS_LISTEN", "leave it empty"),
            (true, true) => (
                "CORDELIA_METRICS_LISTEN",
                "leave it empty, and remove [metrics] listen from the config file",
            ),
        }
    }

    /// Refuse a metrics address that is not an address and a port (#105).
    /// A name is not taken: what the listener binds is what the file says.
    /// It is asked when the node starts, after the environment is read.
    pub fn address(&self) -> Result<Option<std::net::SocketAddr>, CordeliaError> {
        let Some(listen) = &self.listen else {
            return Ok(None);
        };
        let (named, _) = self.set_by();
        listen.parse().map(Some).map_err(|_| {
            CordeliaError::Config(format!(
                "{named} is {listen:?}. Give an address and a port, such as 127.0.0.1:9475."
            ))
        })
    }
}

/// Secrets, which an agent uses by name (decision 2026-12-22 (secrets)): a
/// trial, off by default (rule 10). The node reads `enabled` when it
/// starts. The vaults are read by the commands, each time.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SecretsConfig {
    /// Turns secrets on for this device.
    pub enabled: bool,
    /// The vaults that this device can read, each by the name that a
    /// secret's reference has for it. **Only this names a vault's
    /// address** (rule 2): no reference holds one, and no command takes
    /// one.
    pub vaults: std::collections::BTreeMap<String, VaultConfig>,
}

impl SecretsConfig {
    /// Whether nothing of it is set.
    fn is_unset(&self) -> bool {
        !self.enabled && self.vaults.is_empty()
    }
}

/// One vault, as the configuration names it: `[secrets.vaults.<vault>]`. It
/// is checked where a command uses it ([`Self::checked`]), and not when the
/// file is loaded: a slip here stops no node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultConfig {
    /// `https://host:port`, or `http://` to a loopback address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// The vault's namespace, where it has them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// The file of the authority that signed the vault's certificate, where
    /// the system does not know it. It is trusted beside the system's own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_cert: Option<String>,
    /// The full path of the program `bao`. Where it is not set, `secret
    /// login` finds the program and keeps its path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bao: Option<String>,
}

/// A vault's settings, each of the form that rule 2 takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSettings {
    pub address: String,
    pub namespace: Option<String>,
    pub ca_cert: Option<PathBuf>,
    pub bao: Option<PathBuf>,
}

impl VaultConfig {
    /// These settings, or which of them this version does not take
    /// (decision 2026-12-22 (secrets), rule 2). An empty one is not taken
    /// for one that is not set.
    pub fn checked(&self) -> Result<VaultSettings, NotASetting> {
        let address = self.address.as_deref().ok_or(NotASetting::NoAddress)?;
        if !is_a_vaults_address(address) {
            let host = address.strip_prefix("http://").unwrap_or_default();
            let host = host.split_once(':').map_or(host, |(host, _)| host);
            return Err(match host {
                "localhost" => NotASetting::Localhost,
                _ => NotASetting::Address,
            });
        }
        if let Some(namespace) = &self.namespace
            && !crate::secrets::are_segments(namespace)
        {
            return Err(NotASetting::Namespace);
        }
        let full = |path: &Option<String>, not: NotASetting| match path {
            None => Ok(None),
            Some(path) => {
                let path = expand_tilde(path);
                // The path is one line of the login's file.
                let plain = path
                    .to_str()
                    .is_some_and(|path| !path.chars().any(char::is_control));
                (path.is_absolute() && plain)
                    .then_some(Some(path))
                    .ok_or(not)
            }
        };
        Ok(VaultSettings {
            address: address.into(),
            namespace: self.namespace.clone(),
            ca_cert: full(&self.ca_cert, NotASetting::CaCert)?,
            bao: full(&self.bao, NotASetting::Bao)?,
        })
    }
}

/// Which setting of a vault this version does not take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotASetting {
    NoAddress,
    Address,
    /// `http://localhost`: a name, and not an address of this machine.
    Localhost,
    Namespace,
    CaCert,
    Bao,
}

impl std::fmt::Display for NotASetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoAddress => {
                "It has no address. Give it one, such as https://vault.example.org:8200."
            }
            Self::Address => {
                "Its address must be https://, a host and a port, with nothing after them. It can \
                 be http:// only for an address of this machine, such as http://127.0.0.1:8200."
            }
            Self::Localhost => {
                "Its address has the name localhost, which can lead to another machine. Write \
                 http://127.0.0.1:<port> in its place."
            }
            Self::Namespace => {
                "Its namespace has characters that Cordelia does not take. It is made of parts \
                 with `/` between them, and none at the end."
            }
            Self::CaCert => "Its ca_cert must be the full path of a file.",
            Self::Bao => "Its bao must be the full path of the program.",
        })
    }
}

impl std::error::Error for NotASetting {}

/// Whether `address` is one that a login may go to (decision 2026-12-22
/// (secrets), rule 2): `https://` and a host, or `http://` and a loopback
/// address, each with a port or without one, and nothing else.
///
/// **It takes one plain spelling,** so that this reading and the vault
/// program's cannot differ: no user before the host, no path, no query, and
/// only the bytes that a host name or an address has. A name is not a
/// loopback address, `localhost` among them: what it leads to is the
/// resolver's to say.
fn is_a_vaults_address(address: &str) -> bool {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let (loopback_alone, rest) = match address.split_once("://") {
        Some(("https", rest)) => (false, rest),
        Some(("http", rest)) => (true, rest),
        _ => return false,
    };
    let is_a_port = |port: &str| {
        !port.starts_with('0')
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u16>().is_ok()
    };
    // An IPv6 address is in brackets, and has colons of its own.
    if let Some(rest) = rest.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return false;
        };
        let port_is_one = match after.strip_prefix(':') {
            Some(port) => is_a_port(port),
            None => after.is_empty(),
        };
        return port_is_one
            && host
                .parse::<Ipv6Addr>()
                .is_ok_and(|ip| !loopback_alone || ip.is_loopback());
    }
    let (host, port) = match rest.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (rest, None),
    };
    if port.is_some_and(|port| !is_a_port(port)) {
        return false;
    }
    if loopback_alone {
        return host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback());
    }
    host.len() <= 253
        && host.split('.').all(|label| {
            let b = label.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && b.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                && b[0] != b'-'
                && b[b.len() - 1] != b'-'
        })
}

// ── Defaults (configuration.md §3, sourced from protocol.rs) ───────

use crate::protocol;

// Config and IdentityConfig use #[derive(Default)] -- all fields have Default impls.

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            p2p_port: protocol::P2P_PORT,
            data_dir: "~/.cordelia".into(),
            max_storage_bytes: protocol::MAX_STORAGE_BYTES,
        }
    }
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            listen_addr: format!("0.0.0.0:{}", protocol::P2P_PORT),
            role: "personal".into(),
            dns_discovery: String::new(),
            bootnodes: protocol::FALLBACK_PEERS
                .iter()
                .zip(protocol::FALLBACK_PEER_KEYS)
                .map(|(addr, key)| BootnodeConfig {
                    addr: (*addr).into(),
                    key: Some((*key).into()),
                })
                .collect(),
            allow_private_addresses: false,
            listen: None,
        }
    }
}

impl Default for GovernorConfig {
    fn default() -> Self {
        Self {
            hot_min: protocol::HOT_MIN,
            hot_max: protocol::HOT_MAX,
            hot_min_relays: protocol::HOT_MIN_RELAYS,
            warm_min: protocol::WARM_MIN,
            warm_max: protocol::WARM_MAX,
            cold_max: protocol::COLD_MAX,
            tick_interval_secs: protocol::TICK_INTERVAL_SECS as u32,
            churn_interval_secs: protocol::CHURN_INTERVAL_SECS as u32,
            churn_jitter_secs: protocol::CHURN_JITTER_SECS as u32,
            churn_fraction: protocol::CHURN_FRACTION,
            min_warm_tenure_secs: protocol::MIN_WARM_TENURE_SECS as u32,
            hysteresis_secs: protocol::HYSTERESIS_SECS as u32,
            keepalive_timeout_secs: protocol::DEAD_TIMEOUT_SECS as u32,
            stale_threshold_secs: protocol::STALE_THRESHOLD_SECS as u32,
            max_connection_retries: protocol::MAX_CONNECTION_RETRIES,
            clear_failure_delay_secs: protocol::CLEAR_FAILURE_DELAY_SECS as u32,
        }
    }
}

impl Default for ReplicationConfig {
    fn default() -> Self {
        Self {
            relay_ask_again_secs: protocol::RELAY_ASK_AGAIN_SECS,
        }
    }
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_inbound_connections: protocol::MAX_INBOUND_CONNECTIONS as u32,
            max_connections_per_ip: protocol::MAX_CONNECTIONS_PER_IP as u32,
            max_item_bytes: protocol::MAX_ITEM_BYTES as u64,
            writes_per_channel_per_minute: protocol::WRITES_PER_CHANNEL_PER_MINUTE,
            channels_proved_on_a_connection: protocol::MAX_CHANNELS_PROVED_ON_A_CONNECTION as u32,
        }
    }
}

impl Default for HistoryConfig {
    fn default() -> Self {
        Self {
            days: protocol::HISTORY_DAYS,
            max_bytes: protocol::HISTORY_MAX_BYTES,
        }
    }
}

impl Default for MessagesConfig {
    fn default() -> Self {
        Self {
            per_folder_per_hour: protocol::AGENT_MESSAGES_PER_FOLDER_PER_HOUR as u32,
            git_wait_ms: None,
            answer_wait_ms: None,
            hold: None,
        }
    }
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            format: "text".into(),
            output: "stderr".into(),
            format_from_env: false,
        }
    }
}

// ── Loading and saving ─────────────────────────────────────────────

impl Config {
    /// Load config from a TOML file. Returns defaults if file doesn't exist.
    pub fn load(path: &Path) -> Result<Self, CordeliaError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let content = std::fs::read_to_string(path)?;
        let config: Config = toml::from_str(&content)
            .map_err(|e| CordeliaError::Config(format!("parse config: {e}")))?;
        config.network.check()?;
        config.messages.check()?;
        config.members.check()?;
        Ok(config)
    }

    /// Save config to a TOML file.
    pub fn save(&self, path: &Path) -> Result<(), CordeliaError> {
        let content = toml::to_string_pretty(self)
            .map_err(|e| CordeliaError::Config(format!("serialize config: {e}")))?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, content)?;
        Ok(())
    }

    /// Apply environment variable overrides (configuration.md §4). An
    /// empty `CORDELIA_LOG_FORMAT` or `CORDELIA_METRICS_LISTEN` is not set,
    /// so that a Compose file can pass each on from `.env` whether or not
    /// it is set there (#105).
    pub fn apply_env_overrides(&mut self) {
        self.apply_overrides_from(|name| std::env::var(name).ok());
    }

    /// [`Self::apply_env_overrides`], with each variable read by `var`:
    /// the environment's, except in the tests of this.
    fn apply_overrides_from(&mut self, var: impl Fn(&str) -> Option<String>) {
        if let Some(v) = var("CORDELIA_P2P_PORT")
            && let Ok(port) = v.parse()
        {
            self.node.p2p_port = port;
        }
        if let Some(v) = var("CORDELIA_DATA_DIR") {
            self.node.data_dir = v;
        }
        if let Some(v) = var("CORDELIA_LOG_LEVEL") {
            self.logging.level = v;
        }
        if let Some(v) = var("CORDELIA_LOG_FORMAT").filter(|v| !v.is_empty()) {
            self.logging.format = v;
            self.logging.format_from_env = true;
        }
        if let Some(v) = var("CORDELIA_LISTEN_ADDR") {
            self.network.listen_addr = v;
        }
        if let Some(v) = var("CORDELIA_METRICS_LISTEN").filter(|v| !v.is_empty()) {
            self.metrics.file_listens_too = self.metrics.listen.is_some();
            self.metrics.listen = Some(v);
            self.metrics.listen_from_env = true;
        }
    }

    /// Resolve the data directory, expanding tilde.
    pub fn data_dir(&self) -> PathBuf {
        expand_tilde(&self.node.data_dir)
    }
}

/// Expand `~` to the user's home directory.
pub fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    if path == "~"
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(home);
    }
    PathBuf::from(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = Config::default();
        assert_eq!(config.node.p2p_port, protocol::P2P_PORT);
        assert_eq!(config.logging.level, "info");
        // max_item_bytes follows the protocol constant (64 KB)
        assert_eq!(
            config.limits.max_item_bytes,
            protocol::MAX_ITEM_BYTES as u64
        );
        // D4 fix: hot_max = 2 (was 20)
        assert_eq!(config.governor.hot_max, protocol::HOT_MAX);
        // D5 fix: warm_min = 3 (was 10), warm_max = 10 (was 50)
        assert_eq!(config.governor.warm_min, protocol::WARM_MIN);
        assert_eq!(config.governor.warm_max, protocol::WARM_MAX);
        // D6 fix: cold_max = 50 (was 200)
        assert_eq!(config.governor.cold_max, protocol::COLD_MAX);
    }

    /// The most channels whose keys one connection proves is the
    /// protocol's own bound, and can only be set lower: what is set
    /// higher, or to less than two, is taken as the nearest.
    #[test]
    fn test_the_proofs_on_a_connection_can_only_be_set_lower() {
        let most = |set: u32| {
            let mut config = Config::default();
            config.limits.channels_proved_on_a_connection = set;
            config.limits.most_proved_on_a_connection()
        };
        assert_eq!(
            Config::default().limits.most_proved_on_a_connection(),
            1_024
        );
        assert_eq!(most(16), 16);
        assert_eq!(most(1_023), 1_023);
        assert_eq!(most(1_025), 1_024);
        assert_eq!(most(u32::MAX), 1_024);
        assert_eq!(most(2), 2);
        assert_eq!(most(1), 2);
        assert_eq!(most(0), 2);
        let set: Config =
            toml::from_str("[limits]\nchannels_proved_on_a_connection = 16\n").unwrap();
        assert_eq!(set.limits.most_proved_on_a_connection(), 16);
    }

    #[test]
    fn test_round_trip_toml() {
        let config = Config::default();
        let toml_str = toml::to_string_pretty(&config).unwrap();
        let parsed: Config = toml::from_str(&toml_str).unwrap();
        assert_eq!(parsed.node.p2p_port, protocol::P2P_PORT);
    }

    /// What set the port, the address and the token of the local API is
    /// read by nothing, whatever it holds, and is never a reason not to
    /// load (decision 2026-12-23 (socket), rule 6). A configuration that
    /// is written has none of it.
    #[test]
    fn test_the_settings_of_the_apis_port_still_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        for (port, address) in [
            ("9473", "127.0.0.1"),
            ("8080", "192.0.2.1"),
            ("\"no port\"", "localhost"),
        ] {
            let set = format!(
                "[node]\nhttp_port = {port}\np2p_port = 9999\n\n[api]\n\
                 bind_address = \"{address}\"\ntoken_path = \"/elsewhere/token\"\n"
            );
            std::fs::write(&path, &set).unwrap();
            let config = Config::load(&path).unwrap_or_else(|e| panic!("{set}: {e}"));
            assert_eq!(config.node.p2p_port, 9999, "{set}: the rest is read");
            let written = toml::to_string_pretty(&config).unwrap();
            for gone in ["http_port", "[api]", "bind_address", "token_path"] {
                assert!(!written.contains(gone), "{gone}: {written}");
            }
        }
    }

    #[test]
    fn test_partial_config() {
        let partial = r#"
[node]
p2p_port = 8080
"#;
        let config: Config = toml::from_str(partial).unwrap();
        assert_eq!(config.node.p2p_port, 8080);
        assert_eq!(config.node.data_dir, "~/.cordelia"); // default preserved
    }

    /// Local history is on unless it is turned off: 30 days and 256 MB,
    /// each of which can be set by itself. 0 days is read as it is given,
    /// and turns history off.
    #[test]
    fn test_history_is_on_by_default_and_can_be_set() {
        let of = |toml: &str| -> (u32, u64) {
            let config: Config = toml::from_str(toml).unwrap();
            (config.history.days, config.history.max_bytes)
        };
        assert_eq!(of(""), (30, 256 * 1024 * 1024));
        assert_eq!(
            of(""),
            (protocol::HISTORY_DAYS, protocol::HISTORY_MAX_BYTES)
        );
        assert_eq!(of("[history]\ndays = 7\n"), (7, 256 * 1024 * 1024));
        assert_eq!(of("[history]\nmax_bytes = 1024\n"), (30, 1024));
        assert_eq!(of("[history]\ndays = 0\nmax_bytes = 0\n"), (0, 0));
        // And it is written out with the rest.
        let written = toml::to_string_pretty(&Config::default()).unwrap();
        assert!(written.contains("[history]\ndays = 30\n"), "{written}");
    }

    /// A folder's limit of messages in an hour is 20 where it is not set,
    /// can be set from 0 to 20, and a configuration that sets it over 20
    /// is refused when it is loaded (decision 2026-10-09 §6).
    #[test]
    fn test_a_folders_limit_of_messages_is_from_0_to_20() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let loaded = |toml: &str| {
            std::fs::write(&path, toml).unwrap();
            Config::load(&path).map(|config| config.messages.per_folder_per_hour)
        };
        assert_eq!(loaded("").unwrap(), 20);
        assert_eq!(
            loaded("").unwrap() as usize,
            protocol::AGENT_MESSAGES_PER_FOLDER_PER_HOUR
        );
        assert_eq!(loaded("[messages]\nper_folder_per_hour = 0\n").unwrap(), 0);
        assert_eq!(loaded("[messages]\nper_folder_per_hour = 7\n").unwrap(), 7);
        assert_eq!(
            loaded("[messages]\nper_folder_per_hour = 20\n").unwrap(),
            20
        );
        let over = loaded("[messages]\nper_folder_per_hour = 21\n").unwrap_err();
        assert!(
            over.to_string().contains("per_folder_per_hour is 21"),
            "{over}"
        );
        assert!(loaded("[messages]\nper_folder_per_hour = -1\n").is_err());
        // The commands' two waits, from 1 to their most, and not set
        // where they are not given.
        let waits = |toml: &str| {
            std::fs::write(&path, toml).unwrap();
            Config::load(&path).map(|c| (c.messages.git_wait_ms, c.messages.answer_wait_ms))
        };
        assert_eq!(waits("").unwrap(), (None, None));
        let at = |git: u64, answer: u64| {
            waits(&format!(
                "[messages]\ngit_wait_ms = {git}\nanswer_wait_ms = {answer}\n"
            ))
        };
        assert_eq!(at(1, 1).unwrap(), (Some(1), Some(1)));
        assert_eq!(at(10_000, 30_000).unwrap(), (Some(10_000), Some(30_000)));
        assert_eq!(protocol::STREAM_TIMEOUT_SECS * 1000, 10_000);
        assert_eq!(MESSAGES_ANSWER_WAIT_MAX_MS, 30_000);
        for (git, answer, key) in [
            (0, 1, "git_wait_ms is 0"),
            (10_001, 1, "git_wait_ms is 10001"),
            (1, 0, "answer_wait_ms is 0"),
            (1, 30_001, "answer_wait_ms is 30001"),
        ] {
            let refused = at(git, answer).unwrap_err();
            assert!(refused.to_string().contains(key), "{refused}");
        }
        // The usual hold: 50 where it is not set, from 1 to 64 (the owner's
        // ruling of 24 November 2026).
        let hold = |toml: &str| {
            std::fs::write(&path, toml).unwrap();
            Config::load(&path).map(|c| c.messages.hold())
        };
        assert_eq!(hold("").unwrap(), 50);
        assert_eq!(hold("[messages]\nhold = 1\n").unwrap(), 1);
        assert_eq!(hold("[messages]\nhold = 64\n").unwrap(), 64);
        for bad in [0, 65] {
            let refused = hold(&format!("[messages]\nhold = {bad}\n")).unwrap_err();
            assert!(
                refused.to_string().contains(&format!("hold is {bad}")),
                "{refused}"
            );
        }
        // And it is written out with the rest.
        let written = toml::to_string_pretty(&Config::default()).unwrap();
        assert!(
            written.contains("[messages]\nper_folder_per_hour = 20\n"),
            "{written}"
        );
    }

    /// The read of each list a device follows is every ten minutes where
    /// it is not set, and a test may set it from 1 second to that: more,
    /// or 0, is refused when it is loaded. It is not written to a
    /// configuration that does not set it.
    #[test]
    fn test_the_read_of_the_lists_is_every_ten_minutes_and_a_test_may_lower_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let loaded = |toml: &str| {
            std::fs::write(&path, toml).unwrap();
            Config::load(&path).map(|config| config.members.read_interval())
        };
        let secs = std::time::Duration::from_secs;
        assert_eq!(loaded("").unwrap(), secs(600));
        assert_eq!(
            loaded("").unwrap(),
            secs(protocol::MEMBERS_READ_INTERVAL_SECS)
        );
        assert_eq!(
            loaded("[members]\nread_interval_secs = 1\n").unwrap(),
            secs(1)
        );
        assert_eq!(
            loaded("[members]\nread_interval_secs = 600\n").unwrap(),
            secs(600)
        );
        for over in [0, 601] {
            let refused = loaded(&format!("[members]\nread_interval_secs = {over}\n")).unwrap_err();
            assert!(
                refused
                    .to_string()
                    .contains(&format!("read_interval_secs is {over}")),
                "{refused}"
            );
        }
        let written = toml::to_string_pretty(&Config::default()).unwrap();
        assert!(!written.contains("[members]"), "{written}");
        let mut set = Config::default();
        set.members.read_interval_secs = Some(5);
        let written = toml::to_string_pretty(&set).unwrap();
        assert!(
            written.contains("[members]\nread_interval_secs = 5\n"),
            "{written}"
        );
    }

    #[test]
    fn test_only_personal_nodes_do_not_listen() {
        let with = |toml: &str| -> bool {
            let config: Config = toml::from_str(toml).unwrap();
            config.network.accepts_inbound()
        };
        // The default role is personal: it dials out and does not listen.
        assert!(!with(""));
        assert!(!with("[network]\nrole = \"personal\"\n"));
        for role in ["relay", "bootnode"] {
            assert!(with(&format!("[network]\nrole = \"{role}\"\n")), "{role}");
        }
        // A personal node listens when told to. Trusted peers, of the
        // older kind, are no longer read: with them it still does not.
        assert!(with("[network]\nlisten = true\n"));
        assert!(!with(
            "[[network.trusted_peers]]\npublic_key = \"cordelia_pk1x\"\n"
        ));
        // And any role can be kept from listening.
        assert!(!with("[network]\nrole = \"relay\"\nlisten = false\n"));

        // The option is not written to a config that does not set it.
        let written = toml::to_string_pretty(&Config::default()).unwrap();
        assert!(!written.contains("listen ="), "{written}");
    }

    /// A configuration whose role this version does not know is refused
    /// when it is loaded, with a line that names the roles it takes: a
    /// typing slip, a role of an earlier design, and none (decision
    /// 2026-10-17 §5). Each role it knows loads, and so does a file that
    /// sets none: it is a personal node.
    #[test]
    fn test_a_role_that_this_version_does_not_know_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let loaded = |toml: &str| {
            std::fs::write(&path, toml).unwrap();
            Config::load(&path).map(|config| config.network.role)
        };
        assert_eq!(ROLES, ["personal", "relay", "bootnode"]);
        for role in ROLES {
            assert_eq!(
                loaded(&format!("[network]\nrole = \"{role}\"\n")).unwrap(),
                *role
            );
        }
        assert_eq!(loaded("").unwrap(), "personal");
        assert_eq!(loaded("[network]\n").unwrap(), "personal");
        for slip in ["realy", "Relay", "personal ", "keeper", ""] {
            let refused = loaded(&format!("[network]\nrole = \"{slip}\"\n")).unwrap_err();
            let said = refused.to_string();
            assert!(said.contains(&format!("role is {slip:?}")), "{said}");
            assert!(
                said.contains("takes \"personal\", \"relay\", \"bootnode\""),
                "{said}"
            );
        }
    }

    /// Every configuration that this repository writes for a node loads:
    /// the relays' own (`deploy/relay`). Each names a role this version knows.
    #[test]
    fn test_the_configurations_in_this_repository_load() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut files = Vec::new();
        for file in std::fs::read_dir(root.join("deploy/relay")).unwrap() {
            let file = file.unwrap().path();
            if file.extension().is_some_and(|ext| ext == "toml") {
                files.push(file);
            }
        }
        assert!(!files.is_empty(), "{files:?}");
        for file in files {
            let config = Config::load(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
            assert!(
                ROLES.contains(&config.network.role.as_str()),
                "{}",
                file.display()
            );
        }
    }

    #[test]
    fn test_load_nonexistent_returns_default() {
        let config = Config::load(Path::new("/nonexistent/config.toml")).unwrap();
        assert_eq!(config.node.p2p_port, protocol::P2P_PORT);
    }

    /// A configuration that `cordelia swarm-init` wrote, or that sets
    /// trusted peers, both of the older kind of channel, still loads
    /// (decision 2026-11-10 (older kind), rule 2), and so does one with
    /// the other keys that nothing reads: `push_policy`, `ema_alpha`,
    /// `dial_policy` and the four of `[replication]`. What is saved again
    /// holds none of them, and keeps `relay_ask_again_secs`.
    #[test]
    fn an_old_configuration_with_a_swarm_and_trusted_peers_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "[network]\nrole = \"personal\"\npush_policy = \"pull_only\"\n\
             [[network.trusted_peers]]\npublic_key = \"cordelia_pk1x\"\n\
             [governor]\nema_alpha = 0.3\ndial_policy = \"trusted_only\"\n\
             [replication]\nsync_interval_realtime_secs = 20\n\
             sync_interval_batch_secs = 600\ntombstone_retention_days = 3\n\
             max_batch_size = 50\nrelay_ask_again_secs = 120\n\
             [swarm]\nswarm_index = 7\nlead_identity_path = \"/tmp/lead/identity.key\"\n\
             lead_entity_id = \"lead_a1b2\"\n",
        )
        .unwrap();
        let config = Config::load(&path).unwrap();
        assert_eq!(config.network.role, "personal");
        assert!(!config.network.accepts_inbound());
        assert_eq!(config.replication.relay_ask_again_secs, 120);
        config.save(&path).unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        for gone in [
            "swarm",
            "trusted_peers",
            "push_policy",
            "ema_alpha",
            "dial_policy",
            "sync_interval",
            "tombstone_retention_days",
            "max_batch_size",
        ] {
            assert!(!saved.contains(gone), "{gone}: {saved}");
        }
        assert!(saved.contains("relay_ask_again_secs = 120"), "{saved}");
    }

    /// The log is text unless it is set to JSON, and any other format is
    /// refused, in words that name both (#105).
    #[test]
    fn test_the_log_is_text_or_json_and_nothing_else() {
        assert_eq!(
            Config::default().logging.log_format().unwrap(),
            LogFormat::Text
        );
        let with = |format: &str| LoggingConfig {
            format: format.into(),
            ..LoggingConfig::default()
        };
        assert_eq!(with("json").log_format().unwrap(), LogFormat::Json);
        for slip in ["JSON", "xml", ""] {
            let said = with(slip).log_format().unwrap_err().to_string();
            assert!(said.contains(&format!("format is {slip:?}")), "{said}");
            assert!(said.contains("\"text\" or \"json\""), "{said}");
        }
    }

    /// The metrics listener is off unless its address is set, and a
    /// configuration that does not set it is saved with no `[metrics]`
    /// (#105). An address and a port are taken, a name is not, and the
    /// environment sets it as the file does.
    #[test]
    fn test_the_metrics_listener_is_off_unless_its_address_is_set() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let config = Config::default();
        assert_eq!(config.metrics.address().unwrap(), None);
        config.save(&path).unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(!saved.contains("metrics"), "{saved}");

        let set = |toml: &str| {
            std::fs::write(&path, toml).unwrap();
            Config::load(&path).unwrap().metrics
        };
        let metrics = set("[metrics]\nlisten = \"127.0.0.1:9475\"\n");
        assert_eq!(
            metrics.address().unwrap(),
            Some("127.0.0.1:9475".parse().unwrap())
        );
        let metrics = set("[metrics]\nlisten = \"[::1]:9475\"\n");
        assert_eq!(
            metrics.address().unwrap(),
            Some("[::1]:9475".parse().unwrap())
        );
        for slip in ["localhost:9475", "127.0.0.1", "9475", ""] {
            let said = MetricsConfig {
                listen: Some(slip.into()),
                ..MetricsConfig::default()
            }
            .address()
            .unwrap_err()
            .to_string();
            assert!(
                said.contains(&format!("[metrics] listen is {slip:?}")),
                "{said}"
            );
        }
    }

    /// The two variables of #105 each set their setting where they are
    /// set and not empty, and leave the file's where they are empty or
    /// unset. A refusal then names where the value came from.
    #[test]
    fn test_the_log_format_and_the_metrics_address_come_from_a_variable_that_is_not_empty() {
        let file = || {
            let mut config = Config::default();
            config.logging.format = "json".into();
            config.metrics.listen = Some("127.0.0.1:9475".into());
            config
        };
        let with = |format: Option<&str>, listen: Option<&str>| {
            let mut config = file();
            config.apply_overrides_from(|name| match name {
                "CORDELIA_LOG_FORMAT" => format.map(str::to_string),
                "CORDELIA_METRICS_LISTEN" => listen.map(str::to_string),
                _ => None,
            });
            config
        };
        for (format, listen) in [(None, None), (Some(""), Some(""))] {
            let config = with(format, listen);
            assert_eq!(config.logging.log_format().unwrap(), LogFormat::Json);
            assert!(!config.logging.format_from_env);
            assert_eq!(
                config.metrics.address().unwrap(),
                Some("127.0.0.1:9475".parse().unwrap())
            );
            assert_eq!(config.metrics.set_by().0, "[metrics] listen");
        }
        let config = with(Some("text"), Some("[::1]:9100"));
        assert_eq!(config.logging.log_format().unwrap(), LogFormat::Text);
        assert_eq!(
            config.metrics.address().unwrap(),
            Some("[::1]:9100".parse().unwrap())
        );
        // The file set it too: to turn the listener off, both go.
        assert_eq!(
            config.metrics.set_by(),
            (
                "CORDELIA_METRICS_LISTEN",
                "leave it empty, and remove [metrics] listen from the config file"
            )
        );
        // The variable alone.
        let mut config = Config::default();
        config.apply_overrides_from(|name| {
            (name == "CORDELIA_METRICS_LISTEN").then(|| "127.0.0.1:9100".to_string())
        });
        assert_eq!(
            config.metrics.set_by(),
            ("CORDELIA_METRICS_LISTEN", "leave it empty")
        );

        let config = with(Some("xml"), Some("localhost:9100"));
        let said = config.logging.log_format().unwrap_err().to_string();
        assert!(said.contains("CORDELIA_LOG_FORMAT is \"xml\""), "{said}");
        let said = config.metrics.address().unwrap_err().to_string();
        assert!(
            said.contains("CORDELIA_METRICS_LISTEN is \"localhost:9100\""),
            "{said}"
        );
        // The file's own, refused, names the file.
        let mut config = file();
        config.logging.format = "xml".into();
        let said = config.logging.log_format().unwrap_err().to_string();
        assert!(said.contains("[logging] format is \"xml\""), "{said}");
        // Every other variable is read as before.
        let mut config = Config::default();
        config.apply_overrides_from(|name| match name {
            "CORDELIA_P2P_PORT" => Some("9999".into()),
            "CORDELIA_LOG_LEVEL" => Some("debug".into()),
            _ => None,
        });
        assert_eq!(config.node.p2p_port, 9999);
        assert_eq!(config.logging.level, "debug");
        assert_eq!(config.metrics.address().unwrap(), None);
    }

    #[test]
    fn test_save_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");

        let mut config = Config::default();
        config.identity.entity_id = "test_a1b2".into();
        config.save(&path).unwrap();

        let loaded = Config::load(&path).unwrap();
        assert_eq!(loaded.identity.entity_id, "test_a1b2");
    }

    /// Secrets are off where nothing says otherwise (decision 2026-12-22
    /// (secrets), rule 10): a configuration that does not set them has none,
    /// and is not written with them.
    #[test]
    fn test_secrets_are_off_unless_they_are_turned_on() {
        let of = |toml: &str| -> SecretsConfig {
            let config: Config = toml::from_str(toml).unwrap();
            config.secrets
        };
        assert!(!of("").enabled);
        assert!(!of("[secrets]\n").enabled);
        assert!(!of("[secrets]\nenabled = false\n").enabled);
        // A vault turns nothing on.
        let one = of("[secrets.vaults.work]\naddress = \"https://vault.example.org:8200\"\n");
        assert!(!one.enabled);
        assert_eq!(one.vaults.len(), 1);
        assert!(of("[secrets]\nenabled = true\n").enabled);
        // Only `true` does.
        for not_true in ["1", "\"true\"", "\"yes\""] {
            let set = format!("[secrets]\nenabled = {not_true}\n");
            assert!(toml::from_str::<Config>(&set).is_err(), "{not_true}");
        }
        let written = toml::to_string_pretty(&Config::default()).unwrap();
        assert!(!written.contains("secrets"), "{written}");
        let mut set = Config::default();
        set.secrets.enabled = true;
        set.secrets.vaults.insert(
            "work".into(),
            VaultConfig {
                address: Some("https://vault.example.org".into()),
                ..Default::default()
            },
        );
        let read: Config = toml::from_str(&toml::to_string_pretty(&set).unwrap()).unwrap();
        assert!(read.secrets.enabled);
        assert_eq!(read.secrets.vaults, set.secrets.vaults);
    }

    /// A vault's address is `https`, or `http` to a loopback address alone,
    /// in one plain spelling (decision 2026-12-22 (secrets), rule 2).
    #[test]
    fn test_a_vaults_address_is_https_or_a_loopback_address() {
        for taken in [
            "https://vault.example.org",
            "https://vault.example.org:8200",
            "https://vault",
            "https://192.0.2.7:8200",
            "https://[2001:db8::7]:8200",
            "https://127.0.0.1:8200",
            "http://127.0.0.1:8200",
            "http://127.0.0.1",
            "http://127.8.9.10:1",
            "http://[::1]:8200",
            "http://[::1]",
        ] {
            assert!(is_a_vaults_address(taken), "{taken}");
        }
        for refused in [
            "",
            "https://",
            "http://",
            "vault.example.org:8200",
            "//vault.example.org",
            "http://vault.example.org:8200",
            "http://192.0.2.7:8200",
            "http://localhost:8200",
            "http://127.0.0.1.example.org",
            "http://127.0.0.1@example.org",
            "http://127.0.0.1:8200@example.org",
            "http://127.1",
            "http://2130706433",
            "http://0x7f.0.0.1",
            "http://0.0.0.0:8200",
            "http://[2001:db8::7]:8200",
            "http://[::ffff:192.0.2.7]:8200",
            "http://[::1%25eth0]:8200",
            "http://[::1]x:8200",
            "http://[::1",
            "https://someone@vault.example.org",
            "https://someone:word@vault.example.org",
            "https://vault.example.org/",
            "https://vault.example.org/v1",
            "https://vault.example.org?a=b",
            "https://vault.example.org#a",
            "https://vault.example.org:",
            "https://vault.example.org:0",
            "https://vault.example.org:08200",
            "https://vault.example.org:65536",
            "https://vault.example.org:82 00",
            "https://vault.example.org:+82",
            "https://vault..example.org",
            "https://.example.org",
            "https://-vault.example.org",
            "https://vault_a.example.org",
            "https://vault.example.org\n",
            "https://vault.example.org\\@evil.example",
            "https://v\u{430}ult.example.org",
            "HTTPS://vault.example.org",
            "Http://127.0.0.1",
            " https://vault.example.org",
            "unix:///run/vault.sock",
            "ftp://127.0.0.1",
            "https:vault.example.org",
        ] {
            assert!(!is_a_vaults_address(refused), "{refused}");
        }
    }

    /// Each setting of a vault is checked where it is used, and the first
    /// that is not taken is named (decision 2026-12-22 (secrets), rule 2).
    /// A file with one still loads: a slip there stops no node.
    #[test]
    fn test_each_setting_of_a_vault_is_checked_where_it_is_used() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let checked = |toml: &str| {
            std::fs::write(&path, format!("[secrets.vaults.work]\n{toml}")).unwrap();
            let config = Config::load(&path).unwrap_or_else(|e| panic!("{toml}: {e}"));
            config.secrets.vaults["work"].checked()
        };
        let address = "address = \"https://vault.example.org:8200\"\n";
        let with = |more: &str| checked(&format!("{address}{more}"));
        assert_eq!(
            with(""),
            Ok(VaultSettings {
                address: "https://vault.example.org:8200".into(),
                namespace: None,
                ca_cert: None,
                bao: None,
            })
        );
        assert_eq!(
            with("namespace = \"team/one\"\nca_cert = \"/etc/ca.pem\"\nbao = \"/usr/bin/bao\"\n"),
            Ok(VaultSettings {
                address: "https://vault.example.org:8200".into(),
                namespace: Some("team/one".into()),
                ca_cert: Some("/etc/ca.pem".into()),
                bao: Some("/usr/bin/bao".into()),
            })
        );
        assert_eq!(checked(""), Err(NotASetting::NoAddress));
        assert_eq!(checked("address = \"\"\n"), Err(NotASetting::Address));
        assert_eq!(
            checked("address = \"http://vault.example.org\"\n"),
            Err(NotASetting::Address)
        );
        for localhost in ["http://localhost", "http://localhost:8200"] {
            let refused = checked(&format!("address = \"{localhost}\"\n")).unwrap_err();
            assert_eq!(refused, NotASetting::Localhost);
            assert!(refused.to_string().contains("http://127.0.0.1:<port>"));
        }
        for namespace in ["", "/", "a/", "../a", "a b", "a\\nb"] {
            assert_eq!(
                with(&format!("namespace = \"{namespace}\"\n")),
                Err(NotASetting::Namespace),
                "{namespace:?}"
            );
        }
        for path in ["", "bao", "./bao", "bin/bao", "/usr/bin/bao\\nx"] {
            assert_eq!(
                with(&format!("bao = \"{path}\"\n")),
                Err(NotASetting::Bao),
                "{path:?}"
            );
            assert_eq!(
                with(&format!("ca_cert = \"{path}\"\n")),
                Err(NotASetting::CaCert),
                "{path:?}"
            );
        }
    }
}
