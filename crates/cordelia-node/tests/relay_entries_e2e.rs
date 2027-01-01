//! End to end, with real processes: a relay that carries channels from
//! their secrets over real connections (decision 2026-10-04 §2.4, §2.5,
//! §4.6), and no channel of the older kind (decision 2026-11-10 (older
//! kind), rule 7).
//!
//! Each test starts a relay of its own on this machine, through the
//! harness. The test is the client: it connects as any node may, opens
//! the streams itself, and reads what comes back. What a relay holds is
//! read from its answers, and from its database where a test asks what an
//! answer does not say (since when a channel is held).

mod common;

use std::sync::Arc;
use std::time::Duration;

use cordelia_core::protocol::{
    BAN_THRESHOLD, ENTRY_REQUESTS_PER_PEER_PER_MINUTE, ERR_RATE_LIMIT, ERR_UNKNOWN_PROTOCOL,
    MAX_CONNECTIONS_PER_IP, MAX_EMPTY_STREAMS_IN_A_ROW, MAX_EMPTY_STREAMS_IN_A_ROW_LISTED,
    MAX_ENTRY_NAME_AND_VALUE_BYTES, MAX_ITEM_BYTES, MAX_SLOTS_SHOWN_ON_A_CONNECTION,
    NEW_ENTRY_CHANNELS_PER_ADDRESS_PER_HOUR, PUSH_BYTES_PER_PEER_PER_MINUTE,
};
use cordelia_crypto::entry::{CheckedEntry, Entry, Inside, Value};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::{derive, proof};
use cordelia_network::messages::{
    ChannelProve, EntryPull, EntryPulled, EntryPush, EntryRefused, EntryShow, EntryShowShort,
    HandshakePropose, Protocol, PushAnswer, RelayChannelsAsk, RelayEntry, RelayPull, RelayPush,
    ShowAnswer, WireMessage,
};
use cordelia_network::{codec, connection, transport};
use cordelia_storage::relay::HeldChannel;

use common::*;

/// The mark of no holding: what a client asks with that has no place yet.
const NO_MARK: [u8; 8] = [0; 8];

/// What an entry with a small text is counted at: 256 bytes of content
/// and what an entry takes beyond it.
const SMALL: u64 = 256 + 1024;

/// What an entry of the largest size is counted at.
const LARGEST: u64 = 65_536 + 1024;

/// The secret of the channel numbered `c`.
fn secret(c: u16) -> [u8; 32] {
    let mut secret = [0x6b; 32];
    secret[..2].copy_from_slice(&c.to_be_bytes());
    secret
}

/// The ID of the channel numbered `c`.
fn channel(c: u16) -> [u8; 32] {
    derive::channel_id(&secret(c)).unwrap()
}

/// A client of a relay that is not a node: it connects as any node may,
/// and opens whatever streams the test has it open.
struct Client {
    identity: Arc<NodeIdentity>,
    conn: quinn::Connection,
    manager: connection::ConnectionManager,
}

/// Connect a new client, with a key of its own, to `relay`.
async fn client_of(relay: &Node) -> Result<Client, String> {
    client_as(Arc::new(NodeIdentity::generate().unwrap()), relay).await
}

/// Connect a client with the key `identity` to `relay`.
async fn client_as(identity: Arc<NodeIdentity>, relay: &Node) -> Result<Client, String> {
    client_to(identity, relay.p2p, key_of(relay)).await
}

/// The node key of `node`, as the node itself says it.
fn key_of(node: &Node) -> [u8; 32] {
    cordelia_crypto::bech32::decode_public_key(node.cli(&["id"]).trim())
        .expect("a node prints its key")
}

/// Connect a client with the key `identity` to the node that listens at
/// `at` on this machine and whose key is `key`. Whoever else answers
/// there is not taken for it: the connection is closed, and nothing is
/// sent on it. (A port that a test node was given can be another
/// process's by the time a client dials it.)
async fn client_to(identity: Arc<NodeIdentity>, at: u16, key: [u8; 32]) -> Result<Client, String> {
    let from = "127.0.0.1:0".parse().unwrap();
    client_to_from(identity, at, key, from).await
}

/// Connect a new client to `relay`, from the address `from` of this
/// machine.
async fn client_from(from: &str, relay: &Node) -> Result<Client, String> {
    let identity = Arc::new(NodeIdentity::generate().unwrap());
    let from = format!("{from}:0").parse().unwrap();
    client_to_from(identity, relay.p2p, key_of(relay), from).await
}

/// [`client_to`], from the address `from` of this machine.
async fn client_to_from(
    identity: Arc<NodeIdentity>,
    at: u16,
    key: [u8; 32],
    from: std::net::SocketAddr,
) -> Result<Client, String> {
    let endpoint = transport::create_endpoint(&identity, from).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let mut manager = connection::ConnectionManager::new(
        identity.clone(),
        endpoint,
        vec!["personal".into()],
        port,
    );
    let relay_id = manager
        .connect_to(format!("127.0.0.1:{at}").parse().unwrap())
        .await
        .map_err(|e| e.to_string())?;
    if relay_id.0 != key {
        manager.shutdown();
        return Err(format!(
            "another key answered at port {at} than the relay's: {relay_id}"
        ));
    }
    let conn = manager.get_connection(&relay_id).unwrap().clone();
    Ok(Client {
        identity,
        conn,
        manager,
    })
}

/// Ask one thing on a new stream of `protocol` on `conn`, and read the
/// answer. `Err` where the stream was refused, or nothing was answered.
async fn ask_on(
    conn: &quinn::Connection,
    protocol: Protocol,
    request: WireMessage,
) -> Result<WireMessage, String> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    let mut stream = tokio::io::join(&mut recv, &mut send);
    let answer = codec::send_request(&mut stream, protocol, &request)
        .await
        .map_err(|e| e.to_string());
    let _ = send.finish();
    answer
}

impl Client {
    async fn ask(&self, protocol: Protocol, request: WireMessage) -> Result<WireMessage, String> {
        ask_on(&self.conn, protocol, request).await
    }

    /// An entry of channel `c` that this client made of `said` under
    /// `name` at `rev`: it holds the channel's secret.
    fn made(&self, c: u16, rev: u64, name: &str, said: &str) -> CheckedEntry {
        made_by(&self.identity, c, rev, name, said)
    }

    /// Show `entry`. `Err` where nothing was answered.
    async fn show(&self, entry: Vec<u8>) -> Result<ShowAnswer, String> {
        match self
            .ask(
                Protocol::EntryShow,
                WireMessage::EntryShow(EntryShow { entry }),
            )
            .await?
        {
            WireMessage::EntryShown(shown) => Ok(shown.answer),
            other => Err(format!("not an answer to a show: {other:?}")),
        }
    }

    /// Show `entry` in short: by its channel, its slot, its author, its
    /// revision and its ID. `Err` where nothing was answered.
    async fn show_short(&self, entry: &CheckedEntry) -> Result<ShowAnswer, String> {
        let short = EntryShowShort {
            channel: entry.channel,
            author: entry.author,
            slot: entry.slot,
            rev: entry.rev,
            id: entry.id(),
        };
        match self
            .ask(Protocol::EntryShow, WireMessage::EntryShowShort(short))
            .await?
        {
            WireMessage::EntryShown(shown) => Ok(shown.answer),
            other => Err(format!("not an answer to a show: {other:?}")),
        }
    }

    /// Push `entries`. `Err` where nothing was answered.
    async fn push(&self, entries: Vec<Vec<u8>>) -> Result<Vec<PushAnswer>, String> {
        let push = EntryPush {
            entries: entries.into_iter().map(Into::into).collect(),
        };
        match self
            .ask(Protocol::EntryPush, WireMessage::EntryPush(push))
            .await?
        {
            WireMessage::EntryPushed(pushed) => Ok(pushed.answers),
            other => Err(format!("not an answer to a push: {other:?}")),
        }
    }

    /// The proof that this end of this connection holds the key of the
    /// channel numbered `c`: over the value that this connection's TLS
    /// session exports, and this client's node key.
    fn proof(&self, c: u16) -> [u8; 64] {
        let session = transport::session_value(&self.conn).unwrap();
        proof::make(&secret(c), &session, &self.identity.public_key()).unwrap()
    }

    /// Send `proof` as the proof of the channel numbered `c`.
    async fn prove_with(&self, c: u16, proof: [u8; 64]) -> bool {
        let prove = ChannelProve {
            channel: channel(c),
            proof,
        };
        match self
            .ask(Protocol::ChannelProve, WireMessage::ChannelProve(prove))
            .await
        {
            Ok(WireMessage::ChannelProved(proved)) => proved.proved,
            other => panic!("not an answer to a proof: {other:?}"),
        }
    }

    /// Prove the channel numbered `c`, as a holder of its secret does.
    async fn prove(&self, c: u16) -> bool {
        self.prove_with(c, self.proof(c)).await
    }

    /// Ask for a page of the channel with this ID. `Err` where nothing
    /// was answered.
    async fn pull_id(
        &self,
        channel: [u8; 32],
        mark: [u8; 8],
        after: u64,
    ) -> Result<EntryPulled, String> {
        let pull = EntryPull {
            channel,
            mark,
            after,
            limit: 100,
        };
        match self
            .ask(Protocol::EntryPull, WireMessage::EntryPull(pull))
            .await?
        {
            WireMessage::EntryPulled(page) => Ok(page),
            other => Err(format!("not a page: {other:?}")),
        }
    }

    /// Ask for a page of the channel numbered `c`.
    async fn pull(&self, c: u16, mark: [u8; 8], after: u64) -> EntryPulled {
        self.pull_id(channel(c), mark, after)
            .await
            .expect("a pull is answered")
    }
}

/// An entry of channel `c` that `author` made of `said` under `name` at
/// `rev`, with the channel's secret.
fn made_by(author: &NodeIdentity, c: u16, rev: u64, name: &str, said: &str) -> CheckedEntry {
    let inside = Inside {
        name: name.to_string(),
        value: Value::Text(said.to_string()),
        chain: Some(Vec::new()),
    };
    Entry::seal(&secret(c), author, rev, &inside)
        .unwrap()
        .check()
        .unwrap()
}

/// An entry of channel `c` of the largest size, under the name `name`.
fn largest_by(author: &NodeIdentity, c: u16, name: &str) -> CheckedEntry {
    let text = "x".repeat(MAX_ENTRY_NAME_AND_VALUE_BYTES - name.len());
    let entry = made_by(author, c, 5, name, &text);
    assert_eq!(entry.content.len(), MAX_ITEM_BYTES);
    entry
}

/// What the entries of a page say, opened with the secret of the channel
/// numbered `c`: each checked first, as whoever is handed one checks it.
fn texts(page: &EntryPulled, c: u16) -> Vec<String> {
    page.entries
        .iter()
        .map(|bytes| {
            let entry = Entry::from_wire(bytes).unwrap().check().unwrap();
            assert_eq!(entry.channel, channel(c));
            match entry.open(&secret(c)).unwrap().value {
                Value::Text(text) => text,
                other => panic!("not a text: {other:?}"),
            }
        })
        .collect()
}

/// A node's database, opened for reading while the node runs.
fn store_of(node: &Node) -> rusqlite::Connection {
    let db = rusqlite::Connection::open_with_flags(
        node.data_dir().join("cordelia.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.busy_timeout(Duration::from_secs(10)).unwrap();
    db
}

/// The channel numbered `c` as `relay` holds it, read from its database.
fn held(relay: &Node, c: u16) -> Option<HeldChannel> {
    cordelia_storage::relay::held_channel(&store_of(relay), &channel(c)).unwrap()
}

/// Time goes by for the channel numbered `c` as `relay` holds it: it was
/// last used `secs` earlier than the relay has it. Written to the relay's
/// database beside the relay, which reads the time each time it asks.
fn used_earlier(relay: &Node, c: u16, secs: i64) {
    let db = rusqlite::Connection::open(relay.data_dir().join("cordelia.db")).unwrap();
    db.busy_timeout(Duration::from_secs(10)).unwrap();
    let changed = db
        .execute(
            "UPDATE relay_channels SET used_at = used_at - ?1 WHERE channel_id = ?2",
            rusqlite::params![secs, channel(c).as_slice()],
        )
        .unwrap();
    assert_eq!(changed, 1, "the relay does not hold channel {c}");
}

/// What `relay` holds of channels from their secrets, as entries are
/// counted.
fn holds(relay: &Node) -> u64 {
    cordelia_storage::relay::used_bytes(&store_of(relay)).unwrap()
}

/// A relay of the test's own, started, that may hold `max_bytes` where
/// that is given.
fn relay_started(max_bytes: Option<u64>) -> Node {
    let mut relay = node("relay", "relay", None);
    if let Some(max_bytes) = max_bytes {
        relay.max_storage_bytes(max_bytes);
    }
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    relay
}

/// A client that holds a channel's secret pushes entries, proves the
/// channel's key on its connection, and pulls them back, each as it was
/// made. Before the proof it is handed nothing. What a connection proved
/// is that connection's: on a new one, under the same key, nothing is
/// handed until it proves again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_with_a_channels_secret_pushes_proves_and_pulls_its_entries_back() {
    let relay = relay_started(None);
    let client = client_of(&relay).await.expect("the client connects");

    let entries = [
        client.made(1, 5, "notes.md", "what the file holds"),
        client.made(1, 3, "other.md", "another file"),
        made_by(
            &NodeIdentity::generate().unwrap(),
            1,
            9,
            "notes.md",
            "by another device",
        ),
    ];
    let wire: Vec<Vec<u8>> = entries.iter().map(|entry| entry.to_wire()).collect();
    assert_eq!(
        client.push(wire.clone()).await.unwrap(),
        [PushAnswer::Stored, PushAnswer::Stored, PushAnswer::Stored]
    );
    // Pushed again, each is held already.
    assert_eq!(
        client.push(wire.clone()).await.unwrap(),
        [PushAnswer::Held, PushAnswer::Held, PushAnswer::Held]
    );

    // Before it has proved the channel's key: nothing, and the place and
    // the mark it asked with.
    let before = client.pull(1, NO_MARK, 0).await;
    assert_eq!(
        before,
        EntryPulled {
            entries: Vec::new(),
            next: 0,
            mark: NO_MARK,
        }
    );

    // It proves, and is handed the channel: each entry as it was made.
    assert!(client.prove(1).await, "a true proof was refused");
    let page = client.pull(1, NO_MARK, 0).await;
    let handed: Vec<Vec<u8>> = page.entries.iter().map(|entry| entry.to_vec()).collect();
    assert_eq!(handed, wire);
    assert_eq!(
        texts(&page, 1),
        ["what the file holds", "another file", "by another device"]
    );
    assert_eq!(page.next, 3);
    assert_ne!(page.mark, NO_MARK, "the holding has a mark of its own");
    // From its place, with the mark it was told: nothing more.
    let caught_up = client.pull(1, page.mark, page.next).await;
    assert_eq!((caught_up.entries.len(), caught_up.next), (0, 3));
    assert_eq!(caught_up.mark, page.mark);

    // A newer revision is handed next, from the place that was kept.
    let newer = client.made(1, 6, "notes.md", "what it holds now");
    assert_eq!(
        client
            .push(vec![newer.to_wire(), entries[0].to_wire()])
            .await
            .unwrap(),
        [PushAnswer::Stored, PushAnswer::Older]
    );
    let next = client.pull(1, page.mark, page.next).await;
    assert_eq!(texts(&next, 1), ["what it holds now"]);
    assert_eq!((next.next, next.mark), (4, page.mark));
    // With a mark that is no holding's, the channel is handed from the
    // start whatever place is asked after.
    let from_the_start = client.pull(1, [0x4d; 8], 4).await;
    assert_eq!(
        texts(&from_the_start, 1),
        ["another file", "by another device", "what it holds now"]
    );
    assert_eq!((from_the_start.next, from_the_start.mark), (4, page.mark));

    // A channel that the relay does not hold yet, proved as it should be:
    // no. When its first entry arrives, the connection is handed it with
    // no proof more.
    assert!(!client.prove(2).await);
    assert!(client.pull(2, NO_MARK, 0).await.entries.is_empty());
    let late = client.made(2, 1, "late.md", "arrived after the proof");
    assert_eq!(
        client.push(vec![late.to_wire()]).await.unwrap(),
        [PushAnswer::Stored]
    );
    assert_eq!(
        texts(&client.pull(2, NO_MARK, 0).await, 2),
        ["arrived after the proof"]
    );

    // A new connection under the same key has proved nothing: what the
    // first one proved was that connection's.
    let made_on_the_first = client.proof(1);
    let again = client_as(client.identity.clone(), &relay)
        .await
        .expect("the client connects again");
    assert!(again.pull(1, NO_MARK, 0).await.entries.is_empty());
    // The proof that the first connection made is none on this one.
    assert!(!again.prove_with(1, made_on_the_first).await);
    assert!(again.pull(1, NO_MARK, 0).await.entries.is_empty());
    // Its own is.
    assert!(again.prove(1).await);
    assert_eq!(again.pull(1, NO_MARK, 0).await.entries.len(), 3);
}

/// A stranger that knows a channel's ID, and holds no key of it, gets
/// nothing. What it pushes is not stored: it cannot sign as the channel.
/// A proof that it makes up, and a true proof that it captured from
/// another connection, are both answered no. What it pulls is an empty
/// page: the same answer as for a channel that the relay does not hold.
/// And a proof that the relay's end of a connection would make does not
/// hold when the other end sends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_with_only_a_channels_id_gets_nothing() {
    let relay = relay_started(None);
    let holder = client_of(&relay).await.expect("the holder connects");
    let held_entry = holder.made(1, 5, "notes.md", "what the file holds");
    assert_eq!(
        holder.push(vec![held_entry.to_wire()]).await.unwrap(),
        [PushAnswer::Stored]
    );
    // The holder proves on its connection. The stranger has seen the
    // proof go by, and the entry.
    let captured = holder.proof(1);
    assert!(holder.prove_with(1, captured).await);

    let stranger = client_of(&relay).await.expect("the stranger connects");
    // What it can make: an entry that names the channel, in the slot it
    // has seen, signed as its author by its own key. The channel's
    // signature it cannot make: it leaves it out, or signs with its own
    // key, or with the key of a channel of its own.
    let own_channel = derive::signing_key(&secret(99)).unwrap();
    let made_up: Vec<Vec<u8>> = [None, Some(&*stranger.identity), Some(&own_channel)]
        .into_iter()
        .map(|by_channel| {
            let mut entry = Entry {
                channel: channel(1),
                slot: held_entry.slot,
                author: stranger.identity.public_key(),
                rev: 9,
                delete: false,
                content: vec![0x5a; 256],
                author_signature: [0; 64],
                channel_signature: [0; 64],
            };
            let form = entry.signed_bytes();
            let under = |label: &[u8]| [label, form.as_slice()].concat();
            entry.author_signature = stranger
                .identity
                .sign(&under(cordelia_core::protocol::LABEL_ENTRY_AUTHOR));
            if let Some(key) = by_channel {
                entry.channel_signature =
                    key.sign(&under(cordelia_core::protocol::LABEL_ENTRY_CHANNEL));
            }
            entry.to_wire()
        })
        .collect();
    let refused = PushAnswer::Refused(EntryRefused::NotSigned);
    assert_eq!(
        stranger.push(made_up.clone()).await.unwrap(),
        [refused, refused, refused]
    );
    for entry in &made_up {
        assert_eq!(
            stranger.show(entry.clone()).await.unwrap(),
            ShowAnswer::Refused(EntryRefused::NotSigned)
        );
    }

    // It proves: with a proof it made up, with one signed by its own
    // key, and with the true proof it captured from the holder's
    // connection. Each is answered no.
    let session = transport::session_value(&stranger.conn).unwrap();
    let mut what_it_signs = cordelia_core::protocol::LABEL_CHANNEL_PROOF.to_vec();
    what_it_signs.extend_from_slice(&session);
    what_it_signs.extend_from_slice(&stranger.identity.public_key());
    what_it_signs.extend_from_slice(&channel(1));
    for forged in [
        [7u8; 64],
        stranger.identity.sign(&what_it_signs),
        own_channel.sign(&what_it_signs),
        captured,
    ] {
        assert!(!stranger.prove_with(1, forged).await);
    }
    // The control: the captured proof is a true one, where it was made.
    assert!(holder.prove_with(1, captured).await);

    // It pulls: an empty page, whatever mark and place it asks with. The
    // answer is the one for a channel that the relay does not hold, to
    // the byte.
    let not_held: [u8; 32] = channel(77);
    for (mark, after) in [(NO_MARK, 0), ([9; 8], 0), ([9; 8], 7)] {
        let page = stranger.pull(1, mark, after).await;
        assert_eq!(
            page,
            EntryPulled {
                entries: Vec::new(),
                next: after,
                mark,
            }
        );
        let other = stranger.pull_id(not_held, mark, after).await.unwrap();
        assert_eq!(
            codec::encode_message(&WireMessage::EntryPulled(page)).unwrap(),
            codec::encode_message(&WireMessage::EntryPulled(other)).unwrap()
        );
    }
    // And the answer to its proof is the answer to a true proof of a
    // channel that is not held: no.
    assert!(!holder.prove(77).await);

    // A proof that the relay's end of the connection would make, over
    // the value that both ends export, does not hold when this end sends
    // it: a proof says which end made it. A holder of the secret makes
    // one for the relay's key, on a connection that has proved nothing.
    let other_holder = client_of(&relay).await.expect("a holder connects");
    let relays_key = transport::peer_key(&other_holder.conn).unwrap();
    let session = transport::session_value(&other_holder.conn).unwrap();
    let by_the_relays_end = proof::make(&secret(1), &session, &relays_key).unwrap();
    assert!(proof::check(
        &channel(1),
        &session,
        &relays_key,
        &by_the_relays_end
    ));
    assert!(!other_holder.prove_with(1, by_the_relays_end).await);
    assert!(other_holder.pull(1, NO_MARK, 0).await.entries.is_empty());
    // Its own proof, over the same value, holds.
    assert!(other_holder.prove(1).await);

    // Nothing of all that changed what the relay holds: the one entry.
    let page = holder.pull(1, NO_MARK, 0).await;
    assert_eq!(texts(&page, 1), ["what the file holds"]);
    assert_eq!(holds(&relay), SMALL);
}

/// A pull without a proof is answered with nothing, and so is a pull
/// after a proof of another channel. The proof is what opens a channel,
/// on the connection it was made on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pull_without_a_proof_is_handed_nothing() {
    let relay = relay_started(None);
    let client = client_of(&relay).await.expect("the client connects");
    for c in [1, 2] {
        let entry = client.made(c, 1, "notes.md", &format!("of channel {c}"));
        client.push(vec![entry.to_wire()]).await.unwrap();
    }
    for c in [1, 2] {
        assert!(client.pull(c, NO_MARK, 0).await.entries.is_empty(), "{c}");
    }
    // The first is proved: it is handed, and the second is still not.
    assert!(client.prove(1).await);
    assert_eq!(
        texts(&client.pull(1, NO_MARK, 0).await, 1),
        ["of channel 1"]
    );
    assert!(client.pull(2, NO_MARK, 0).await.entries.is_empty());
    // The proof of the first, sent as the proof of the second: no.
    assert!(!client.prove_with(2, client.proof(1)).await);
    assert!(client.pull(2, NO_MARK, 0).await.entries.is_empty());
    // Another connection that has proved neither is handed neither.
    let other = client_of(&relay).await.expect("another client connects");
    for c in [1, 2] {
        assert!(other.pull(c, NO_MARK, 0).await.entries.is_empty(), "{c}");
    }
}

/// Shown an entry, a relay answers with what it holds: it holds that
/// entry; it held none from that author in that slot, or an earlier one,
/// and took this one; or it holds another, and here it is. It answers a
/// connection that has proved no key: only a holder of an entry can ask.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shown_an_entry_a_relay_answers_held_taken_or_another() {
    let relay = relay_started(None);
    let client = client_of(&relay).await.expect("the client connects");
    let first = client.made(1, 5, "change", "the first");

    // It holds none from that author in that slot: it takes this one.
    assert_eq!(
        client.show(first.to_wire()).await.unwrap(),
        ShowAnswer::Taken
    );
    // It holds that very entry.
    assert_eq!(
        client.show(first.to_wire()).await.unwrap(),
        ShowAnswer::Held
    );

    // Another connection, which has proved nothing, shows an earlier
    // one, and one at that revision: each is answered with the one that
    // the relay holds, which passes the check.
    let behind = client_of(&relay).await.expect("another client connects");
    for shown in [
        client.made(1, 4, "change", "an earlier one"),
        client.made(1, 5, "change", "another at that revision"),
    ] {
        let ShowAnswer::Another(bytes) = behind.show(shown.to_wire()).await.unwrap() else {
            panic!("not answered with the entry that is held");
        };
        assert_eq!(bytes, first.to_wire());
        assert_eq!(Entry::from_wire(&bytes).unwrap().check().unwrap(), first);
    }

    // A later one is taken, and then the first is answered with it.
    let later = client.made(1, 6, "change", "a later one");
    assert_eq!(
        behind.show(later.to_wire()).await.unwrap(),
        ShowAnswer::Taken
    );
    assert_eq!(
        client.show(first.to_wire()).await.unwrap(),
        ShowAnswer::Another(later.to_wire())
    );
    assert_eq!(
        client.show(later.to_wire()).await.unwrap(),
        ShowAnswer::Held
    );

    // An entry that is not signed as it must be is refused, and bytes
    // that are no entry's.
    let mut changed = later.clone().into_entry();
    changed.rev = 7;
    for bytes in [changed.to_wire(), vec![1, 2, 3]] {
        assert_eq!(
            client.show(bytes).await.unwrap(),
            ShowAnswer::Refused(EntryRefused::NotSigned)
        );
    }
    // The relay holds the later one, and nothing else.
    assert!(client.prove(1).await);
    assert_eq!(texts(&client.pull(1, NO_MARK, 0).await, 1), ["a later one"]);
    assert_eq!(holds(&relay), SMALL);
}

/// A stranger with one large entry at a relay, who shows a small earlier
/// one again and again, is handed the large one while it is not over the
/// bytes that a connection may be handed in a minute, once more as it
/// goes over, and then no more until the minute frees: each further show
/// is refused, and is no breach. The answers that carry no entry are
/// given all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_shows_an_earlier_entry_again_and_again_is_handed_only_its_bytes() {
    let relay = relay_started(None);
    let client = client_of(&relay).await.expect("the client connects");
    let large = largest_by(&client.identity, 1, "n");
    assert_eq!(
        client.show(large.to_wire()).await.unwrap(),
        ShowAnswer::Taken
    );
    let earlier = client.made(1, 4, "n", "a small earlier one");

    let most = PUSH_BYTES_PER_PEER_PER_MINUTE / LARGEST + 1;
    let began = std::time::Instant::now();
    let mut handed = 0;
    loop {
        match client.show(earlier.to_wire()).await {
            Ok(ShowAnswer::Another(bytes)) => {
                assert_eq!(bytes, large.to_wire());
                handed += 1;
                assert!(handed <= most, "it is handed without bound");
            }
            // Refused: the stream is reset, and nothing is said.
            Err(_) => break,
            Ok(other) => panic!("{other:?}"),
        }
    }
    // All within the one minute, so that none of it was freed.
    assert!(
        began.elapsed() < Duration::from_secs(45),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(handed, most);

    // From then on it is refused, as often as cuts a peer off for a
    // breach and more, and is not cut off: it is no breach.
    for _ in 0..2 * BAN_THRESHOLD {
        assert!(client.show(earlier.to_wire()).await.is_err());
    }
    // What carries no entry is answered all the same: the entry that the
    // relay holds is held, whole and in short, and the earlier one in
    // short is word of another.
    assert_eq!(
        client.show(large.to_wire()).await.unwrap(),
        ShowAnswer::Held
    );
    assert_eq!(client.show_short(&large).await.unwrap(), ShowAnswer::Held);
    // Another connection has its own allowance, and is handed the entry.
    let other = client_of(&relay).await.expect("another client connects");
    assert_eq!(
        other.show(earlier.to_wire()).await.unwrap(),
        ShowAnswer::Another(large.to_wire())
    );
}

/// A short show is only ever of an entry that the connection showed whole
/// in that slot, or was handed whole there (decision 2026-10-24 (removal),
/// rule 16). Of such an entry the relay answers held (which is use
/// of the channel), "show it whole", or the revision and ID of another:
/// never an entry. A connection that is told of another shows its own
/// whole, and is answered with the entry. A short show of anything else is
/// told to show it whole, whatever the relay holds: on a connection that
/// has shown nothing, and on one that showed another entry of that slot.
/// What a connection showed is that connection's: a new one, under the
/// same key, starts with nothing remembered. A relay remembers 8 slots for
/// a connection, and a ninth is shown whole each time. And a short show
/// counts for 1 KB where the whole entry counts for all of it: a
/// connection shows a large entry in short many more times in a minute
/// than it could show it whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_short_show_is_only_ever_of_an_entry_the_connection_showed_or_was_handed_whole() {
    let mut relay = relay_started(None);
    let holder = client_of(&relay).await.expect("the holder connects");
    let first = holder.made(1, 5, "change", "the first");
    assert_eq!(
        holder.show(first.to_wire()).await.unwrap(),
        ShowAnswer::Taken
    );

    // A connection that has shown nothing whole, with everything a short
    // show says: whole, where the relay holds that entry, where it holds
    // a later one, and where it holds nothing.
    let stranger = client_of(&relay).await.expect("a stranger connects");
    let earlier = holder.made(1, 4, "change", "an earlier one");
    let elsewhere = holder.made(2, 5, "change", "in a channel that is not held");
    for entry in [&first, &earlier, &elsewhere] {
        assert_eq!(stranger.show_short(entry).await.unwrap(), ShowAnswer::Whole);
    }

    // The connection that showed it whole: held, in short. That is use
    // of the channel, kept in memory and written within a minute where
    // the last use is more than an hour old (issue #214).
    assert_eq!(holder.show_short(&first).await.unwrap(), ShowAnswer::Held);
    let before = held(&relay, 1).unwrap().used_at;
    used_earlier(&relay, 1, 2 * 60 * 60);
    // A short show that is told to show it whole is no use.
    assert_eq!(
        stranger.show_short(&first).await.unwrap(),
        ShowAnswer::Whole
    );
    assert_eq!(held(&relay, 1).unwrap().used_at, before - 2 * 60 * 60);
    assert_eq!(holder.show_short(&first).await.unwrap(), ShowAnswer::Held);
    wait_for("the use is written", &[&relay], 90, || {
        (held(&relay, 1)?.used_at >= before).then_some(())
    });
    // Another entry of that slot, from that connection: whole, though
    // the relay holds one at a later revision than it.
    assert_eq!(
        holder.show_short(&earlier).await.unwrap(),
        ShowAnswer::Whole
    );

    // Another connection shows a later entry whole, and the relay takes
    // it. The first connection's short show is answered with word of it,
    // and no more: its revision and its ID.
    let other = client_of(&relay).await.expect("another client connects");
    let later = holder.made(1, 6, "change", "a later one");
    assert_eq!(
        other.show(later.to_wire()).await.unwrap(),
        ShowAnswer::Taken
    );
    let word = ShowAnswer::Other {
        rev: 6,
        id: later.id(),
    };
    assert_eq!(holder.show_short(&first).await.unwrap(), word);
    // Told of another that it does not keep, it shows its own whole, and
    // is answered with the entry.
    assert_eq!(
        holder.show(first.to_wire()).await.unwrap(),
        ShowAnswer::Another(later.to_wire())
    );
    // What it was handed whole is remembered beside what it showed
    // (decision 2026-10-24 (removal), rule 16): the later one is held in
    // short, and the first is still told of the later one.
    assert_eq!(holder.show_short(&later).await.unwrap(), ShowAnswer::Held);
    assert_eq!(
        holder.show(later.to_wire()).await.unwrap(),
        ShowAnswer::Held
    );
    assert_eq!(holder.show_short(&later).await.unwrap(), ShowAnswer::Held);
    assert_eq!(holder.show_short(&first).await.unwrap(), word);
    // One the relay would take, shown whole and refused nowhere, is
    // taken; in short, before that, nothing is stored.
    let latest = holder.made(1, 7, "change", "the latest");
    assert_eq!(holder.show_short(&latest).await.unwrap(), ShowAnswer::Whole);
    assert!(other.prove(1).await);
    assert_eq!(texts(&other.pull(1, NO_MARK, 0).await, 1), ["a later one"]);

    // A new connection under the holder's key starts with nothing
    // remembered, and is answered in short once it has shown it whole.
    let again = client_as(holder.identity.clone(), &relay)
        .await
        .expect("the holder connects again");
    assert_eq!(again.show_short(&later).await.unwrap(), ShowAnswer::Whole);
    assert_eq!(again.show(later.to_wire()).await.unwrap(), ShowAnswer::Held);
    assert_eq!(again.show_short(&later).await.unwrap(), ShowAnswer::Held);

    // Eight slots are remembered for a connection, and a ninth is not:
    // on the connection that had shown nothing whole.
    assert_eq!(MAX_SLOTS_SHOWN_ON_A_CONNECTION, 8);
    let many = &stranger;
    let slots: Vec<CheckedEntry> = (10..19)
        .map(|c| many.made(c, 1, "notes.md", "a small text"))
        .collect();
    for entry in &slots {
        assert_eq!(many.show(entry.to_wire()).await.unwrap(), ShowAnswer::Taken);
    }
    for entry in &slots[..8] {
        assert_eq!(many.show_short(entry).await.unwrap(), ShowAnswer::Held);
    }
    assert_eq!(many.show_short(&slots[8]).await.unwrap(), ShowAnswer::Whole);
    assert_eq!(
        many.show(slots[8].to_wire()).await.unwrap(),
        ShowAnswer::Held
    );
    assert_eq!(many.show_short(&slots[8]).await.unwrap(), ShowAnswer::Whole);

    // Counted by bytes. An entry of the largest size, shown whole, counts
    // for 65 KB: a connection may show it some thirty times in a minute.
    // In short it counts for 1 KB, and a hundred shows are all answered.
    // (An address may have 16 connections: these are two of the four.)
    let large = &other;
    let largest = largest_by(&large.identity, 30, "change");
    assert_eq!(
        large.show(largest.to_wire()).await.unwrap(),
        ShowAnswer::Taken
    );
    const { assert!(100 * LARGEST > PUSH_BYTES_PER_PEER_PER_MINUTE) };
    const { assert!(LARGEST + 100 * 1024 < PUSH_BYTES_PER_PEER_PER_MINUTE) };
    for n in 0..100 {
        assert_eq!(
            large.show_short(&largest).await,
            Ok(ShowAnswer::Held),
            "the short show numbered {n}"
        );
    }
    // The control: whole, that many do not fit the minute.
    let whole = &again;
    let mut answered = 0;
    for _ in 0..40 {
        match whole.show(largest.to_wire()).await {
            Ok(ShowAnswer::Held) => answered += 1,
            Ok(other) => panic!("a whole show was answered {other:?}"),
            Err(_) => break,
        }
    }
    // What it showed before was a small entry whole, and two short shows.
    assert_eq!(
        answered,
        (PUSH_BYTES_PER_PEER_PER_MINUTE - SMALL - 2 * 1024) / LARGEST,
        "whole shows answered in a minute"
    );

    // A use that the relay keeps is written as it stops cleanly, and not
    // left for the next minute (issue #214).
    used_earlier(&relay, 30, 2 * 60 * 60);
    let before = held(&relay, 30).unwrap().used_at;
    let last = client_of(&relay).await.expect("a last client connects");
    assert_eq!(
        last.show(largest.to_wire()).await.unwrap(),
        ShowAnswer::Held
    );
    relay.stop();
    assert!(held(&relay, 30).unwrap().used_at > before + 60 * 60);
}

/// The lines in which `relay` told its operator that it refused entries
/// for room (decision 2026-12-22 (what a relay keeps), rule 6).
fn no_room_lines(relay: &Node) -> Vec<String> {
    std::fs::read_to_string(relay.log())
        .unwrap_or_default()
        .lines()
        .filter(|line| line.contains("refused entries for room"))
        .map(str::to_owned)
        .collect()
}

/// A relay near its cap: it takes no channel that it does not hold,
/// pushed or shown, and no entry that makes a channel hold more. A newer
/// revision that is no larger is still taken, and nothing that it holds
/// is dropped. What it says of its room is of the channels from their
/// secrets. It tells its operator of the first refusal at once, with
/// how many entries it refused and its cap, and of no other refusal in
/// that hour (decision 2026-12-22 (what a relay keeps), rule 6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_near_its_cap_takes_no_new_channel_and_drops_nothing() {
    // Room for three small entries.
    let relay = relay_started(Some(3 * SMALL));
    let client = client_of(&relay).await.expect("the client connects");
    let first = |c: u16| client.made(c, 5, "notes.md", "a small text").to_wire();

    assert_eq!(
        client
            .push(vec![first(1), first(2), first(3)])
            .await
            .unwrap(),
        [PushAnswer::Stored, PushAnswer::Stored, PushAnswer::Stored]
    );
    assert_eq!(holds(&relay), 3 * SMALL);
    // It refused nothing, and says nothing of room.
    assert!(no_room_lines(&relay).is_empty(), "{}", relay.log_tail());

    // At its cap: a new channel is refused, pushed and shown, and so is
    // an entry more in a channel that it holds.
    let no_room = PushAnswer::Refused(EntryRefused::NoRoom);
    assert_eq!(
        client
            .push(vec![
                first(4),
                client.made(1, 5, "other.md", "another name").to_wire()
            ])
            .await
            .unwrap(),
        [no_room, no_room]
    );
    assert_eq!(
        client.show(first(4)).await.unwrap(),
        ShowAnswer::Refused(EntryRefused::NoRoom)
    );
    // A newer revision of the same size is taken, pushed and shown, and
    // a larger one is not.
    let newer = client.made(1, 6, "notes.md", "a newer text");
    assert_eq!(
        client.push(vec![newer.to_wire()]).await.unwrap(),
        [PushAnswer::Stored]
    );
    let newest = client.made(2, 7, "notes.md", "the newest");
    assert_eq!(
        client.show(newest.to_wire()).await.unwrap(),
        ShowAnswer::Taken
    );
    let larger = client.made(3, 8, "notes.md", &"x".repeat(300));
    assert_eq!(
        client.push(vec![larger.to_wire()]).await.unwrap(),
        [no_room]
    );

    // Nothing was dropped: each of the three channels holds its entry.
    for (c, text) in [(1, "a newer text"), (2, "the newest"), (3, "a small text")] {
        assert!(client.prove(c).await, "{c}");
        assert_eq!(texts(&client.pull(c, NO_MARK, 0).await, c), [text]);
    }
    assert!(!client.prove(4).await);
    assert_eq!(holds(&relay), 3 * SMALL);

    // What the relay says it has in use, of its cap, is this kind's,
    // against the cap: an operator sees the room of the channels from
    // their secrets.
    let stats: serde_json::Value = serde_json::from_str(&relay.cli(&["stats", "--json"])).unwrap();
    assert_eq!(
        stats["entries"],
        serde_json::json!({
            "storage_used_bytes": 3 * SMALL,
            "storage_max_bytes": 3 * SMALL,
            "channels_held": 3,
            "entries_stored": 3,
            "content_bytes_stored": 3 * 256,
        }),
        "{stats}"
    );
    // At the top too, the same, for the tools that read it there.
    assert_eq!(
        stats["storage_used_bytes"],
        serde_json::json!(3 * SMALL),
        "{stats}"
    );
    // And it counts its entries as a device does, and its channels as
    // those it holds (decision 2026-11-10 (older kind), rule 3).
    assert_eq!(
        (&stats["channels_subscribed"], &stats["items_stored"]),
        (&serde_json::json!(3), &serde_json::json!(3)),
        "{stats}"
    );
    let plain = relay.cli(&["stats"]);
    assert!(
        plain.contains("Storage:          3.8 KB used of 3.8 KB allowed (3 channels, 3 entries)"),
        "{plain}"
    );

    // And still, at its cap, a newer revision is taken.
    let again = client.made(3, 9, "notes.md", "edited again");
    assert_eq!(
        client.push(vec![again.to_wire()]).await.unwrap(),
        [PushAnswer::Stored]
    );
    for c in [1, 2, 3] {
        assert_eq!(client.pull(c, NO_MARK, 0).await.entries.len(), 1, "{c}");
    }

    // Its operator was told once in the hour: at the first push that it
    // refused, of the two entries in it, and of its cap. The show and the
    // push refused after it are counted for the next line.
    let lines = no_room_lines(&relay);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("WARN"), "{lines:?}");
    assert!(lines[0].contains("refused=2"), "{lines:?}");
    assert!(
        lines[0].contains(&format!("max_storage_bytes={}", 3 * SMALL)),
        "{lines:?}"
    );
}

/// One address may make a relay take 256 new channels from their secrets
/// in an hour. The 257th is refused, pushed or shown. An entry in a
/// channel that the relay holds is no new channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_may_make_a_relay_take_so_many_new_channels_an_hour() {
    assert_eq!(NEW_ENTRY_CHANNELS_PER_ADDRESS_PER_HOUR, 256);
    let relay = relay_started(None);
    let client = client_of(&relay).await.expect("the client connects");
    let first = |c: u16| client.made(c, 5, "notes.md", "a small text").to_wire();

    // 256 channels, from two connections at the one address.
    let other = client_of(&relay).await.expect("another client connects");
    for (from, by) in [(0u16, &client), (100, &other), (200, &client)] {
        let to = (from + 100).min(256);
        let answers = by.push((from..to).map(first).collect()).await.unwrap();
        assert!(
            answers.iter().all(|answer| *answer == PushAnswer::Stored),
            "{from}: {answers:?}"
        );
    }
    // The 257th: over the limit, from either connection, pushed or shown.
    let over = EntryRefused::OverLimit;
    for by in [&client, &other] {
        assert_eq!(
            by.push(vec![first(256)]).await.unwrap(),
            [PushAnswer::Refused(over)]
        );
        assert_eq!(
            by.show(first(256)).await.unwrap(),
            ShowAnswer::Refused(over)
        );
    }
    assert_eq!(held(&relay, 256), None);
    assert_eq!(holds(&relay), 256 * SMALL);

    // An entry in a channel that is held is taken: another name, and a
    // newer revision.
    assert_eq!(
        client
            .push(vec![
                client.made(7, 5, "other.md", "another name").to_wire(),
                client.made(7, 6, "notes.md", "a newer text").to_wire(),
            ])
            .await
            .unwrap(),
        [PushAnswer::Stored, PushAnswer::Stored]
    );
}

/// What a connection sends on a stream of entries that is no request
/// for it counts against what it may push, by its bytes: a frame that is
/// no message, a request of another stream, and a request on the stream
/// between relays from a peer that the operator does not list. None of
/// them is answered. What they leave of the minute's allowance is what a
/// push then finds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_no_request_for_its_stream_counts_as_pushed() {
    let relay = relay_started(None);
    let client = client_of(&relay).await.expect("the client connects");
    // Bytes that are no message, as a frame on a stream of `protocol`.
    // `true` where an answer of any kind came back.
    let sends = |protocol: Protocol, frame: Vec<u8>| {
        let conn = client.conn.clone();
        async move {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            codec::write_protocol_byte(&mut send, protocol)
                .await
                .unwrap();
            codec::write_raw_frame(&mut send, &frame).await.unwrap();
            let _ = send.finish();
            codec::read_raw_frame(&mut recv).await.is_ok()
        }
    };
    // Some 900 KB that are no message, twice, on two of the streams.
    const FRAME: u64 = 914_169;
    for protocol in [Protocol::EntryPush, Protocol::EntryShow] {
        assert!(!sends(protocol, vec![0x5a; FRAME as usize]).await);
    }
    // A request of another stream: a pull on the stream of a show. And
    // what a relay asks a relay, from a peer that is not listed.
    let pull = WireMessage::EntryPull(EntryPull {
        channel: channel(1),
        mark: NO_MARK,
        after: 0,
        limit: 100,
    });
    assert!(client.ask(Protocol::EntryShow, pull).await.is_err());
    let asks = WireMessage::RelayChannelsAsk(RelayChannelsAsk {
        after: [0; 32],
        limit: 1000,
    });
    assert!(client.ask(Protocol::RelayEntries, asks).await.is_err());

    // Each counted for its bytes, and the two requests for the least an
    // entry counts at. What is left of the minute is room for three
    // entries of the largest size, and not for four: with the two
    // requests not counted, four would fit.
    let frames = 2 * (FRAME - 237 + 1024);
    let left = PUSH_BYTES_PER_PEER_PER_MINUTE - frames - 2 * 1024;
    assert_eq!(left / LARGEST, 3);
    assert_eq!((PUSH_BYTES_PER_PEER_PER_MINUTE - frames) / LARGEST, 4);
    let largest: Vec<Vec<u8>> = (0..4)
        .map(|n| largest_by(&client.identity, 1, &format!("{n}.md")).to_wire())
        .collect();
    assert!(
        client.push(largest.clone()).await.is_err(),
        "what was no request was not counted as pushed"
    );
    assert_eq!(held(&relay, 1), None);
    // The control: three fit, and are stored.
    assert_eq!(
        client.push(largest[..3].to_vec()).await.unwrap(),
        [PushAnswer::Stored; 3]
    );
}

/// A connection is counted under the address it was made from, and closed
/// once its peer is at another (decision 2026-10-22 (memory), rule 16). A
/// client that has had its address's share of new channels moves its end
/// of the connection to another address of this machine. The relay takes
/// no new channel from it there, and closes the connection. A connection
/// that is made from the new address is counted there, and has its share;
/// one that is made from the first meets the share that was used up.
///
/// Not on a Mac: its loopback has 127.0.0.1 alone, and this moves to
/// 127.0.0.2. Nothing of the rule goes by the system.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(target_os = "macos", ignore = "its loopback has one address")]
async fn a_connection_that_moves_is_closed_and_keeps_no_allowance_of_either_address() {
    let relay = relay_started(None);
    let client = client_of(&relay).await.expect("the client connects");
    let first = |c: u16| client.made(c, 5, "notes.md", "a small text").to_wire();
    for from in [0u16, 100, 200] {
        let to = (from + 100).min(256);
        let answers = client.push((from..to).map(first).collect()).await.unwrap();
        assert!(answers.iter().all(|answer| *answer == PushAnswer::Stored));
    }
    let over = [PushAnswer::Refused(EntryRefused::OverLimit)];
    assert_eq!(client.push(vec![first(256)]).await.unwrap(), over);

    // It moves: its end of the connection is at 127.0.0.2 from now on.
    let moved = std::net::UdpSocket::bind("127.0.0.2:0").unwrap();
    client.manager.listener().unwrap().rebind(moved).unwrap();
    // The relay closes the connection at a tick of its governor, once it
    // has heard from the new address. What is asked of it until then is
    // counted where it was.
    let closed = async {
        loop {
            if let Ok(answers) = client.push(vec![first(256)]).await {
                assert_eq!(answers, over, "a new address's allowance");
            }
            if client.conn.close_reason().is_some() {
                break client.conn.closed().await;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    };
    let closed = tokio::time::timeout(Duration::from_secs(60), closed)
        .await
        .expect("a connection that moved was not closed");
    assert_eq!(
        connection::what_ended(&closed),
        "closed by peer: moved (code 0)"
    );
    assert_eq!(holds(&relay), 256 * SMALL);

    // Made again from each address: counted where it is made.
    for (from, answer) in [("127.0.0.1", over), ("127.0.0.2", [PushAnswer::Stored])] {
        let other = client_from(from, &relay).await.expect("a client connects");
        assert_eq!(
            other.push(vec![first(258)]).await.unwrap(),
            answer,
            "{from}"
        );
    }
}

/// The limits by address bound what a connection pushes in a minute, and
/// what it is handed: what it is handed is bounded as what may be
/// fetched is; and a peer that pushes over its allowance as many times as
/// cut a peer off is cut off, with its address refused for a time.
///
/// A pull for more than the connection may be handed for now is refused,
/// with the error of a limit, and is no breach however often it is made:
/// the relay sized the page, and the asker cannot know its room. And the
/// entry that answers a show is handed all the same to a connection that
/// has had its bytes for the minute: so a device hears of a change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_limits_by_address_bound_what_a_connection_pushes_and_is_handed() {
    let relay = relay_started(None);
    let client = client_of(&relay).await.expect("the client connects");
    let largest = |by: &Client, from: usize, to: usize| -> Vec<Vec<u8>> {
        (from..to)
            .map(|n| largest_by(&by.identity, 1, &format!("{n:04}.md")).to_wire())
            .collect()
    };

    // Thirty of the largest are within what a connection may push in a
    // minute, and thirty-two are not.
    assert_eq!(PUSH_BYTES_PER_PEER_PER_MINUTE / LARGEST, 31);
    let entries = largest(&client, 0, 30);
    for push in entries.chunks(10) {
        let answers = client.push(push.to_vec()).await.unwrap();
        assert!(answers.iter().all(|answer| *answer == PushAnswer::Stored));
    }

    // Two entries more are over it: the push is refused whole, and
    // nothing of it is stored. That is the first breach, and the same
    // again is the second.
    for breach in 1..=2 {
        assert!(
            client.push(largest(&client, 30, 32)).await.is_err(),
            "breach {breach}: entries were taken past what the connection may push"
        );
    }
    assert_eq!(holds(&relay), 30 * LARGEST);
    // What is left of the allowance still takes a push that fits in it.
    assert_eq!(
        client
            .push(vec![
                client.made(2, 5, "notes.md", "a small text").to_wire()
            ])
            .await
            .unwrap(),
        [PushAnswer::Stored]
    );

    // Another connection at the address has an allowance of its own to
    // push with: the channel comes to hold 35 entries of the largest
    // size, which is more than may be fetched in a minute.
    let other = client_of(&relay).await.expect("another client connects");
    let answers = other.push(largest(&other, 30, 35)).await.unwrap();
    assert!(answers.iter().all(|answer| *answer == PushAnswer::Stored));
    assert_eq!(holds(&relay), 35 * LARGEST + SMALL);

    // The first connection proves the channel and pulls it. It is handed
    // small pages, one entry of the largest size each (decision
    // 2026-10-22 (memory), rule 3), as many as fit beside the room that a
    // pull leaves for the answer to a show: 30 in all.
    assert!(client.prove(1).await);
    let (mut mark, mut after) = (NO_MARK, 0);
    let mut handed = Vec::new();
    for _ in 0..30 {
        let page = client.pull(1, mark, after).await;
        handed.push(page.entries.len());
        (mark, after) = (page.mark, page.next);
    }
    assert_eq!(handed, [1; 30]);
    // A page with nothing in it is still answered.
    assert!(client.pull(1, mark, 35).await.entries.is_empty());

    // The next entry does not fit in what is left: the pull is refused,
    // with the error of a limit. It is no breach: made many more times
    // than cut a peer off, it is refused each time, and the connection
    // stays.
    assert_eq!(BAN_THRESHOLD, 3);
    for _ in 0..2 * BAN_THRESHOLD {
        let refused = client.pull_id(channel(1), mark, after).await;
        let why = refused.expect_err("the connection was handed more than may be fetched");
        assert!(
            why.ends_with(&format!("stream reset by peer: error {ERR_RATE_LIMIT}")),
            "refused for another reason: {why}"
        );
    }
    assert!(
        client.conn.close_reason().is_none(),
        "the pulls were breaches"
    );
    // A pull that hands nothing is still answered.
    assert!(client.pull(1, mark, 35).await.entries.is_empty());

    // It shows an entry, in a slot where the relay holds a later one of
    // the largest size. Its pulls left the room for that (decision
    // 2026-10-04 §16): it is answered with the entry, though no page is
    // handed it.
    let earlier = client.made(1, 4, "0000.md", "an earlier one");
    match client.show(earlier.to_wire()).await {
        Ok(ShowAnswer::Another(bytes)) => assert_eq!(bytes, entries[0]),
        other => panic!("a connection that pulled its fill was not answered: {other:?}"),
    }
    // Once more: it has not the room left to be handed that, and is not
    // over yet, so it is answered with the entry all the same.
    match client.show(earlier.to_wire()).await {
        Ok(ShowAnswer::Another(bytes)) => assert_eq!(bytes, entries[0]),
        other => panic!("a connection near its bytes was not answered with the entry: {other:?}"),
    }
    // And once more: it is over by an entry now, and is refused, with
    // the error of a limit. That is no breach, however often it asks.
    for _ in 0..2 * BAN_THRESHOLD {
        let refused = client.show(earlier.to_wire()).await;
        let why = refused.expect_err("a connection over its bytes was handed an entry");
        assert!(
            why.ends_with(&format!("stream reset by peer: error {ERR_RATE_LIMIT}")),
            "refused for another reason: {why}"
        );
    }
    assert!(client.conn.close_reason().is_none());

    // What it pushes over its allowance is a breach, as before: the third
    // one, counted with the two above, and the relay cuts the connection
    // off and says why.
    assert!(client.push(largest(&client, 40, 42)).await.is_err());
    let closed = tokio::time::timeout(Duration::from_secs(10), client.conn.closed())
        .await
        .expect("the relay did not close the connection");
    match closed {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(
                close.error_code,
                quinn::VarInt::from_u32(ERR_RATE_LIMIT),
                "{close:?}"
            );
        }
        other => panic!("closed for another reason: {other:?}"),
    }
    // Its address is refused for a time: no new connection is let in,
    // under a new key either.
    assert!(
        client_of(&relay).await.is_err(),
        "the address was let back in"
    );
}

/// A relay counts the requests that a connection makes on the streams of
/// entries, all of them together: 3,000 in a minute are answered,
/// whichever stream each is on. One more is refused, and is a breach: as
/// many breaches as cut a peer off today close the connection, and the
/// relay says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_may_make_so_many_requests_a_minute_on_the_streams_of_entries() {
    assert_eq!(ENTRY_REQUESTS_PER_PEER_PER_MINUTE, 3_000);
    let relay = relay_started(None);
    let client = client_of(&relay).await.expect("the client connects");
    let held = client.made(1, 5, "notes.md", "what the file holds");
    assert_eq!(
        client.push(vec![held.to_wire()]).await.unwrap(),
        [PushAnswer::Stored]
    );
    assert!(client.prove(1).await);
    let mut asked = 2;

    // Requests that cost the relay little, on each of the streams: a
    // pull of a channel that was not proved, a proof that fails, a push
    // of nothing, and a pull of the channel that was proved, from its
    // end. Some at a time, so that they are all made within the minute.
    let began = std::time::Instant::now();
    while asked < ENTRY_REQUESTS_PER_PEER_PER_MINUTE {
        let mut some = tokio::task::JoinSet::new();
        for n in 0..(ENTRY_REQUESTS_PER_PEER_PER_MINUTE - asked).min(24) {
            let conn = client.conn.clone();
            let (protocol, request) = match (asked + n) % 4 {
                0 => (
                    Protocol::EntryPull,
                    WireMessage::EntryPull(EntryPull {
                        channel: channel(9),
                        mark: NO_MARK,
                        after: 0,
                        limit: 100,
                    }),
                ),
                1 => (
                    Protocol::ChannelProve,
                    WireMessage::ChannelProve(ChannelProve {
                        channel: channel(9),
                        proof: [7; 64],
                    }),
                ),
                2 => (
                    Protocol::EntryPush,
                    WireMessage::EntryPush(EntryPush {
                        entries: Vec::new(),
                    }),
                ),
                _ => (
                    Protocol::EntryPull,
                    WireMessage::EntryPull(EntryPull {
                        channel: channel(1),
                        mark: NO_MARK,
                        after: 1,
                        limit: 100,
                    }),
                ),
            };
            some.spawn(async move { ask_on(&conn, protocol, request).await });
        }
        while let Some(answer) = some.join_next().await {
            let answer = answer.unwrap();
            assert!(
                answer.is_ok(),
                "request {asked} of the minute was refused: {answer:?}"
            );
            asked += 1;
        }
    }
    assert!(
        began.elapsed() < Duration::from_secs(50),
        "the requests took {:?}: they were not all made within one minute",
        began.elapsed()
    );

    // One more, of any kind: refused. That is the first breach, and the
    // third closes the connection.
    assert_eq!(BAN_THRESHOLD, 3);
    assert!(
        client.pull_id(channel(1), NO_MARK, 0).await.is_err(),
        "a request beyond the count was answered"
    );
    assert!(client.show(held.to_wire()).await.is_err());
    assert!(client.push(vec![held.to_wire()]).await.is_err());
    let closed = tokio::time::timeout(Duration::from_secs(10), client.conn.closed())
        .await
        .expect("the relay did not close the connection");
    match closed {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(
                close.error_code,
                quinn::VarInt::from_u32(ERR_RATE_LIMIT),
                "{close:?}"
            );
        }
        other => panic!("closed for another reason: {other:?}"),
    }
}

/// An entry of channel `c` under `name`, whose content is twice the
/// largest there is: `author` and the channel's key each sign it as an
/// entry is signed, and it is of no size an entry may be. Its bytes on
/// the wire.
fn over_the_largest_by(author: &NodeIdentity, c: u16, name: &str) -> Vec<u8> {
    use cordelia_core::protocol::{LABEL_ENTRY_AUTHOR, LABEL_ENTRY_CHANNEL};
    let mut entry = largest_by(author, c, name).into_entry();
    entry.content = [entry.content.clone(), entry.content].concat();
    assert_eq!(entry.content.len(), 2 * MAX_ITEM_BYTES);
    let form = entry.signed_bytes();
    let under = |label: &[u8]| [label, form.as_slice()].concat();
    entry.author_signature = author.sign(&under(LABEL_ENTRY_AUTHOR));
    let channel_key = derive::signing_key(&secret(c)).unwrap();
    entry.channel_signature = channel_key.sign(&under(LABEL_ENTRY_CHANNEL));
    entry.to_wire()
}

/// A relay refuses an entry over the size limit, and its answer to the
/// push says, of each entry in its order, whether it was stored, and why
/// it was refused (T3). One push holds an entry of the largest size, one
/// whose content is twice that and that is signed as an entry is, and a
/// small one. The relay stores the first and the last, and answers that
/// the middle one is not signed as an entry must be: its bytes are not an
/// entry's. Nothing of it is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_refuses_an_entry_over_the_size_limit_and_says_which() {
    let relay = relay_started(None);
    let client = client_of(&relay).await.expect("the client connects");
    let largest = largest_by(&client.identity, 1, "largest.md");
    let over = over_the_largest_by(&client.identity, 1, "over.md");
    let small = client.made(1, 5, "small.md", "a small text");
    assert_eq!(
        client
            .push(vec![largest.to_wire(), over, small.to_wire()])
            .await
            .unwrap(),
        [
            PushAnswer::Stored,
            PushAnswer::Refused(EntryRefused::NotSigned),
            PushAnswer::Stored
        ]
    );
    assert_eq!(holds(&relay), LARGEST + SMALL);
    assert!(client.prove(1).await);
    assert_eq!(client.pull(1, NO_MARK, 0).await.entries.len(), 2);
}

/// Small entries count for what they take (T3). A connection's allowance
/// counts each entry as its content and what an entry takes beyond it, a
/// kilobyte: so as many entries of the smallest size (256 bytes) as fit in
/// two megabytes at that count are stored, and a push of one more is
/// refused whole. Counted at their content alone, five times as many
/// would be taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn small_entries_count_for_what_they_take() {
    use cordelia_core::protocol::ENTRY_PAGE_MAX_ENTRIES;
    let relay = relay_started(None);
    let client = client_of(&relay).await.expect("the client connects");
    let fit = PUSH_BYTES_PER_PEER_PER_MINUTE / SMALL;
    assert_eq!(fit, 1638);
    let small = |n: u64| client.made(1, 5, &format!("{n:04}.md"), "small").to_wire();
    let entries: Vec<Vec<u8>> = (0..fit).map(small).collect();
    for push in entries.chunks(ENTRY_PAGE_MAX_ENTRIES as usize) {
        let answers = client.push(push.to_vec()).await.unwrap();
        assert!(answers.iter().all(|answer| *answer == PushAnswer::Stored));
    }
    assert_eq!(holds(&relay), fit * SMALL);
    assert!(
        client.push(vec![small(fit)]).await.is_err(),
        "a small entry was taken past what the connection may push"
    );
    assert_eq!(holds(&relay), fit * SMALL);
}

/// An address's allowance lasts as long as what was counted against it,
/// whether or not its connections do (T3). As many connections as one
/// address may have each push as many entries of the largest size as a
/// connection may in a minute, and close. A new connection from that
/// address, under a new key, is refused fifteen entries of the largest
/// size, which its own allowance would take: the address's is used. What
/// each left unused is under an entry, so the address has less than
/// fifteen left while it has under 29 connections (issue #40: 16).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_addresss_allowance_outlasts_its_connections() {
    let relay = relay_started(None);
    let connected = || -> usize {
        relay
            .get("/api/v1/peers")
            .and_then(|v| v["peers"].as_array().map(Vec::len))
            .unwrap_or(usize::MAX)
    };
    let largest = |by: &Client, c: u16, count: usize| -> Vec<Vec<u8>> {
        (0..count)
            .map(|n| largest_by(&by.identity, c, &format!("{n:04}.md")).to_wire())
            .collect()
    };

    // Thirty-one entries of the largest size are as many as fit in two
    // megabytes: what one connection may push in a minute. What is left
    // at the address, in all, is under the fifteen asked for at the end.
    let fit = PUSH_BYTES_PER_PEER_PER_MINUTE / LARGEST;
    assert_eq!(fit, 31);
    let left = MAX_CONNECTIONS_PER_IP as u64 * (PUSH_BYTES_PER_PEER_PER_MINUTE - fit * LARGEST);
    assert!(left < 15 * LARGEST, "{left} bytes are left at the address");
    let began = std::time::Instant::now();
    let mut clients = Vec::new();
    for c in 1..=MAX_CONNECTIONS_PER_IP as u16 {
        let client = client_of(&relay)
            .await
            .unwrap_or_else(|e| panic!("connection {c} was refused: {e}"));
        for push in largest(&client, c, fit as usize).chunks(10) {
            let answers = client.push(push.to_vec()).await.unwrap();
            assert!(answers.iter().all(|answer| *answer == PushAnswer::Stored));
        }
        clients.push(client);
    }
    assert_eq!(holds(&relay), fit * MAX_CONNECTIONS_PER_IP as u64 * LARGEST);

    // They all close, and the relay tidies its counts.
    for client in clients {
        client.conn.close(0u32.into(), b"done");
    }
    wait_for("the relay sees them gone", &[&relay], 30, || {
        (connected() == 0).then_some(())
    });
    tokio::time::sleep(Duration::from_secs(6)).await;

    // The address comes back under a new key. Its allowance for the minute
    // is still used.
    let again = client_of(&relay).await.expect("the address connects again");
    let refused = again.push(largest(&again, 99, 15)).await.is_err();
    // Within the minute, or the first pushes have left the window.
    let took = began.elapsed();
    assert!(took < Duration::from_secs(55), "the pushes took {took:?}");
    assert!(
        refused,
        "the address had a fresh allowance after connecting again"
    );
    assert_eq!(holds(&relay), fit * MAX_CONNECTIONS_PER_IP as u64 * LARGEST);
}

/// Two relays that their operator lists together pass the entries of a
/// channel from its secret between them, without the proof, each with
/// since when the channel is held and when it was last used. A relay
/// that starts later pulls what the other holds; an entry that one takes
/// is passed on to the other; and a channel that is proved at one is
/// known at the other to be in use. A peer that the operator does not
/// list is refused the stream between relays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_relays_that_work_together_pass_entries_on_with_how_long_each_was_held() {
    let key_of = |n: &Node| n.cli(&["id"]).trim().to_string();
    let mut r1 = node("relay1", "relay", None);
    let mut r2 = node_with_relays(
        "relay2",
        "relay",
        &[(format!("localhost:{}", r1.p2p), Some(key_of(&r1)))],
    );
    r1.add_relay(&format!("localhost:{}", r2.p2p), Some(&key_of(&r2)));
    r1.start();
    wait_for("relay1 healthy", &[&r1], 30, || healthy(&r1));

    // The first relay alone takes a channel.
    let at_r1 = client_of(&r1).await.expect("the client connects to relay1");
    let first = at_r1.made(1, 5, "notes.md", "taken before the other relay started");
    assert_eq!(
        at_r1.push(vec![first.to_wire()]).await.unwrap(),
        [PushAnswer::Stored]
    );
    let since = held(&r1, 1).expect("relay1 holds it").held_since;
    // The channel was last used two hours ago, as the first relay has it:
    // a relay writes down a use at most once an hour.
    used_earlier(&r1, 1, 2 * 60 * 60);
    // Some seconds go by before the second relay starts.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(since < started);
    r2.start();
    wait_for("relay2 healthy", &[&r1, &r2], 30, || healthy(&r2));

    // The second relay asks the first what it holds, and pulls the
    // channel: it holds it since the first relay took it, and not since
    // it took it itself.
    let pulled = wait_for("relay2 pulls the channel", &[&r1, &r2], 90, || held(&r2, 1));
    assert_eq!(pulled.held_since, since);
    assert!(pulled.held_since < started);
    assert_eq!(pulled.bytes, SMALL);
    // It was last used when the first relay last saw it used.
    assert_eq!(pulled.used_at, held(&r1, 1).unwrap().used_at);

    // A client of the second relay that holds the secret proves the
    // channel there, and is handed the entry.
    let at_r2 = client_of(&r2).await.expect("the client connects to relay2");
    assert!(at_r2.prove(1).await);
    assert_eq!(
        texts(&at_r2.pull(1, NO_MARK, 0).await, 1),
        ["taken before the other relay started"]
    );

    // An entry that the first relay takes now is passed on to the
    // second, in a channel that is new to both: held there since the
    // first took it.
    let second = at_r1.made(2, 1, "notes.md", "passed on");
    assert_eq!(
        at_r1.push(vec![second.to_wire()]).await.unwrap(),
        [PushAnswer::Stored]
    );
    let passed_on = wait_for("relay2 is passed the entry", &[&r1, &r2], 90, || {
        held(&r2, 2)
    });
    assert_eq!(passed_on.held_since, held(&r1, 2).unwrap().held_since);
    // The first relay passed it on itself, as it took it: it did not
    // wait to be asked. (The channel it took while it was alone was
    // passed on to nobody: that one was pulled.)
    wait_for(
        "relay1 says it passed the entry on",
        &[&r1, &r2],
        30,
        || passed_on_by(&r1).then_some(()),
    );
    assert!(at_r2.prove(2).await);
    assert_eq!(texts(&at_r2.pull(2, NO_MARK, 0).await, 2), ["passed on"]);
    // And the other way: what the second takes reaches the first.
    let third = at_r2.made(3, 1, "notes.md", "from the second relay");
    assert_eq!(
        at_r2.show(third.to_wire()).await.unwrap(),
        ShowAnswer::Taken
    );
    let back = wait_for("relay1 is passed the entry", &[&r1, &r2], 90, || {
        held(&r1, 3)
    });
    assert_eq!(back.held_since, held(&r2, 3).unwrap().held_since);
    wait_for(
        "relay2 says it passed the entry on",
        &[&r1, &r2],
        30,
        || passed_on_by(&r2).then_some(()),
    );

    // The first channel was proved at the second relay, two hours after
    // the first relay last saw it used. The first relay sees no proof of
    // it: it is told, and keeps the later time, so that it does not drop
    // as unused a channel that is in use at the other.
    // The proof is a read: the second relay writes its use within a
    // minute (issue #214), and the first, told of it, within a minute of
    // its next pull.
    let used_there = wait_for("the proof is written down", &[&r1, &r2], 90, || {
        let used_at = held(&r2, 1)?.used_at;
        (used_at >= started).then_some(used_at)
    });
    wait_for(
        "relay1 is told the channel is in use",
        &[&r1, &r2],
        150,
        || (held(&r1, 1)?.used_at == used_there).then_some(()),
    );
    // Since when each holds it is as it was.
    assert_eq!(held(&r1, 1).unwrap().held_since, since);
    assert_eq!(held(&r2, 1).unwrap().held_since, since);

    // A peer that is not a listed relay is refused the stream between
    // relays: it is not told which channels are held, not handed a
    // channel without the proof, and nothing that it passes on is taken.
    let stranger = client_of(&r1).await.expect("a stranger connects");
    let forth = made_by(
        &stranger.identity,
        4,
        1,
        "notes.md",
        "passed on by a stranger",
    );
    for request in [
        WireMessage::RelayChannelsAsk(RelayChannelsAsk {
            after: [0; 32],
            limit: 1000,
        }),
        WireMessage::RelayPull(RelayPull {
            channel: channel(1),
            mark: NO_MARK,
            after: 0,
            limit: 100,
        }),
        WireMessage::RelayPush(RelayPush {
            entries: vec![RelayEntry {
                entry: forth.to_wire(),
                held_since: 1,
                used_at: 1,
            }],
        }),
    ] {
        let answer = stranger.ask(Protocol::RelayEntries, request).await;
        assert!(answer.is_err(), "a stranger was answered: {answer:?}");
    }
    assert_eq!(held(&r1, 4), None);
    // The streams that are for anyone still answer it.
    assert_eq!(
        stranger.push(vec![forth.to_wire()]).await.unwrap(),
        [PushAnswer::Stored]
    );
    // A channel that it makes the relay take is held from now, whatever
    // it would have said.
    assert!(held(&r1, 4).unwrap().held_since >= started);
}

/// Whether `relay` says, in its log, that it passed entries on to a relay
/// it works with.
fn passed_on_by(relay: &Node) -> bool {
    std::fs::read_to_string(relay.log())
        .unwrap_or_default()
        .contains("passed entries on")
}

/// A relay's room for channels from their secrets is the cap that its
/// operator set, read when it starts. A relay whose cap came down holds
/// more than its cap when it starts again: it drops the channels it has
/// held for the shortest time, until it is within it, and keeps what it
/// has held longest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_whose_cap_came_down_drops_its_newest_channels_when_it_starts() {
    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let identity = {
        let client = client_of(&relay).await.expect("the client connects");
        let first = |c: u16| client.made(c, 5, "notes.md", "a small text").to_wire();
        assert_eq!(
            client
                .push(vec![first(1), first(2), first(3)])
                .await
                .unwrap(),
            [PushAnswer::Stored, PushAnswer::Stored, PushAnswer::Stored]
        );
        client.identity.clone()
    };
    assert_eq!(holds(&relay), 3 * SMALL);

    // The operator brings the cap down to what two of the three take.
    relay.stop();
    relay.max_storage_bytes(2 * SMALL);
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));
    wait_for("the relay is within its cap", &[&relay], 30, || {
        (holds(&relay) == 2 * SMALL).then_some(())
    });
    // The newest went, with its entry. The two it held before it stay.
    assert_eq!(held(&relay, 3), None);
    assert!(held(&relay, 1).is_some() && held(&relay, 2).is_some());

    // At its cap it takes no new channel, and still a newer revision.
    let client = client_as(identity, &relay)
        .await
        .expect("the client connects again");
    assert_eq!(
        client
            .push(vec![
                client.made(3, 5, "notes.md", "a small text").to_wire(),
                client.made(1, 6, "notes.md", "a newer text").to_wire(),
            ])
            .await
            .unwrap(),
        [
            PushAnswer::Refused(EntryRefused::NoRoom),
            PushAnswer::Stored
        ]
    );
    assert_eq!(holds(&relay), 2 * SMALL);
}

/// A relay drops the channels from their secrets that nobody has used
/// for 90 days: once a node that connects to it has agreed what time it is,
/// and each hour after. Until one has, it drops none: a relay whose clock
/// is wrong lets nobody connect, and loses nothing (decision 2026-12-23
/// (forgetting), rule 1). One that was used 89 days ago stays. A channel
/// that went is taken again as a new one. So it is of a channel in use that
/// holds only a delete, stored 91 days ago.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_drops_what_nobody_has_used_for_90_days() {
    const DAY: i64 = 24 * 60 * 60;
    let mut relay = node("relay", "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let identity = {
        let client = client_of(&relay).await.expect("the client connects");
        let first = |c: u16| client.made(c, 5, "notes.md", "a small text").to_wire();
        let gone = Inside {
            name: "notes.md".into(),
            value: Value::Delete,
            chain: Some(Vec::new()),
        };
        let deleted = Entry::seal(&secret(3), &client.identity, 5, &gone).unwrap();
        assert_eq!(
            client
                .push(vec![first(1), first(2), deleted.to_wire()])
                .await
                .unwrap(),
            [PushAnswer::Stored, PushAnswer::Stored, PushAnswer::Stored]
        );
        client.identity.clone()
    };
    let before = held(&relay, 1).expect("the relay holds the first channel");

    // While the relay is stopped, time goes by for what it holds: the
    // first channel was last used 91 days ago, and the second 89.
    relay.stop();
    {
        let db = rusqlite::Connection::open(relay.data_dir().join("cordelia.db")).unwrap();
        for (c, days) in [(1, 91), (2, 89)] {
            let changed = db
                .execute(
                    "UPDATE relay_channels SET used_at = used_at - ?1 WHERE channel_id = ?2",
                    rusqlite::params![days * DAY, channel(c).as_slice()],
                )
                .unwrap();
            assert_eq!(changed, 1, "{c}");
        }
        let changed = db
            .execute(
                "UPDATE entries SET stored_at = stored_at - ?1 WHERE channel_id = ?2",
                rusqlite::params![91 * DAY, channel(3).as_slice()],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));
    // Its loop begins within REPUSH_INTERVAL_SECS, and its first sweep with
    // it: nobody has connected.
    std::thread::sleep(Duration::from_secs(
        cordelia_core::protocol::REPUSH_INTERVAL_SECS + 5,
    ));
    for c in [1, 3] {
        assert!(
            held(&relay, c).is_some(),
            "a relay alone dropped channel {c}"
        );
    }
    let _agrees = client_of(&relay).await.expect("a client connects");
    wait_for(
        "the unused channel and the delete go",
        &[&relay],
        30,
        || (held(&relay, 1).is_none() && held(&relay, 3).is_none()).then_some(()),
    );
    assert!(held(&relay, 2).is_some(), "a channel used 89 days ago went");
    assert_eq!(holds(&relay), SMALL);

    // Its entries went with it: whoever holds its key is handed nothing.
    let client = client_as(identity, &relay)
        .await
        .expect("the client connects again");
    assert!(!client.prove(1).await);
    assert!(client.pull(1, NO_MARK, 0).await.entries.is_empty());
    // Taken again, it is another holding: under another mark, and new.
    assert_eq!(
        client
            .push(vec![
                client.made(1, 5, "notes.md", "a small text").to_wire()
            ])
            .await
            .unwrap(),
        [PushAnswer::Stored]
    );
    let again = held(&relay, 1).expect("the relay holds it again");
    assert_ne!(again.mark, before.mark);
    assert!(again.held_since >= before.held_since);
    // The connection proved it while it was not held, and is handed it
    // now, from the start: the place it kept was in the other holding.
    let page = client.pull(1, before.mark, 1).await;
    assert_eq!(
        (page.entries.len(), page.next, page.mark),
        (1, 1, again.mark)
    );
}

/// The tests' client takes no other node for the relay it means: it
/// connects where the relay's own key answers, and refuses a connection
/// where another key does, at the relay's port or at another's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_test_client_takes_no_other_key_for_its_relay() {
    let relay = relay_started(None);
    let identity = || Arc::new(NodeIdentity::generate().unwrap());
    // The relay's key, at the relay's port.
    let key = key_of(&relay);
    let client = client_to(identity(), relay.p2p, key)
        .await
        .expect("the relay's own key answered, and was refused");
    assert_eq!(transport::peer_key(&client.conn).unwrap(), key);

    // Another key is meant than the one that answers at that port.
    let other = NodeIdentity::generate().unwrap().public_key();
    let refused = client_to(identity(), relay.p2p, other).await;
    assert!(
        refused.is_err_and(|why| why.contains("another key answered")),
        "a node with another key was taken for the relay"
    );
    // And the relay is meant where something else listens: a stand-in
    // with a key of its own.
    let (port, _connection) = stand_in_for_a_relay().await;
    let refused = client_to(identity(), port, key).await;
    assert!(
        refused.is_err_and(|why| why.contains("another key answered")),
        "a stand-in was taken for the relay"
    );
}

/// A stand-in for a relay, which a personal node dials: the test holds
/// the relay's end of the connection.
async fn stand_in_for_a_relay() -> (u16, tokio::sync::oneshot::Receiver<quinn::Connection>) {
    let identity = Arc::new(NodeIdentity::generate().unwrap());
    let endpoint = transport::create_endpoint(&identity, "127.0.0.1:0".parse().unwrap()).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let manager =
        connection::ConnectionManager::new(identity, endpoint.clone(), vec!["relay".into()], port);
    let ctx = manager.connect_context();
    let (connected, connection) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _manager = manager; // keeps the endpoint's context alive
        let mut connected = Some(connected);
        while let Some(incoming) = endpoint.accept().await {
            let Ok(outcome) = connection::inbound_accept(&ctx, incoming).await else {
                continue;
            };
            // Whatever the node opens is left unanswered.
            if let Some(connected) = connected.take() {
                let _ = connected.send(outcome.conn.clone());
            }
            let conn = outcome.conn;
            tokio::spawn(async move { while conn.accept_bi().await.is_ok() {} });
        }
    });
    (port, connection)
}

/// Open a stream on `conn` and end it, with `held` written on it.
async fn opens_holding(conn: &quinn::Connection, held: &[u8]) -> Result<(), String> {
    let opened = tokio::time::timeout(Duration::from_secs(10), conn.open_bi()).await;
    let (mut send, _recv) = opened
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    send.write_all(held).await.map_err(|e| e.to_string())?;
    let _ = send.finish();
    Ok(())
}

/// Opens `most` streams that hold nothing on `conn`, as many in a row as
/// close it, and says that the other end closed it, with its code for a
/// stream that names no protocol.
async fn is_closed_for_empty_streams(conn: &quinn::Connection, most: u32) {
    for _ in 0..most {
        if opens_holding(conn, &[]).await.is_err() {
            break;
        }
    }
    let closed = tokio::time::timeout(Duration::from_secs(30), conn.closed())
        .await
        .expect("streams that hold nothing did not close the connection");
    match closed {
        quinn::ConnectionError::ApplicationClosed(close) => assert_eq!(
            close.error_code,
            quinn::VarInt::from_u32(ERR_UNKNOWN_PROTOCOL),
            "{close:?}"
        ),
        other => panic!("closed for another reason: {other:?}"),
    }
}

/// A connection whose streams hold nothing is closed (decision 2026-10-22
/// (memory), rule 9), and costs a relay nothing after. A peer that opens
/// one fewer in a row than closes it, then a request, and then as many
/// again, is served throughout; and so is one whose streams begin with a
/// byte that the relay does not know, as a later version's may. A peer
/// that opens as many in a row as close it is closed at once, the relay
/// lets the connection go, and another peer is served as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_whose_streams_hold_nothing_is_closed_and_costs_nothing_after() {
    let relay = relay_started(None);
    let client = client_of(&relay).await.expect("the client connects");
    for _ in 0..3 {
        for _ in 1..MAX_EMPTY_STREAMS_IN_A_ROW {
            opens_holding(&client.conn, &[]).await.unwrap();
        }
        let served = client.push(Vec::new()).await;
        assert!(served.is_ok(), "after empty streams: {served:?}");
    }
    for _ in 0..2 * MAX_EMPTY_STREAMS_IN_A_ROW {
        opens_holding(&client.conn, &[0x7f]).await.unwrap();
    }
    let served = client.push(Vec::new()).await;
    assert!(served.is_ok(), "after unknown streams: {served:?}");

    is_closed_for_empty_streams(&client.conn, MAX_EMPTY_STREAMS_IN_A_ROW).await;
    let open = || {
        let text = relay.get_text("/api/v1/metrics/load");
        value_of(&text, "cordelia_connections_open")
    };
    wait_for("the relay lets the connection go", &[&relay], 60, || {
        (open() == 0).then_some(())
    });
    let other = client_of(&relay).await.expect("another client connects");
    assert!(other.push(Vec::new()).await.is_ok());
}

/// So it is on a device, of its own relay (decision 2026-10-22 (memory),
/// rule 9): a relay whose streams hold nothing is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_closes_a_relay_whose_streams_hold_nothing() {
    let (port, connection) = stand_in_for_a_relay().await;
    let mut device = node("device", "personal", Some(port));
    device.start();
    wait_for("the device reaches its relay", &[&device], 60, || {
        has_hot_peer(&device)
    });
    let conn = tokio::time::timeout(Duration::from_secs(30), connection)
        .await
        .expect("the device did not connect")
        .unwrap();
    is_closed_for_empty_streams(&conn, MAX_EMPTY_STREAMS_IN_A_ROW).await;
}

/// A relay listed by key may leave as many streams empty in a row as it
/// may have open at once, which is more than another peer (decision
/// 2026-10-22 (memory), rules 9 and 12): it is served after three times
/// what closes another, and closed at its own number.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listed_relay_may_leave_as_many_streams_empty_as_it_may_open() {
    let (relay, listed) = relay_that_lists_the_test().await;
    let (_manager, conn) = listed.connects_to(&relay).await;
    const { assert!(3 * MAX_EMPTY_STREAMS_IN_A_ROW < MAX_EMPTY_STREAMS_IN_A_ROW_LISTED) };
    for _ in 0..3 * MAX_EMPTY_STREAMS_IN_A_ROW {
        opens_holding(&conn, &[]).await.unwrap();
    }
    is_served_as_a_relay(&conn).await;
    is_closed_for_empty_streams(&conn, MAX_EMPTY_STREAMS_IN_A_ROW_LISTED).await;
}

/// A stream that names no protocol that the relay knows, or one that it
/// serves nothing on and that has no count of its own, counts as a request
/// on the streams of entries (decision 2026-10-22 (memory), rule 9): once
/// a connection has opened as many of them within a minute as it may make
/// requests, a request is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_that_names_no_protocol_counts_as_a_request() {
    let relay = relay_started(None);
    let client = client_of(&relay).await.expect("the client connects");
    assert!(client.push(Vec::new()).await.is_ok());
    let began = std::time::Instant::now();
    // The handshake's own byte: a relay reads one handshake, and that was
    // before this.
    let bytes = [0x7f, Protocol::Handshake.as_byte()];
    for n in 1..ENTRY_REQUESTS_PER_PEER_PER_MINUTE as usize {
        opens_holding(&client.conn, &[bytes[n % 2]]).await.unwrap();
    }
    assert!(
        began.elapsed() < Duration::from_secs(50),
        "the streams took {:?}: they were not all opened within one minute",
        began.elapsed()
    );
    assert!(
        client.push(Vec::new()).await.is_err(),
        "a request beyond the count was answered"
    );
}

/// A personal node answers none of the streams of entries, from its own
/// relay either: a relay's rules count and drop what a store holds as
/// the relay's own, and a device's store is its own. It stores nothing of
/// what it is sent on them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_personal_node_answers_none_of_the_streams_of_entries() {
    let (port, connection) = stand_in_for_a_relay().await;
    let mut device = node("device", "personal", Some(port));
    device.start();
    wait_for("device healthy", &[&device], 30, || healthy(&device));
    wait_for("the device reaches its relay", &[&device], 60, || {
        has_hot_peer(&device)
    });
    let conn = tokio::time::timeout(Duration::from_secs(30), connection)
        .await
        .expect("the device did not connect")
        .unwrap();

    let author = NodeIdentity::generate().unwrap();
    let entry = made_by(&author, 1, 5, "notes.md", "what the file holds").to_wire();
    let session = transport::session_value(&conn).unwrap();
    let own_key = transport::peer_key(&conn).unwrap();
    let proof = proof::make(&secret(1), &session, &own_key).unwrap();
    let requests = [
        (
            Protocol::EntryShow,
            WireMessage::EntryShow(EntryShow {
                entry: entry.clone(),
            }),
        ),
        (
            Protocol::EntryPush,
            WireMessage::EntryPush(EntryPush {
                entries: vec![entry.clone().into()],
            }),
        ),
        (
            Protocol::ChannelProve,
            WireMessage::ChannelProve(ChannelProve {
                channel: channel(1),
                proof,
            }),
        ),
        (
            Protocol::EntryPull,
            WireMessage::EntryPull(EntryPull {
                channel: channel(1),
                mark: NO_MARK,
                after: 0,
                limit: 100,
            }),
        ),
        (
            Protocol::RelayEntries,
            WireMessage::RelayChannelsAsk(RelayChannelsAsk {
                after: [0; 32],
                limit: 1000,
            }),
        ),
        (
            Protocol::RelayEntries,
            WireMessage::RelayPull(RelayPull {
                channel: channel(1),
                mark: NO_MARK,
                after: 0,
                limit: 100,
            }),
        ),
        (
            Protocol::RelayEntries,
            WireMessage::RelayPush(RelayPush {
                entries: vec![RelayEntry {
                    entry: entry.clone(),
                    held_since: 1,
                    used_at: 1,
                }],
            }),
        ),
    ];
    for (protocol, request) in requests {
        let answer = ask_on(&conn, protocol, request).await;
        assert!(
            answer.is_err(),
            "a personal node answered on a stream of {protocol:?}: {answer:?}"
        );
    }

    // Of the older kind of channel, which a personal node carries no
    // longer (decision 2026-10-04 §10, §10.1), it answers a sync with
    // nothing, as a device that holds no such channel would: the channel
    // that is asked for holds nothing. It takes no push of that kind.
    let older = "grp_550e8400-e29b-41d4-a716-446655440000";
    let asked = asks_a_sync_of_the_older_kind(&conn, older).await;
    assert!(
        asked
            .as_ref()
            .is_some_and(|(listed, page)| listed.is_empty()
                && page.items.is_empty()
                && !page.has_more
                && page.last_seq.is_none()),
        "a personal node served a sync of the older kind: {asked:?}"
    );
    // The push is refused at once, and for what it is: whoever sent it
    // does not wait for an answer that is not coming.
    assert!(
        refuses_at_once(&conn, Protocol::ItemPush).await,
        "a personal node took a push of the older kind, or left it to wait"
    );

    // The control: on the same connection, the device answers its relay
    // on a stream that it does serve.
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let mut stream = tokio::io::join(&mut recv, &mut send);
    cordelia_network::peer_sharing::request_peers(&mut stream, 8)
        .await
        .expect("the device answers its relay on a stream it serves");

    // And it stored nothing of what it was sent: no entry, and no
    // channel held as a relay holds one.
    let db = store_of(&device);
    let (entries, channels): (i64, i64) = db
        .query_row(
            "SELECT (SELECT COUNT(*) FROM entries), (SELECT COUNT(*) FROM relay_channels)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!((entries, channels), (0, 0));
}

/// The value of the line `name` in `text`, the text of
/// `/api/v1/metrics/load`.
fn value_of(text: &str, name: &str) -> u64 {
    text.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("no line {name} in {text}"))
        .parse()
        .unwrap()
}

/// A relay process ticks its store's checkpoint on its timer, in takes of
/// its lock of kind Checkpoint, and checkpoints at a clean stop (issue
/// #224): its connection has SQLite's automatic checkpoint off. After
/// pushes, the count of those takes goes on rising, a second at a time
/// (each tick takes the lock, and checkpoints once the log is long
/// enough), and a push is still answered; told to stop, it writes the log
/// back and truncates it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_checkpoints_its_store_on_its_timer_and_at_a_clean_stop() {
    let mut relay = relay_started(None);
    let client = client_of(&relay).await.expect("the client connects");
    let checkpoints = |relay: &Node| {
        value_of(
            &relay.get_text("/api/v1/metrics/load"),
            "cordelia_lock_hold_microseconds_count{kind=\"checkpoint\"}",
        )
    };
    for rev in 1..=20 {
        let entry = client.made(1, rev, "notes.md", "a small text");
        assert_eq!(
            client.push(vec![entry.to_wire()]).await.unwrap(),
            [PushAnswer::Stored]
        );
    }
    let first = checkpoints(&relay);
    wait_for("three checkpoints more", &[&relay], 30, || {
        (checkpoints(&relay) >= first + 3).then_some(())
    });
    let entry = client.made(1, 21, "notes.md", "after the checkpoints");
    assert_eq!(
        client.push(vec![entry.to_wire()]).await.unwrap(),
        [PushAnswer::Stored]
    );
    relay.stop();
    let log = std::fs::read_to_string(relay.log()).unwrap();
    assert!(
        log.contains("the store's log was written back and truncated"),
        "{}",
        relay.log_tail()
    );
}

// ── Who a relay keeps a place for (decision 2026-10-22 (memory), rule 13) ──

/// The first flights of `n` connections: for each, the datagrams that a
/// client of this version sends to open it, taken where they arrive.
async fn first_flights(n: usize) -> Vec<Vec<Vec<u8>>> {
    let identity = NodeIdentity::generate().unwrap();
    let here = "127.0.0.1".parse().unwrap();
    let taken = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let at = taken.local_addr().unwrap();
    let client = transport::Dialler::at(&identity, here)
        .unwrap()
        .endpoint_to(at)
        .unwrap();
    let _opening: Vec<_> = (0..n)
        .map(|_| client.connect(at, "cordelia").unwrap())
        .collect();
    // A first packet names its connection after its first byte, its
    // version and a length (RFC 9000 §17.2).
    let mut flights: std::collections::HashMap<Vec<u8>, Vec<Vec<u8>>> = Default::default();
    let mut datagram = vec![0u8; 2048];
    loop {
        let wait = Duration::from_millis(if flights.len() < n { 5_000 } else { 200 });
        let Ok(read) = tokio::time::timeout(wait, taken.recv(&mut datagram)).await else {
            break;
        };
        let packet = datagram[..read.unwrap()].to_vec();
        let named = packet[6..6 + usize::from(packet[5])].to_vec();
        flights.entry(named).or_default().push(packet);
    }
    assert_eq!(flights.len(), n, "a client did not send its first packet");
    flights.into_values().collect()
}

/// A first packet is no connection until its address has answered
/// (decision 2026-10-22 (memory), rule 13). As many first packets as one
/// address may have connections reach a relay from addresses that never
/// answer it. The relay asks each to show its address, in one packet that
/// is smaller than what it was sent, and keeps nothing of it: a client at
/// the same address then connects at once, and nobody is turned away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_packet_whose_address_never_answers_takes_no_place_at_a_relay() {
    let relay = relay_started(None);
    let mut silent = Vec::new();
    for flight in first_flights(MAX_CONNECTIONS_PER_IP).await {
        let from = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        from.connect(("127.0.0.1", relay.p2p)).await.unwrap();
        for datagram in &flight {
            from.send(datagram).await.unwrap();
        }
        silent.push(from);
    }
    // The relay has looked at each once it answers it.
    let mut answers = Vec::new();
    for from in &silent {
        let mut answer = vec![0u8; 2048];
        let read = tokio::time::timeout(Duration::from_secs(10), from.recv(&mut answer))
            .await
            .expect("the relay did not answer a first packet")
            .unwrap();
        answers.push((answer[0], read));
    }
    client_of(&relay)
        .await
        .map(|_| ())
        .expect("first packets that nobody answers for hold every place of an address");
    for (first, read) in answers {
        // A Retry, of QUIC version 1 (RFC 9000 §17.2.5).
        assert_eq!(first & 0xf0, 0xf0, "answered with another packet");
        assert!(read < 1200, "{read}");
    }
    let said = relay.get_text("/api/v1/metrics/load");
    for why in ["address", "subnet", "bound", "refused_for_a_time"] {
        let away = format!("cordelia_connections_turned_away_total{{why=\"{why}\"}}");
        assert_eq!(value_of(&said, &away), 0, "{why}");
    }
}

/// A peer of [`holds_a_handshake`], for as long as it is kept.
struct HoldsAHandshake {
    _endpoint: quinn::Endpoint,
    _conn: quinn::Connection,
    // Its end of the stream: one that is dropped says to stop.
    _stream: (quinn::SendStream, quinn::RecvStream),
}

/// A peer whose handshake `relay` waits on, dialled from the address `from`:
/// one that `asks` for a version of the protocol that the relay does not have,
/// and takes in nothing from then on, so that it never acknowledges the
/// refusal; or one that says nothing. `None` where the relay turned it away.
/// What is returned keeps it so.
async fn holds_a_handshake(relay: &Node, from: &str, asks: bool) -> Option<HoldsAHandshake> {
    use cordelia_core::protocol::{HANDSHAKE_MAGIC, PROTOCOL_VERSION};
    // Its way to the relay: a path of the test's own, which loses what the
    // relay sends once `deaf` is set.
    let deaf = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let back = Arc::new(tokio::net::UdpSocket::bind((from, 0)).await.unwrap());
    back.connect(("127.0.0.1", relay.p2p)).await.unwrap();
    let here = front.local_addr().unwrap();
    let identity = NodeIdentity::generate().unwrap();
    let endpoint = transport::Dialler::at(&identity, "127.0.0.1".parse().unwrap())
        .unwrap()
        .endpoint_to(here)
        .unwrap();
    let client = endpoint.local_addr().unwrap();
    {
        let (front, back) = (front.clone(), back.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            while let Ok((n, _)) = front.recv_from(&mut buf).await {
                let _ = back.send(&buf[..n]).await;
            }
        });
    }
    {
        let deaf = deaf.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            while let Ok(n) = back.recv(&mut buf).await {
                if !deaf.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = front.send_to(&buf[..n], client).await;
                }
            }
        });
    }
    let conn = endpoint.connect(here, "cordelia").unwrap().await.ok()?;
    let (mut send, recv) = conn.open_bi().await.ok()?;
    deaf.store(true, std::sync::atomic::Ordering::SeqCst);
    if asks {
        let later = PROTOCOL_VERSION + 1;
        let propose = WireMessage::HandshakePropose(HandshakePropose {
            magic: HANDSHAKE_MAGIC,
            version_min: later,
            version_max: later,
            node_id: identity.public_key().to_vec(),
            timestamp: chrono::Utc::now().timestamp() as u64,
            channel_digest: vec![0; 32],
            channel_count: 0,
            roles: vec![],
            p2p_port: 0,
        });
        codec::write_protocol_byte(&mut send, Protocol::Handshake)
            .await
            .unwrap();
        codec::write_frame(&mut send, &propose).await.unwrap();
    }
    Some(HoldsAHandshake {
        _endpoint: endpoint,
        _conn: conn,
        _stream: (send, recv),
    })
}

/// A peer that is refused at the handshake, and never acknowledges it, gains
/// nothing over one that never speaks (decision 2026-12-24 (no clean break),
/// rule 8): the relay waits for the refusal to arrive within the handshake's
/// own time, and the connection counts all that while as one that is still
/// arriving. One address dials forty times. The relay lets in as many as an
/// address may have, and turns the rest away. A device at another address
/// connects at once meanwhile. After the handshake's time the relay has let go
/// of each, and a device at the first address connects. All of it is the same
/// for forty peers that say nothing.
///
/// Not on a Mac: its loopback has 127.0.0.1 alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(target_os = "macos", ignore = "its loopback has one address")]
async fn a_refused_handshake_holds_a_place_no_longer_than_one_that_never_speaks() {
    use cordelia_core::protocol::HANDSHAKE_TIMEOUT_SECS;
    // Another subnet than the honest device's, as a subnet has a share too.
    const STRANGER: &str = "127.0.1.2";
    let away = "cordelia_connections_turned_away_total{why=\"address\"}";
    for asks in [true, false] {
        let relay = relay_started(None);
        let began = std::time::Instant::now();
        let mut held = Vec::new();
        for _ in 0..40 {
            held.extend(holds_a_handshake(&relay, STRANGER, asks).await);
        }
        assert_eq!(held.len(), MAX_CONNECTIONS_PER_IP, "asks: {asks}");
        let honest = std::time::Instant::now();
        let device = client_of(&relay).await.expect("a device was turned away");
        assert!(honest.elapsed() < Duration::from_secs(2), "asks: {asks}");
        let at_the_first = client_from(STRANGER, &relay).await;
        assert!(at_the_first.is_err(), "its share was not counted: {asks}");
        assert!(
            began.elapsed() < Duration::from_secs(HANDSHAKE_TIMEOUT_SECS),
            "too slow a machine to judge by: {:?}",
            began.elapsed()
        );
        let said = relay.get_text("/api/v1/metrics/load");
        // At least one for each dial over the share: a dial's first flight is two
        // packets, and one that comes apart from the other is counted as well.
        let turned_away = value_of(&said, away);
        let over = 40 + 1 - MAX_CONNECTIONS_PER_IP as u64;
        assert!(turned_away >= over, "{turned_away}, asks: {asks}");

        // Each goes at the end of the handshake's time.
        while client_from(STRANGER, &relay).await.is_err() {
            assert!(
                began.elapsed() < Duration::from_secs(2 * HANDSHAKE_TIMEOUT_SECS),
                "still held: {asks}"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(device.conn.close_reason().is_none());
    }
}

/// The test itself, as a relay that another lists by key and address.
struct Listed {
    identity: Arc<NodeIdentity>,
    endpoint: quinn::Endpoint,
    port: u16,
}

/// A relay, started, that lists the test by key and address.
async fn relay_that_lists_the_test() -> (Node, Listed) {
    let identity = Arc::new(NodeIdentity::generate().unwrap());
    let endpoint = transport::create_endpoint(&identity, "127.0.0.1:0".parse().unwrap()).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let key = cordelia_crypto::bech32::encode_public_key(&identity.public_key()).unwrap();
    let mut relay = node_with_relays(
        "relay",
        "relay",
        &[(format!("127.0.0.1:{port}"), Some(key))],
    );
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let listed = Listed {
        identity,
        endpoint,
        port,
    };
    (relay, listed)
}

impl Listed {
    /// Connect to `relay`, from the port that it lists. The connection
    /// lasts as long as the manager is kept.
    async fn connects_to(self, relay: &Node) -> (connection::ConnectionManager, quinn::Connection) {
        let roles = vec!["relay".to_string()];
        let mut manager =
            connection::ConnectionManager::new(self.identity, self.endpoint, roles, self.port);
        let at = format!("127.0.0.1:{}", relay.p2p).parse().unwrap();
        let relay_id = manager
            .connect_to(at)
            .await
            .expect("the listed relay was turned away");
        let conn = manager.get_connection(&relay_id).unwrap().clone();
        (manager, conn)
    }
}

/// The relay at the other end of `conn` serves it as one that it lists.
async fn is_served_as_a_relay(conn: &quinn::Connection) {
    let asked = WireMessage::RelayChannelsAsk(RelayChannelsAsk {
        after: [0; 32],
        limit: 1,
    });
    let answer = ask_on(conn, Protocol::RelayEntries, asked).await;
    assert!(
        matches!(answer, Ok(WireMessage::RelayChannelsHeld(_))),
        "{answer:?}"
    );
}

/// A relay listed by key is not turned away for how many connections are
/// open (decision 2026-10-22 (memory), rule 13): the link between relays
/// carries removals. A relay lists another by key and address, and holds
/// as many connections as that address may have. One more from the address
/// is turned away. The listed relay, from its own port and with its key,
/// connects, and is served as the relay it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_listed_by_key_connects_where_its_address_has_its_share() {
    let (relay, listed) = relay_that_lists_the_test().await;
    let mut clients = Vec::new();
    for _ in 0..MAX_CONNECTIONS_PER_IP {
        clients.push(client_of(&relay).await.expect("a client connects"));
    }
    assert!(
        client_of(&relay).await.is_err(),
        "the address had more than its share"
    );

    let (_manager, conn) = listed.connects_to(&relay).await;
    is_served_as_a_relay(&conn).await;
    for client in &clients {
        assert!(client.conn.close_reason().is_none());
    }
}

/// A relay's log holds nothing that a peer wrote (decision 2026-10-22
/// (memory), rule 15): a peer says a role of its own words in its
/// handshake, and closes with a reason of its own; and another closes so
/// before it opens a stream. The relay logs each, at every level, and none
/// of the words. A handshake longer than its bound is refused, and another
/// client connects as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relays_log_holds_nothing_that_a_peer_wrote() {
    const WORDS: &str = "words-of-a-peer";
    let relay = relay_started(None);
    let at: std::net::SocketAddr = format!("127.0.0.1:{}", relay.p2p).parse().unwrap();
    let saying = |role: String| {
        let identity = Arc::new(NodeIdentity::generate().unwrap());
        let endpoint =
            transport::create_endpoint(&identity, "127.0.0.1:0".parse().unwrap()).unwrap();
        connection::ConnectionManager::new(identity, endpoint, vec![role, "relay".into()], 9474)
    };

    let mut peer = saying(format!("{WORDS}\nERROR"));
    let relay_id = peer.connect_to(at).await.expect("the peer connects");
    let conn = peer.get_connection(&relay_id).unwrap().clone();
    let key = peer.connect_context().public_key;
    let shown = cordelia_crypto::bech32::encode_public_key(&key).unwrap();
    let peer_id = format!("peer={} ", &shown["cordelia_pk1".len()..][..8]);
    let key = hex::encode(key);
    conn.close(9u32.into(), WORDS.as_bytes());
    let log = || without_colour(&std::fs::read_to_string(relay.log()).unwrap());
    wait_for(
        "the relay says the connection closed",
        &[&relay],
        30,
        || {
            log()
                .lines()
                .any(|line| line.contains("peer connection closed") && line.contains(&peer_id))
                .then_some(())
        },
    );
    assert!(log().contains("roles=[\"relay\"]"), "{}", log());

    // A close before any stream.
    let early = NodeIdentity::generate().unwrap();
    let early = transport::create_endpoint(&early, "127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = early.connect(at, "cordelia").unwrap().await.unwrap();
    conn.close(9u32.into(), WORDS.as_bytes());
    wait_for("the relay says the accept failed", &[&relay], 30, || {
        let failed = |line: &str| line.contains("inbound accept failed") && line.contains("code 9");
        log().lines().any(failed).then_some(())
    });

    // A role that takes the handshake over its bound.
    let mut long = saying(WORDS.repeat(100));
    assert!(long.connect_to(at).await.is_err());
    client_of(&relay).await.expect("another client connects");
    assert!(!log().contains(WORDS), "{}", log());
    // Nor a peer's whole key, but at debug (operations.md §6.4).
    let with_key: Vec<String> = log()
        .lines()
        .filter(|line| line.contains(&key))
        .map(String::from)
        .collect();
    assert!(!with_key.is_empty());
    assert!(
        with_key.iter().all(|line| line.contains("DEBUG")),
        "{with_key:?}"
    );
}
