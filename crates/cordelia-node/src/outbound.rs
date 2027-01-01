//! The one way out: the only place where the node writes, to a peer, a
//! request or an answer that carries entry content.
//!
//! - A device asks its relays through [`open`] and [`exchange`], apart:
//!   its leave is asked before the stream is opened and again once it is
//!   open, before anything is written on it (`device_entries::leave`).
//! - A relay asks the relays that the operator lists through [`ask`], and
//!   answers what a peer asks of it through [`answer`]
//!   (`relay_entries`).
//!
//! A rule of what leaves the node sits here. A test holds it: outside
//! this module and the `p2p` module, no file of the node opens a stream
//! or writes a frame. `p2p`'s peer-share request, and its answers to a
//! peer-share request and to the older kind's ItemSync, carry no entry
//! content.
//!
//! Every step has the codec's one timeout, STREAM_TIMEOUT_SECS.

use std::borrow::Borrow;

use cordelia_core::protocol::FRAME_LENGTH_BYTES;
use cordelia_network::codec::{self, CodecError, GiveUp};
use cordelia_network::messages::{Protocol, WireMessage};
use tokio::io::AsyncWrite;

/// Open a new stream on `conn`, within the codec's one timeout. The peer
/// says how many streams a connection may have open at once, so it can
/// hold this back for as long as that timeout.
pub async fn open(
    conn: &quinn::Connection,
) -> Result<(quinn::SendStream, quinn::RecvStream), String> {
    match tokio::time::timeout(codec::STREAM_TIMEOUT, conn.open_bi()).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(e)) => Err(format!(
            "open_bi failed: {}",
            cordelia_network::connection::what_ended(&e)
        )),
        Err(_) => Err("open_bi timed out".into()),
    }
}

/// Ask one thing on a stream that is open, of `protocol`, and read its
/// answer, with `sent` called once the request is written, with the bytes
/// of its frame (decision 2026-10-22 §1.2). The stream is finished
/// whatever came of it.
///
/// It writes what `codec::send_request` writes: the protocol byte, then
/// the request's frame (its length, four bytes big-endian, and its CBOR),
/// and a frame over MAX_MESSAGE_BYTES ends it after the protocol byte. It
/// encodes the request before the protocol byte where `send_request`
/// encodes it after; encoding a message cannot fail (each is a struct,
/// written into memory), so the bytes on the wire are the same.
pub async fn exchange(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    protocol: Protocol,
    request: &WireMessage,
    sent: impl FnOnce(usize),
) -> Result<WireMessage, CodecError> {
    let mut stream = tokio::io::join(&mut *recv, &mut *send);
    let answer = async {
        let frame = codec::encode_message(request)?;
        codec::write_protocol_byte(&mut stream, protocol).await?;
        codec::write_raw_frame(&mut stream, &frame).await?;
        sent(FRAME_LENGTH_BYTES + frame.len());
        codec::read_frame(&mut stream, protocol).await
    }
    .await;
    let _ = send.finish();
    answer
}

/// Ask `conn` one thing on a new stream of `protocol`, and read its
/// answer: [`open`], then [`exchange`], with nothing asked between them.
pub async fn ask(
    conn: &quinn::Connection,
    protocol: Protocol,
    request: &WireMessage,
) -> Result<WireMessage, String> {
    let (mut send, mut recv) = open(conn).await?;
    exchange(&mut send, &mut recv, protocol, request, |_| {})
        .await
        .map_err(|e| e.to_string())
}

/// Write `answer` on a stream that a peer opened, as its frame: the peer
/// wrote the protocol byte. The message (or the box it is in) is encoded
/// and dropped before the write, which a peer that does not read can make
/// wait up to STREAM_TIMEOUT_SECS: what is held through it is the answer
/// as it is written (parameter-rationale.md §1). Returns the bytes of the
/// frame's CBOR, once they are written.
pub async fn answer<W>(send: &mut W, answer: impl Borrow<WireMessage>) -> Result<usize, CodecError>
where
    W: AsyncWrite + Unpin + GiveUp,
{
    let written = codec::encode_message(answer.borrow());
    drop(answer);
    let written = written?;
    codec::write_raw_frame(send, &written).await?;
    Ok(written.len())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    /// A stream that cannot be opened, because the peer closed the
    /// connection, says so and says nothing that the peer wrote (decision
    /// 2026-10-22 (memory), rule 15).
    #[tokio::test]
    async fn a_stream_that_is_not_opened_repeats_no_words_of_the_peer() {
        use cordelia_network::transport::create_endpoint;
        let end = || {
            let identity = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
            create_endpoint(&identity, "127.0.0.1:0".parse().unwrap()).unwrap()
        };
        let (here, peer) = (end(), end());
        let at = peer.local_addr().unwrap();
        let closes = tokio::spawn(async move {
            let conn = peer.accept().await.unwrap().await.unwrap();
            conn.close(3u32.into(), b"words-of-a-peer");
            peer.wait_idle().await;
        });
        let conn = here.connect(at, "cordelia").unwrap().await.unwrap();
        conn.closed().await;
        let error = super::open(&conn).await.err().unwrap();
        assert!(error.contains("closed by peer: code 3"), "{error}");
        assert!(!error.contains("words"), "{error}");
        closes.await.unwrap();
    }

    /// What opens a stream to a peer, or writes a frame on one: the
    /// codec's writes and quinn's open. A call of any of them outside this
    /// module and `p2p` is a way out that the rule does not see.
    const WAYS_OUT: &[&str] = &[
        "open_bi(",
        "write_raw_frame(",
        "send_request(",
        "write_frame(",
        "write_protocol_byte(",
    ];

    /// The files of the node, under `src`, that may call them: this one,
    /// and the `p2p` module, whose peer-share request and answers to a
    /// peer-share request and to the older kind's ItemSync carry no entry
    /// content (`p2p.rs`, and `p2p/` should it be split).
    fn may_call(file: &str) -> bool {
        file == "outbound.rs" || file == "p2p.rs" || file.starts_with("p2p/")
    }

    /// Every `.rs` file under `dir`, by its path.
    fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }

    /// Whether `line` calls `way`: the name, not the end of a longer one.
    fn calls(line: &str, way: &str) -> bool {
        line.match_indices(way).any(|(at, _)| {
            !line[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
    }

    /// The lines of `source` that call one of WAYS_OUT, with their numbers
    /// ([`lines_calling`]).
    fn ways_out(source: &str) -> Vec<(usize, String)> {
        lines_calling(source, WAYS_OUT)
    }

    /// The lines of `source` that call one of `ways`, with their
    /// numbers. A comment line is not read, nor a module compiled for
    /// tests alone: `#[cfg(test)]` at a line's start, then `mod` and its
    /// name, to the `}` that closes it at a line's start (as rustfmt
    /// writes it). A test there plays a peer, and writes as one.
    fn lines_calling(source: &str, ways: &[&str]) -> Vec<(usize, String)> {
        let mut found = Vec::new();
        let mut cfg_test = false;
        let mut in_tests = false;
        for (n, line) in source.lines().enumerate() {
            if in_tests {
                in_tests = line != "}";
                continue;
            }
            if line == "#[cfg(test)]" {
                cfg_test = true;
                continue;
            }
            if cfg_test && line.starts_with("#[") {
                continue;
            }
            if cfg_test
                && (line.starts_with("mod ") || line.starts_with("pub mod "))
                && line.ends_with('{')
            {
                cfg_test = false;
                in_tests = true;
                continue;
            }
            cfg_test = false;
            if line.trim_start().starts_with("//") {
                continue;
            }
            if ways.iter().any(|way| calls(line, way)) {
                found.push((n + 1, line.trim().to_string()));
            }
        }
        found
    }

    /// **Entry content leaves a node by this module alone**: outside it,
    /// and the `p2p` module, no file of the node opens a stream to a peer
    /// or writes a frame on one. A rule of what leaves the node, put here,
    /// holds for every request and answer that carries entry content.
    #[test]
    fn entry_content_leaves_a_node_by_this_module_alone() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        sources(&src, &mut files);
        files.sort();
        let mut read = Vec::new();
        let mut stray = Vec::new();
        for file in &files {
            let named = file
                .strip_prefix(&src)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let source = std::fs::read_to_string(file).unwrap();
            if may_call(&named) {
                continue;
            }
            for (n, line) in ways_out(&source) {
                stray.push(format!("{named}:{n}: {line}"));
            }
            read.push(named);
        }
        // The files that asked by a way of their own before are read.
        for file in ["relay_entries.rs", "device_entries/leave.rs", "main.rs"] {
            assert!(read.iter().any(|named| named == file), "{read:?}");
        }
        assert!(
            stray.is_empty(),
            "a stream opened, or a frame written, outside outbound.rs and \
             p2p: entry content leaves a node by outbound.rs alone\n{}",
            stray.join("\n")
        );
    }

    /// **The address of a connection is the one kept when it was made**
    /// (decision 2026-12-31, rule 7). quinn's `remote_address()` is read
    /// where a connection arrives, and where one that moved is closed, and
    /// nowhere else in any crate: on a socket for IPv4 and IPv6 it gives an
    /// IPv4 address written into IPv6, and a check that compares that with a
    /// relay's address finds no relay.
    #[test]
    fn the_address_of_a_connection_is_read_where_it_was_kept() {
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut files = Vec::new();
        for entry in std::fs::read_dir(crates).unwrap() {
            let src = entry.unwrap().path().join("src");
            if src.is_dir() {
                sources(&src, &mut files);
            }
        }
        files.sort();
        // The function that holds a line: the last one begun above it.
        let within = |source: &str, line: usize| -> String {
            let above: Vec<&str> = source.lines().take(line).collect();
            let head = above.iter().rev().find(|line| calls(line, "fn "));
            let name = head.and_then(|head| head.split("fn ").nth(1));
            let name = name.and_then(|name| name.split(['(', '<']).next());
            name.unwrap_or_default().to_string()
        };
        let mut read = Vec::new();
        for file in &files {
            let source = std::fs::read_to_string(file).unwrap();
            let named = file.strip_prefix(crates).unwrap().display().to_string();
            // By its name alone: it can be handed on as a function, with no
            // bracket. `remote_address_validated` is another.
            for (n, line) in lines_calling(&source, &["remote_address"]) {
                let line = line.replace("remote_address_validated", "");
                if !line.contains("remote_address") {
                    continue;
                }
                let arrives = line.contains("incoming.remote_address()");
                read.push((named.clone(), within(&source, n), arrives));
            }
        }
        let stray: Vec<_> = read
            .iter()
            .filter(|(_, function, arrives)| !arrives && function != "close_moved")
            .collect();
        assert!(
            stray.is_empty(),
            "read ConnectionManager::made_at: {stray:?}"
        );
        // The scan saw both.
        let network = "cordelia-network/src/connection.rs";
        assert!(
            read.contains(&(network.into(), "close_moved".into(), false)),
            "{read:?}"
        );
        assert!(read.iter().any(|(_, _, arrives)| *arrives), "{read:?}");
    }

    /// The scan sees a call, of a method or of a path, outside a test
    /// module, and only there: what it passes is not passed for want of
    /// looking. This file's own calls are seen.
    #[test]
    fn the_scan_sees_a_stray_call() {
        let source = [
            "fn open(conn: &quinn::Connection) {",
            "    // conn.open_bi() in a comment",
            "    let _ = conn.open_bi();",
            "    let _ = codec::write_raw_frame(&mut send, &frame);",
            "    let _ = reopen_bi(x);",
            "}",
            "",
            "#[cfg(test)]",
            "mod tests {",
            "    fn a_peer() {",
            "        let _ = codec::write_frame(&mut send, &message);",
            "    }",
            "}",
            "",
            "fn after() {",
            "    let _ = codec::send_request(&mut stream, protocol, &request);",
            "}",
        ]
        .join("\n");
        let lines: Vec<usize> = ways_out(&source).into_iter().map(|(n, _)| n).collect();
        assert_eq!(lines, [3, 4, 16]);
        let own = ways_out(include_str!("outbound.rs"));
        for way in ["open_bi(", "write_raw_frame(", "write_protocol_byte("] {
            assert!(own.iter().any(|(_, line)| calls(line, way)), "{own:?}");
        }
    }
}
