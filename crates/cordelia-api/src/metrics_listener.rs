//! The metrics listener (#105): a node's counts at `GET /metrics`, apart
//! from the API, with no token. It is off unless the operator gives it an
//! address (`[metrics] listen`).
//!
//! It is a small server of its own, and not actix, so that each of its
//! bounds is one rule that holds whatever a client does:
//!
//! - **One thread of its own,** apart from the node's runtime. A scrape
//!   is answered while the node is busy, and scrapes take no more of the
//!   machine than the one thread.
//! - **At most METRICS_MAX_CONNECTIONS at once.** A connection is accepted
//!   only where there is room. The rest wait in the system's queue, first
//!   come first served. So whoever reaches the address can keep a scrape
//!   out for as long as they go on opening connections. The bounds keep
//!   the node's sockets and this thread, not the answers to others: only a
//!   firewall or a private address keeps those.
//! - **One timeout for a connection's whole life,** STREAM_TIMEOUT_SECS:
//!   its request, the answer and the close. A client that sends a byte and
//!   stops, or never reads the answer, is closed when it is up. actix's own
//!   timers cover the first request's head alone, and the first byte of a
//!   second request clears them, so four clients could hold its four
//!   places for as long as they liked.
//! - **One request a connection.** The head is read up to
//!   METRICS_REQUEST_MAX_BYTES, answered once with `Connection: close`, and
//!   the connection is closed.
//!
//! What it serves is [`crate::handlers::scrape_text`]: it reads counts in
//! memory, and takes no lock of the database.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cordelia_core::protocol::{
    METRICS_ACCEPT_RETRY_MS, METRICS_MAX_CONNECTIONS, METRICS_REQUEST_MAX_BYTES,
    STREAM_TIMEOUT_SECS,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

/// What the listener answers a request for the counts with.
type Counts = Arc<dyn Fn() -> String + Send + Sync>;

/// The metrics listener, running: it stops when this is dropped, and its
/// connections are closed.
pub struct Listening {
    _stop: tokio::sync::oneshot::Sender<()>,
}

/// Start the metrics listener on `listener`, on a thread of its own, to
/// serve `counts`. Each connection has STREAM_TIMEOUT_SECS, its whole
/// life, and at most METRICS_MAX_CONNECTIONS are held at once.
pub fn start(
    listener: std::net::TcpListener,
    counts: impl Fn() -> String + Send + Sync + 'static,
) -> std::io::Result<Listening> {
    let each = Duration::from_secs(STREAM_TIMEOUT_SECS);
    start_with(listener, Arc::new(counts), each)
}

/// [`start`], with each connection's time `each`: STREAM_TIMEOUT_SECS but
/// in the tests of this.
///
/// The listener's runtime is made, and the listener given to it, on the
/// new thread. A runtime dropped on the caller's thread, where that is in
/// a runtime of its own, would panic. What the new thread could not do is
/// given back here. The thread says at once, or ends: it does nothing
/// first that waits.
fn start_with(
    listener: std::net::TcpListener,
    counts: Counts,
    each: Duration,
) -> std::io::Result<Listening> {
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (ready, is_ready) = std::sync::mpsc::sync_channel::<std::io::Result<()>>(1);
    std::thread::Builder::new()
        .name("metrics".into())
        .spawn(move || {
            let made = (|| -> std::io::Result<_> {
                listener.set_nonblocking(true)?;
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let listener = {
                    let _in = runtime.enter();
                    TcpListener::from_std(listener)?
                };
                Ok((runtime, listener))
            })();
            let (runtime, listener) = match made {
                Ok(made) => made,
                Err(e) => {
                    let _ = ready.send(Err(e));
                    return;
                }
            };
            let _ = ready.send(Ok(()));
            // Told to stop, or its handle dropped: the runtime is dropped
            // with each connection's task, and each connection is closed.
            runtime.block_on(async move {
                tokio::select! {
                    () = serve(listener, counts, each) => {}
                    _ = stopped => {}
                }
            });
        })?;
    is_ready.recv().unwrap_or_else(|_| {
        Err(std::io::Error::other(
            "the thread of the metrics listener did not start",
        ))
    })?;
    Ok(Listening { _stop: stop })
}

/// Whether an address that the listener binds can be reached from beyond
/// this machine: the node warns of it when it starts (#105).
pub fn beyond_this_machine(addr: &SocketAddr) -> bool {
    !addr.ip().to_canonical().is_loopback()
}

/// Serve `counts` on `listener` until the task is dropped: at most
/// METRICS_MAX_CONNECTIONS at once, each for `each` at most.
async fn serve(listener: TcpListener, counts: Counts, each: Duration) {
    let room = Arc::new(Semaphore::new(METRICS_MAX_CONNECTIONS));
    loop {
        // A connection is accepted only where there is room for it.
        let Ok(place) = room.clone().acquire_owned().await else {
            return;
        };
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                tracing::debug!(error = %e, "the metrics listener could not accept a connection");
                // Out of file handles, every try fails at once. A failure
                // of one connection, as one reset before it was accepted,
                // is no reason to wait for the next.
                if out_of_room(&e) {
                    tokio::time::sleep(Duration::from_millis(METRICS_ACCEPT_RETRY_MS)).await;
                }
                continue;
            }
        };
        let counts = counts.clone();
        tokio::spawn(async move {
            // The place is given back when the connection ends, in time
            // or not.
            let _place = place;
            let _ = tokio::time::timeout(each, answer(stream, &counts)).await;
        });
    }
}

/// Whether an accept failed for want of the system's room, and the next
/// try would fail at once too: no file handle for the process (EMFILE) or
/// the system (ENFILE), or no memory for a socket (ENOBUFS, ENOMEM).
fn out_of_room(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(
            e.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
        )
    }
    #[cfg(not(unix))]
    {
        let _ = e;
        false
    }
}

/// Read one request's head from `stream`, answer it once, and close.
async fn answer(mut stream: TcpStream, counts: &Counts) -> std::io::Result<()> {
    let mut head = [0u8; METRICS_REQUEST_MAX_BYTES];
    let mut read = 0;
    let ended = loop {
        if read == head.len() {
            break false;
        }
        let n = stream.read(&mut head[read..]).await?;
        if n == 0 {
            // Closed before its head ended: nothing to answer.
            return Ok(());
        }
        read += n;
        if head[..read].windows(4).any(|end| end == b"\r\n\r\n") {
            break true;
        }
    };
    let (status, body) = match ended {
        false => ("431 Request Header Fields Too Large", String::new()),
        true if asks_for_the_counts(&head[..read]) => ("200 OK", counts()),
        true => ("404 Not Found", String::new()),
    };
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    // The head and the counts go as they are ready, with no wait for an
    // acknowledgement between them.
    stream.set_nodelay(true)?;
    stream.write_all(reply.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.shutdown().await
}

/// Whether a request's head asks for the counts: `GET /metrics`, with a
/// query or without, over HTTP/1. Anything else is not found.
fn asks_for_the_counts(head: &[u8]) -> bool {
    let line = head.split(|b| *b == b'\r').next().unwrap_or_default();
    let mut parts = line.split(|b| *b == b' ');
    let (method, target, version) = (parts.next(), parts.next(), parts.next());
    method == Some(b"GET".as_slice())
        && target.is_some_and(|t| t == b"/metrics" || t.starts_with(b"/metrics?"))
        && version.is_some_and(|v| v.starts_with(b"HTTP/1."))
        && parts.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    /// A listener on this machine, serving `counts` with `each` for each
    /// connection, and its address.
    async fn listening(counts: Counts, each: Duration) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, counts, each));
        addr
    }

    fn counts_of(text: &'static str) -> Counts {
        Arc::new(move || text.to_string())
    }

    /// What the listener answers `request` with, read to its close. A
    /// listener that does not answer within 10 s fails the test.
    async fn asked(addr: SocketAddr, request: &[u8]) -> String {
        let asking = async {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(request).await.unwrap();
            let mut answer = Vec::new();
            stream.read_to_end(&mut answer).await.unwrap();
            String::from_utf8(answer).unwrap()
        };
        tokio::time::timeout(Duration::from_secs(10), asking)
            .await
            .expect("no answer in 10 s")
    }

    const SCRAPE: &[u8] = b"GET /metrics HTTP/1.1\r\nHost: x\r\nAccept: text/plain\r\n\r\n";

    /// `GET /metrics` is answered once with the counts, their length and
    /// `Connection: close`, and the connection is closed. A query is taken.
    /// Any other method or path is not found, and a head over its bound is
    /// refused.
    #[tokio::test]
    async fn a_scrape_is_answered_once_and_closed_and_nothing_else_is_served() {
        let addr = listening(counts_of("cordelia_up 1\n"), Duration::from_secs(5)).await;
        for request in [SCRAPE, b"GET /metrics?x=1 HTTP/1.0\r\n\r\n".as_slice()] {
            let said = asked(addr, request).await;
            assert!(said.starts_with("HTTP/1.1 200 OK\r\n"), "{said}");
            assert!(said.contains("\r\nContent-Length: 14\r\n"), "{said}");
            assert!(said.contains("\r\nConnection: close\r\n"), "{said}");
            assert!(said.ends_with("\r\n\r\ncordelia_up 1\n"), "{said}");
        }
        for request in [
            b"GET / HTTP/1.1\r\n\r\n".as_slice(),
            b"GET /api/v1/status HTTP/1.1\r\n\r\n",
            b"POST /metrics HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
            b"GET /metricsx HTTP/1.1\r\n\r\n",
            b"GET /metrics\r\n\r\n",
            b"GET /metrics HTTP/1.1 more\r\n\r\n",
        ] {
            let said = asked(addr, request).await;
            assert!(said.starts_with("HTTP/1.1 404 Not Found\r\n"), "{said}");
            assert!(!said.contains("cordelia_up"), "{said}");
        }
        // Exactly the bound, with no end: nothing is left unread, so the
        // close sends no reset before the answer is read.
        let mut over = b"GET /metrics HTTP/1.1\r\nX: ".to_vec();
        over.resize(METRICS_REQUEST_MAX_BYTES, b'a');
        let said = asked(addr, &over).await;
        assert!(said.starts_with("HTTP/1.1 431 "), "{said}");
    }

    /// At most METRICS_MAX_CONNECTIONS are held at once, and each for its
    /// time alone, whatever its client does. Three that send one byte and
    /// stop leave room: a scrape is answered at once. A fourth fills the
    /// room: the next scrape waits in the queue until the time of the
    /// first is up, and is answered then.
    #[tokio::test]
    async fn four_connections_that_stop_hold_the_listener_for_their_time_and_no_longer() {
        let each = Duration::from_secs(2);
        let addr = listening(counts_of("cordelia_up 1\n"), each).await;
        let mut held = Vec::new();
        for _ in 1..METRICS_MAX_CONNECTIONS {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(b"G").await.unwrap();
            held.push(stream);
        }
        let asked_at = Instant::now();
        assert!(asked(addr, SCRAPE).await.contains("cordelia_up 1"));
        assert!(asked_at.elapsed() < each / 2, "{:?}", asked_at.elapsed());

        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(b"G").await.unwrap();
        held.push(stream);
        let full_at = Instant::now();
        assert!(asked(addr, SCRAPE).await.contains("cordelia_up 1"));
        let waited = full_at.elapsed();
        assert!(
            waited >= each / 2,
            "answered while the room was full: {waited:?}"
        );
        assert!(waited < each * 2, "{waited:?}");
        // The ones that stopped were closed: each reads its end.
        for mut stream in held {
            let mut rest = Vec::new();
            let read = tokio::time::timeout(each * 2, stream.read_to_end(&mut rest)).await;
            assert!(matches!(read, Ok(Ok(0))), "{read:?}");
        }
    }

    /// A client that asks and never reads an answer larger than the
    /// system's buffers is closed when its time is up, and its place is
    /// given back: the next scrape is answered.
    #[tokio::test]
    async fn a_client_that_never_reads_its_answer_is_closed_when_its_time_is_up() {
        let each = Duration::from_secs(2);
        // Larger than the most the system buffers for one connection: its
        // send buffer, and a small receive buffer at the client.
        let large: Counts = Arc::new(|| "x".repeat(16 * 1024 * 1024));
        let addr = listening(large, each).await;
        let mut idle = Vec::new();
        for _ in 0..METRICS_MAX_CONNECTIONS {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.set_recv_buffer_size(4096).unwrap();
            let mut stream = socket.connect(addr).await.unwrap();
            stream.write_all(SCRAPE).await.unwrap();
            idle.push(stream);
        }
        let full_at = Instant::now();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(SCRAPE).await.unwrap();
        let mut head = [0u8; 15];
        tokio::time::timeout(each * 3, stream.read_exact(&mut head))
            .await
            .expect("no answer once the time of the others was up")
            .unwrap();
        assert_eq!(&head, b"HTTP/1.1 200 OK");
        assert!(full_at.elapsed() >= each / 2, "{:?}", full_at.elapsed());
        drop(idle);
    }

    /// Started, the listener answers on a thread of its own. Its handle
    /// dropped, it stops: the address takes no connection.
    #[test]
    fn the_listener_stops_when_its_handle_is_dropped() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let listening = start_with(
            listener,
            counts_of("cordelia_up 1\n"),
            Duration::from_secs(5),
        )
        .unwrap();
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream.write_all(SCRAPE).unwrap();
        let mut said = String::new();
        stream.read_to_string(&mut said).unwrap();
        assert!(said.ends_with("cordelia_up 1\n"), "{said}");
        drop(listening);
        let deadline = Instant::now() + Duration::from_secs(5);
        while std::net::TcpStream::connect(addr).is_ok() {
            assert!(Instant::now() < deadline, "still listening");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A listener that cannot be given to the runtime is refused, with the
    /// reason, and nothing panics where the caller is in a runtime of its
    /// own, as the node is. A plain file stands in for the socket: epoll
    /// takes no file.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_listener_that_cannot_start_is_refused_in_a_runtime_without_a_panic() {
        let file = tempfile::tempfile().unwrap();
        let listener = std::net::TcpListener::from(std::os::fd::OwnedFd::from(file));
        let refused = start_with(listener, counts_of("x\n"), Duration::from_secs(5));
        assert!(refused.is_err());
    }

    /// The listener waits before it tries again only where the system is
    /// out of room. A failure of one connection is not waited for.
    #[cfg(unix)]
    #[test]
    fn only_the_want_of_room_is_waited_for() {
        for out in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert!(
                out_of_room(&std::io::Error::from_raw_os_error(out)),
                "{out}"
            );
        }
        for one in [
            libc::ECONNABORTED,
            libc::ECONNRESET,
            libc::EPROTO,
            libc::EPERM,
        ] {
            assert!(
                !out_of_room(&std::io::Error::from_raw_os_error(one)),
                "{one}"
            );
        }
        assert!(!out_of_room(&std::io::Error::other("x")));
    }

    /// Only a loopback address is said to be on this machine alone.
    #[test]
    fn an_address_beyond_loopback_is_told_apart() {
        for here in [
            "127.0.0.1:9475",
            "127.0.0.2:9475",
            "[::1]:9475",
            "[::ffff:127.0.0.1]:9475",
        ] {
            assert!(!beyond_this_machine(&here.parse().unwrap()), "{here}");
        }
        for beyond in [
            "0.0.0.0:9475",
            "[::]:9475",
            "10.0.0.5:9475",
            "[fd00::1]:9475",
        ] {
            assert!(beyond_this_machine(&beyond.parse().unwrap()), "{beyond}");
        }
    }
}
