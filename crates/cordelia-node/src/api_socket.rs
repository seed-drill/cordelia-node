//! The socket of the local API, from both ends (decision 2026-12-23
//! (socket)): the node makes it in its data directory and answers its own
//! user alone, and a command asks there alone, once it knows that the
//! socket is its own user's.
//!
//! The system says whose process is at the other end of a Unix socket
//! ([`user_of`]), so neither end sends or takes a secret to be known by.
//! There is no other way in: no port, no token, and nothing to fall back
//! to (rules 1 and 3).
//!
//! What is asked and answered is HTTP, as actix serves it: [`ask`] writes
//! one request on a connection of its own, and reads its answer.

use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use actix_web::body::MessageBody;
use actix_web::dev::{Extensions, Server, Service, ServiceRequest, ServiceResponse};
use actix_web::middleware::{Next, from_fn};
use actix_web::{App, HttpServer, web};
use cordelia_api::error::ApiError;
use cordelia_core::protocol::STREAM_TIMEOUT_SECS;
use zeroize::Zeroizing;

/// The name of the socket in a node's data directory (rule 1).
pub const API_SOCKET: &str = "api.sock";

/// Where the local API of the node on the data directory `data_dir` is.
pub fn path_of(data_dir: &Path) -> PathBuf {
    data_dir.join(API_SOCKET)
}

// ── Whose process is at the other end (rule 2) ───────────────────────

/// The user that this process acts as.
fn own_user() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The user whose process is at the other end of `stream`, as the system
/// says it: of the process that listened, asked from the end that
/// connected, and of the one that connected, asked from the other. An
/// error where the system does not say, which nobody takes for a yes.
#[cfg(target_os = "linux")]
fn user_of(stream: &impl AsFd) -> io::Result<u32> {
    use std::os::fd::AsRawFd;
    // Through libc, and not rustix: its answer holds the process as a
    // number that is never 0, and the system gives 0 for a process of
    // another PID namespace, as one in a container is.
    let mut found = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let mut len = size;
    // SAFETY: the descriptor is open for as long as `stream` is borrowed;
    // the call writes at most `len` bytes, the size of `found`, and keeps
    // neither pointer.
    let answered = unsafe {
        libc::getsockopt(
            stream.as_fd().as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut found).cast(),
            &mut len,
        )
    };
    match answered {
        0 if len == size => Ok(found.uid),
        0 => Err(io::ErrorKind::InvalidData.into()),
        _ => Err(io::Error::last_os_error()),
    }
}

#[cfg(target_os = "macos")]
fn user_of(stream: &impl AsFd) -> io::Result<u32> {
    use std::os::fd::AsRawFd;
    let (mut user, mut group) = (0, 0);
    // SAFETY: the descriptor is open for as long as `stream` is borrowed,
    // and the call writes the two numbers and keeps neither pointer.
    match unsafe { libc::getpeereid(stream.as_fd().as_raw_fd(), &mut user, &mut group) } {
        0 => Ok(user),
        _ => Err(io::Error::last_os_error()),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn user_of(_: &impl AsFd) -> io::Result<u32> {
    Err(io::ErrorKind::Unsupported.into())
}

// ── The node's end ───────────────────────────────────────────────────

/// Why a node has no socket to listen on (rule 4).
#[derive(Debug)]
pub enum NotListening {
    /// Another node answers on the one that is there.
    AnotherNode,
    /// The one that is there was made by this other user, as by a node
    /// that root started here, and no lock says that it has gone.
    AnotherUsers(u32),
    /// What is at its path is no socket. It is left as it is.
    NotASocket,
    /// The system refused, as it says: a volume that holds no sockets
    /// among the reasons.
    Refused(io::Error),
}

/// Make the socket in `data_dir` and listen on it (rule 4), open to its
/// owner alone.
///
/// A socket that an earlier run left there is removed first. That it is
/// one is known where the node holds the data directory's lock
/// (`has_the_lock`): no other node runs there. A node that could take no
/// lock connects to it, and removes it only where it is this user's own
/// and the connection is refused. Anything that is not a socket, a link
/// among it, is never removed.
pub fn listen(data_dir: &Path, has_the_lock: bool) -> Result<UnixListener, NotListening> {
    listen_as(own_user(), data_dir, has_the_lock)
}

/// [`listen`], by the user `own`.
fn listen_as(own: u32, data_dir: &Path, has_the_lock: bool) -> Result<UnixListener, NotListening> {
    let path = path_of(data_dir);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(NotListening::Refused(e)),
        Ok(found) if !found.file_type().is_socket() => return Err(NotListening::NotASocket),
        Ok(found) => {
            if !has_the_lock && found.uid() != own {
                return Err(NotListening::AnotherUsers(found.uid()));
            }
            let soon = Instant::now() + Duration::from_secs(STREAM_TIMEOUT_SECS);
            // Only a refusal says that nobody listens: a node that is slow
            // to answer is one.
            let nobody = |e: io::Error| e.kind() == io::ErrorKind::ConnectionRefused;
            if !has_the_lock && !connect(&path, Some(soon)).is_err_and(nobody) {
                return Err(NotListening::AnotherNode);
            }
            std::fs::remove_file(&path).map_err(NotListening::Refused)?;
        }
    }
    at_a_short_path(&path, |short| UnixListener::bind(short))
        .and_then(|listener| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            Ok(listener)
        })
        .map_err(NotListening::Refused)
}

/// Serve the local API on `listener`, to this process's own user and to
/// no other (rule 2), with the state and the routes that `routes` sets.
/// It is the one way that a node serves it: who asks is learned as each
/// connection is taken, and comes before every route.
///
/// Only the node handles the signals that stop it, and it tells the server
/// to stop: so one deadline covers both. A request being answered then has
/// one stream timeout to finish, and its connection is closed after it.
pub fn serve(
    listener: UnixListener,
    routes: impl Fn(&mut web::ServiceConfig) + Clone + Send + 'static,
) -> io::Result<Server> {
    serve_as_told(listener, note_the_peer, routes)
}

/// What says whose a connection is, as it is taken, and keeps it with the
/// connection: [`note_the_peer`], but in the tests of this.
type Told = fn(&dyn std::any::Any, &mut Extensions);

/// [`serve`], where `told` says whose a connection is.
fn serve_as_told(
    listener: UnixListener,
    told: Told,
    routes: impl Fn(&mut web::ServiceConfig) + Clone + Send + 'static,
) -> io::Result<Server> {
    let server = HttpServer::new(move || {
        App::new()
            // Each take of the lock by a request of the local API is of its
            // kind (decision 2026-10-22 §1.1, rule 4).
            .wrap_fn(|request, service| {
                cordelia_core::lock::take_as(cordelia_core::load::Kind::Api, service.call(request))
            })
            // The last wrapped is the first asked.
            .wrap(from_fn(own_user_only))
            .configure(routes.clone())
    });
    Ok(server
        .on_connect(told)
        .listen_uds(listener)?
        .disable_signals()
        .shutdown_timeout(STREAM_TIMEOUT_SECS)
        .run())
}

/// The user at the other end of a connection, kept with it.
struct Peer(u32);

/// Ask, as the node takes a connection, whose it is, and keep the answer
/// with the connection.
fn note_the_peer(io: &dyn std::any::Any, kept: &mut Extensions) {
    if let Some(stream) = io.downcast_ref::<actix_web::rt::net::UnixStream>()
        && let Ok(user) = user_of(stream)
    {
        kept.insert(Peer(user));
    }
}

/// Answer the node's own user, and refuse any other (rule 2): the
/// outermost middleware of the local API. A request that is refused goes
/// no further, so none of its body is read. A connection of which nothing
/// was learned is refused too.
async fn own_user_only(
    request: ServiceRequest,
    next: Next<impl MessageBody>,
) -> Result<ServiceResponse<impl MessageBody>, actix_web::Error> {
    match request.conn_data::<Peer>() {
        Some(Peer(user)) if *user == own_user() => next.call(request).await,
        _ => Err(ApiError::Forbidden("this node answers its own user only".into()).into()),
    }
}

// ── A command's end ──────────────────────────────────────────────────

/// What the node answered.
#[derive(Debug, Clone, PartialEq)]
pub struct Answered {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Answered {
    /// Whether the node did what was asked.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The body as JSON, where it is that.
    pub fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&self.body).ok()
    }

    /// The body as text.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The answer that `came`, where it is whole: the node gives each one
    /// its length, but a 204, which has no body. `None` for one that is cut
    /// short, or that has not all come yet.
    fn read_from(came: &[u8]) -> Option<Self> {
        let ends = came.windows(4).position(|four| four == b"\r\n\r\n")?;
        let (head, body) = (std::str::from_utf8(&came[..ends]).ok()?, &came[ends + 4..]);
        let mut lines = head.split("\r\n");
        let status = lines
            .next()?
            .strip_prefix("HTTP/1.1 ")?
            .get(..3)?
            .parse()
            .ok()?;
        let length = lines
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map(|(_, value)| value.trim().parse::<usize>());
        match length {
            Some(length) if length == Ok(body.len()) => {}
            None if status == 204 => {}
            _ => return None,
        }
        Some(Self {
            status,
            body: body.to_vec(),
        })
    }
}

/// Why a request has no answer.
#[derive(Debug)]
pub enum NotAnswered {
    /// No node took the connection, so nothing was sent.
    NotReached(io::Error),
    /// The socket is of the process of this other user, so nothing was
    /// sent (rule 2).
    AnotherUser(u32),
    /// The request was sent, or part of it was, and no whole answer came:
    /// what the node did is not known.
    NotKnown(io::Error),
}

impl std::fmt::Display for NotAnswered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotReached(why) | Self::NotKnown(why) => why.fmt(f),
            Self::AnotherUser(user) => write!(f, "it belongs to another user, {user}"),
        }
    }
}

/// Ask the node on the data directory `data_dir` for `path`, with
/// `method`, and `body` as JSON where one is given, and wait for the
/// answer for `limit`, or for as long as it takes.
///
/// **Nothing is sent before the system has said that the socket is this
/// user's own** (rule 2).
pub fn ask(
    data_dir: &Path,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
    limit: Option<Duration>,
) -> Result<Answered, NotAnswered> {
    let until = limit.map(|limit| Instant::now() + limit);
    let stream = connect(&path_of(data_dir), until).map_err(NotAnswered::NotReached)?;
    ask_on(&stream, own_user(), until, method, path, body)
}

/// [`ask`], on a connection that is made, by the user `own`.
fn ask_on(
    stream: &UnixStream,
    own: u32,
    until: Option<Instant>,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
) -> Result<Answered, NotAnswered> {
    match user_of(stream) {
        Ok(user) if user == own => {}
        Ok(user) => return Err(NotAnswered::AnotherUser(user)),
        Err(why) => return Err(NotAnswered::NotReached(why)),
    }
    // What is sent can hold a secret (a recovery hands the node some): this
    // copy of it is overwritten once it is sent.
    let body = Zeroizing::new(body.map(serde_json::Value::to_string).unwrap_or_default());
    let mut request = Zeroizing::new(String::with_capacity(body.len() + 512));
    request.push_str(&format!(
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n"
    ));
    if !body.is_empty() {
        request.push_str(&format!(
            "content-type: application/json\r\ncontent-length: {}\r\n",
            body.len()
        ));
    }
    request.push_str("\r\n");
    request.push_str(&body);
    let mut stream = Until { stream, until };
    // A node may answer and close before it has read a whole request, as
    // one that is too large: the answer is read all the same.
    let sent = stream.write_all(request.as_bytes());
    let (mut came, mut some) = (Vec::new(), [0u8; 16 * 1024]);
    let why = loop {
        match stream.read(&mut some) {
            Ok(0) => break io::Error::new(io::ErrorKind::UnexpectedEof, "no whole answer came"),
            Ok(n) => came.extend_from_slice(&some[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => break e,
        }
        if let Some(answered) = Answered::read_from(&came) {
            return Ok(answered);
        }
    };
    Err(NotAnswered::NotKnown(sent.err().unwrap_or(why)))
}

/// Connect to the socket at `path`, by `until` at the latest: a node that
/// is stopped in its tracks can leave no room for one more connection.
fn connect(path: &Path, until: Option<Instant>) -> io::Result<UnixStream> {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketType};
    at_a_short_path(path, |short| {
        let socket = rustix::net::socket(AddressFamily::UNIX, SocketType::STREAM, None)?;
        rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC)?;
        let stream = UnixStream::from(socket);
        // The time a connect may take on Linux is that of a write. Where
        // there is no room, macOS refuses at once.
        stream.set_write_timeout(left(until)?)?;
        rustix::net::connect(&stream, &SocketAddrUnix::new(short)?)
            .map_err(|e| timed_out(e.into()))?;
        Ok(stream)
    })
}

/// A connection, each of whose reads and writes ends by `until`.
struct Until<'a> {
    stream: &'a UnixStream,
    until: Option<Instant>,
}

impl Read for Until<'_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        or_closed(self.stream.set_read_timeout(left(self.until)?))?;
        self.stream.read(into).map_err(timed_out)
    }
}

impl Write for Until<'_> {
    fn write(&mut self, from: &[u8]) -> io::Result<usize> {
        or_closed(self.stream.set_write_timeout(left(self.until)?))?;
        self.stream.write(from).map_err(timed_out)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What came of setting a time limit, but for a socket that the other end
/// has closed: macOS takes no limit on one, and says EINVAL. Nothing waits
/// on such a socket. A read gives what is left there, and then the end, and
/// a write fails at once. So the read or the write is made all the same,
/// and an answer that came before the close is not lost.
fn or_closed(limit: io::Result<()>) -> io::Result<()> {
    match limit {
        Err(why) if cfg!(target_os = "macos") && why.raw_os_error() == Some(libc::EINVAL) => Ok(()),
        limit => limit,
    }
}

/// What is left until `until`: an error where nothing is.
fn left(until: Option<Instant>) -> io::Result<Option<Duration>> {
    let Some(until) = until else { return Ok(None) };
    match until.saturating_duration_since(Instant::now()) {
        Duration::ZERO => Err(io::ErrorKind::TimedOut.into()),
        left => Ok(Some(left)),
    }
}

/// A socket's own word for a time that is up is that it would block.
fn timed_out(e: io::Error) -> io::Error {
    match e.kind() {
        io::ErrorKind::WouldBlock => io::ErrorKind::TimedOut.into(),
        _ => e,
    }
}

// ── A path that is too long (rule 5) ─────────────────────────────────

/// Do `with` at a path that leads to `socket` and is short enough for a
/// socket's address: `socket` itself, or, where it is too long, a path
/// through a link to its directory. The link is in a new directory of
/// this process's own in `/tmp`, which only its user can enter, and both
/// are removed once `with` is done.
fn at_a_short_path<T>(socket: &Path, with: impl FnOnce(&Path) -> io::Result<T>) -> io::Result<T> {
    let too_long = SocketAddr::from_pathname(socket).is_err();
    let (Some(dir), Some(name), true) = (socket.parent(), socket.file_name(), too_long) else {
        return with(socket);
    };
    let own = Path::new("/tmp").join(format!("cordelia-{}", uuid::Uuid::new_v4().simple()));
    std::fs::DirBuilder::new().mode(0o700).create(&own)?;
    let link = own.join("d");
    let done = std::os::unix::fs::symlink(std::path::absolute(dir)?, &link)
        .and_then(|()| with(&link.join(name)));
    let _ = std::fs::remove_file(&link);
    let _ = std::fs::remove_dir(&own);
    done
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::HttpResponse;
    use serde_json::{Value, json};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A server on a socket in a data directory, made by the function that
    /// a node serves its API with. Its one route says that it was reached,
    /// by the count that is given back, and answers what it was sent.
    fn serves(told: Told) -> (tempfile::TempDir, Arc<AtomicUsize>) {
        let dir = tempfile::tempdir().unwrap();
        let listener = listen(dir.path(), true).unwrap();
        let reached = Arc::new(AtomicUsize::new(0));
        let counted = reached.clone();
        std::thread::spawn(move || {
            let routes = move |routes: &mut web::ServiceConfig| {
                let counted = counted.clone();
                let said = web::post().to(move |body: web::Json<Value>| {
                    counted.fetch_add(1, Ordering::SeqCst);
                    async move { HttpResponse::Ok().json(body.into_inner()) }
                });
                routes.route("/said", said);
            };
            actix_web::rt::System::new()
                .block_on(async move { serve_as_told(listener, told, routes).unwrap().await })
        });
        (dir, reached)
    }

    const SOON: Option<Duration> = Some(Duration::from_secs(20));

    /// The node answers its own user. Another user of the machine, and one
    /// of whom the system said nothing, is refused with a 403 (decision
    /// 2026-12-23 (socket), rule 2), and before any of the body is read:
    /// here the head of a request promises a body of a megabyte, sends one
    /// byte of it, and is answered all the same. The route is never
    /// reached.
    #[test]
    fn another_user_is_refused_before_a_body_is_read() {
        let (own, reached) = serves(note_the_peer);
        let answer = ask(own.path(), "POST", "/said", Some(&json!({ "a": 1 })), SOON).unwrap();
        assert_eq!(
            (answer.status, answer.json()),
            (200, Some(json!({ "a": 1 })))
        );
        assert_eq!(reached.load(Ordering::SeqCst), 1);

        let another: Told = |_, kept| {
            kept.insert(Peer(own_user() + 1));
        };
        let not_known: Told = |_, _| {};
        for told in [another, not_known] {
            let (theirs, reached) = serves(told);
            let answer = ask(theirs.path(), "POST", "/said", Some(&json!({})), SOON).unwrap();
            assert_eq!(answer.status, 403);
            let mut stream = UnixStream::connect(path_of(theirs.path())).unwrap();
            stream.set_read_timeout(SOON).unwrap();
            stream
                .write_all(
                    b"POST /said HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\n\
                      content-length: 1000000\r\n\r\n{",
                )
                .unwrap();
            let mut came = [0u8; 12];
            stream.read_exact(&mut came).unwrap();
            assert_eq!(&came, b"HTTP/1.1 403");
            assert_eq!(reached.load(Ordering::SeqCst), 0);
        }
    }

    /// The system says whose a socket is, and it is not said to be this
    /// user's where it is another's: here one that root listens on, that of
    /// the machine's message bus. A command sends nothing there, and a node
    /// keeps the same answer with a connection that it takes. (Where the
    /// machine has none, or root runs the test, it says so and shows
    /// nothing.)
    #[cfg(target_os = "linux")]
    #[test]
    fn the_system_says_that_a_socket_of_roots_is_roots() {
        let bus = Path::new("/run/dbus/system_bus_socket");
        let (Ok(stream), true) = (connect(bus, None), own_user() != 0) else {
            eprintln!("not run: no socket of another user's at {}", bus.display());
            return;
        };
        assert_eq!(user_of(&stream).unwrap(), 0);
        assert!(matches!(
            ask_on(&stream, own_user(), None, "GET", "/x", None),
            Err(NotAnswered::AnotherUser(0))
        ));
        let mut kept = Extensions::new();
        stream.set_nonblocking(true).unwrap();
        actix_web::rt::System::new().block_on(async {
            let taken = actix_web::rt::net::UnixStream::from_std(stream).unwrap();
            note_the_peer(&taken, &mut kept);
        });
        assert_eq!(kept.get::<Peer>().map(|peer| peer.0), Some(0));
    }

    /// A command sends nothing to a socket that another user's process
    /// listens on, not a byte (decision 2026-12-23 (socket), rule 2). (The
    /// listener here is this user's: the command is told that it is run by
    /// another.)
    #[test]
    fn a_command_sends_nothing_to_another_users_socket() {
        let dir = tempfile::tempdir().unwrap();
        let listener = listen(dir.path(), true).unwrap();
        let secret = json!({ "secret": "of the person's" });
        let asked = |own: u32| {
            let stream = connect(&path_of(dir.path()), None).unwrap();
            let until = Some(Instant::now() + Duration::from_millis(300));
            let answered = ask_on(&stream, own, until, "POST", "/x", Some(&secret));
            drop(stream);
            let mut came = Vec::new();
            listener.accept().unwrap().0.read_to_end(&mut came).unwrap();
            (answered, came)
        };
        let (answered, came) = asked(own_user() + 1);
        assert!(
            matches!(answered, Err(NotAnswered::AnotherUser(user)) if user == own_user()),
            "{answered:?}"
        );
        assert_eq!(came, Vec::<u8>::new());
        // Its own user's is sent the request, and says nothing here.
        let (answered, came) = asked(own_user());
        assert!(
            matches!(answered, Err(NotAnswered::NotKnown(_))),
            "{answered:?}"
        );
        assert!(String::from_utf8(came).unwrap().contains("of the person's"));
    }

    /// The socket is its owner's alone. One that is there already is
    /// removed under the data directory's lock; with no lock, only where
    /// it is this user's own and nothing listens on it. What is no socket
    /// is never removed, and a link is not followed (decision 2026-12-23
    /// (socket), rule 4).
    #[test]
    fn a_socket_left_behind_is_replaced_and_nothing_else_is() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_of(dir.path());
        let left = listen(dir.path(), true).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // With no lock, one that answers is another node's, and stays.
        assert!(matches!(
            listen(dir.path(), false),
            Err(NotListening::AnotherNode)
        ));
        assert!(connect(&path, None).is_ok());
        // One that nobody listens on refuses, with or without the lock,
        // and a node takes its place.
        for has_the_lock in [true, false] {
            let left = listen(dir.path(), true).unwrap();
            drop(left);
            assert!(connect(&path, None).is_err());
            // Another user's, as root's here, is named for what it is.
            assert!(matches!(
                listen_as(own_user() + 1, dir.path(), false),
                Err(NotListening::AnotherUsers(user)) if user == own_user()
            ));
            let _listener = listen(dir.path(), has_the_lock).unwrap();
            assert!(connect(&path, None).is_ok());
        }
        drop(left);
        std::fs::remove_file(&path).unwrap();

        // A link to a socket that answers, a file and a folder.
        let elsewhere = tempfile::tempdir().unwrap();
        let _answers = listen(elsewhere.path(), true).unwrap();
        let puts: [&dyn Fn() -> io::Result<()>; 3] = [
            &|| std::os::unix::fs::symlink(path_of(elsewhere.path()), &path),
            &|| std::fs::write(&path, "kept"),
            &|| std::fs::create_dir(&path),
        ];
        for put in puts {
            put().unwrap();
            let before = std::fs::symlink_metadata(&path).unwrap().file_type();
            for has_the_lock in [true, false] {
                assert!(matches!(
                    listen(dir.path(), has_the_lock),
                    Err(NotListening::NotASocket)
                ));
            }
            let after = std::fs::symlink_metadata(&path).unwrap().file_type();
            assert_eq!(before, after);
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_dir(&path);
        }
        assert!(connect(&path_of(elsewhere.path()), None).is_ok());
    }

    /// A data directory whose path is longer than a socket's address can
    /// hold has a socket like any other, and nothing is left of the link
    /// that led to it (decision 2026-12-23 (socket), rule 5).
    #[test]
    fn a_long_path_is_reached_through_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let long = dir.path().join("a-folder-of-a-long-name".repeat(6));
        std::fs::create_dir(&long).unwrap();
        let socket = path_of(&long);
        assert!(SocketAddr::from_pathname(&socket).is_err());
        let listener = listen(&long, true).unwrap();
        assert_eq!(
            std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::thread::spawn(move || {
            let (mut asked, _) = listener.accept().unwrap();
            let mut request = [0u8; 4096];
            let _ = asked.read(&mut request);
            let _ = asked.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}");
        });
        let answer = ask(&long, "GET", "/x", None, SOON).unwrap();
        assert_eq!((answer.status, answer.body), (200, b"{}".to_vec()));
        // The link and its folder are this process's own, and are gone.
        let through = at_a_short_path(&socket, |short| {
            let own = short.parent().unwrap().parent().unwrap().to_path_buf();
            let mode = std::fs::metadata(&own)?.permissions().mode();
            Ok((own, mode & 0o777))
        });
        let (own, mode) = through.unwrap();
        assert_eq!(mode, 0o700);
        assert!(
            own.starts_with("/tmp") && !own.exists(),
            "{}",
            own.display()
        );
    }

    /// An answer is taken only whole, and a command waits for no longer
    /// than it was told, whether the node takes its connection or not.
    #[test]
    fn an_answer_is_whole_and_in_time() {
        let read = |came: &[u8]| Answered::read_from(came).map(|answer| answer.status);
        assert_eq!(read(b"HTTP/1.1 204 No Content\r\n\r\n"), Some(204));
        assert_eq!(
            read(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"),
            Some(200)
        );
        for not_whole in [
            &b""[..],
            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n",
            b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n",
            b"SSH-2.0-x\r\n\r\n",
        ] {
            assert_eq!(read(not_whole), None, "{not_whole:?}");
        }

        // Nobody takes the connection from here on, and the answer never
        // comes.
        let dir = tempfile::tempdir().unwrap();
        let _listener = listen(dir.path(), true).unwrap();
        let began = Instant::now();
        let limit = Some(Duration::from_millis(300));
        match ask(dir.path(), "GET", "/x", None, limit) {
            Err(NotAnswered::NotKnown(why)) => assert_eq!(why.kind(), io::ErrorKind::TimedOut),
            other => panic!("{other:?}"),
        }
        assert!(began.elapsed() < Duration::from_secs(5));
        // Nobody listens, and nothing is there.
        let none = tempfile::tempdir().unwrap();
        assert!(matches!(
            ask(none.path(), "GET", "/x", None, limit),
            Err(NotAnswered::NotReached(_))
        ));
    }

    /// An answer of more than one read is whole, though the node closes the
    /// connection as soon as it has given it. macOS hands over 8,192 bytes
    /// at a time, and takes no new time limit on a socket that the other
    /// end has closed, so there the last read is made without one. This
    /// shows nothing on Linux, whose sockets take a limit at any time: it
    /// must run on macOS too. A race, so many times.
    #[test]
    fn a_long_answer_is_whole_though_the_node_has_closed() {
        let (dir, reached) = serves(note_the_peer);
        let long = json!({ "said": "x".repeat(20_000) });
        for time in 1..=200 {
            match ask(dir.path(), "POST", "/said", Some(&long), SOON) {
                Ok(answer) => assert_eq!(answer.json().as_ref(), Some(&long), "time {time}"),
                Err(why) => panic!("time {time}: {why:?}"),
            }
        }
        assert_eq!(reached.load(Ordering::SeqCst), 200);
    }
}
