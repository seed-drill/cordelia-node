//! What of the node is used from outside its binary: a device's side of
//! its relays for the channels of its own, which the tests drive over
//! real connections, against relays that run as processes of their own;
//! the one way out (`outbound`), by which a device and a relay both
//! write what carries entry content to a peer; and the local API's socket
//! (`api_socket`), from both ends, by which the tests ask a node what a
//! command asks it.
//!
//! The binary is `cordelia` (`main.rs`), and everything else of the node
//! is in it.

pub mod api_socket;
pub mod device_entries;
pub mod outbound;
