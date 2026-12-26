//! netzy: a network engine.
//!
//! ```
//! use netzy::Engine;
//! use serde_json::json;
//!
//! let mut lab = Engine::template("two-routers").unwrap();
//! let r = lab.call(&json!({"op": "ping", "from": "PC1", "to": "PC2"}));
//! // Two routers each lose a packet while they ask for a MAC address, as real ones do.
//! assert_eq!(r["result"]["received"], 3);
//! ```
//!
//! [`Engine::call`] takes every operation as JSON, the same in Rust, Python and JavaScript.
//! The state is in [`Lab`], without anything vendor specific; the module `ios` is the Cisco dialect on top of it.

mod api;
pub mod cli;
mod edit;
mod grammar;
mod host;
pub mod ios;
pub mod model;
pub mod net;
mod show;
pub mod sim;

#[cfg(not(target_arch = "wasm32"))]
pub mod native;
#[cfg(feature = "python")]
mod python;
#[cfg(target_arch = "wasm32")]
mod wasm;

pub use api::{Engine, OPS, TEMPLATES};
pub use model::Lab;
