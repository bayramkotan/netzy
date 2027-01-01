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
//! The state is in [`Lab`], without anything vendor specific; the modules `ios` and `vrp` are the Cisco and Huawei dialects on top of it.

pub mod acl;
pub mod apps;
pub mod decode;
mod door;
mod kin;
mod lag;
pub mod six;
mod both;
mod peers;
mod policy;
pub mod gear;
pub mod bgp;
pub mod igp;
pub mod exam;
pub mod kept;
pub mod wall;
mod forti;
pub mod learn;
mod quiz;
mod cookbook;
pub mod calc;
pub mod extra;
pub mod fence;
pub mod say;
mod meet;
pub mod rules;
pub mod gate;
mod api;
mod aruba;
mod convert;
mod dialect;
pub mod cli;
pub mod nz;
pub mod console;
mod edit;
pub mod export;
mod grammar;
mod host;
pub mod ios;
pub mod model;
pub mod near;
pub mod net;
pub mod record;
mod survey;
mod ros;
mod show;
mod tree;
mod tree_show;
pub mod proto;
pub mod plan;
pub mod chat;
pub mod recipe;
pub mod services;
mod proto_cli;
pub mod sim;
pub mod tunnel;
pub mod update;
pub mod vrp;
mod wish;

#[cfg(not(target_arch = "wasm32"))]
pub mod desk;
#[cfg(not(target_arch = "wasm32"))]
pub mod native;
#[cfg(not(target_arch = "wasm32"))]
pub mod scout;
#[cfg(not(target_arch = "wasm32"))]
pub mod ssh;
#[cfg(all(feature = "own-ssh", not(target_arch = "wasm32")))]
pub mod own_ssh;
#[cfg(unix)]
mod tty;
#[cfg(feature = "python")]
mod python;
#[cfg(target_arch = "wasm32")]
mod wasm;

pub use api::{Engine, OPS, TEMPLATES};
pub use convert::{convert_text, Converted};
pub use model::{Kind, Lab, Vendor};
