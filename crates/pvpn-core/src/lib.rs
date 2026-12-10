//! Core types for Better POSTECH VPN.
//!
//! This crate is platform independent and performs no I/O except for reading
//! and writing the user configuration file. It defines:
//!
//! * the versioned user configuration ([`config`]),
//! * routing rules, domain/CIDR parsing and matching ([`rules`]),
//! * the routing policy and its precedence ([`policy`]),
//! * route-set planning, including loop protection ([`plan`]),
//! * DNS-learned dynamic routes and shared-IP conflict detection ([`dynamic`]),
//! * connection state, error codes and the local IPC protocol ([`state`], [`ipc`]).

pub mod config;
#[cfg(feature = "dns")]
pub mod dns;
pub mod dynamic;
pub mod ipc;
pub mod paths;
pub mod plan;
pub mod policy;
pub mod rules;
pub mod state;
#[cfg(feature = "transport")]
pub mod transport;

/// The official POSTECH VPN server. This project never operates its own server.
pub const OFFICIAL_SERVER_HOST: &str = "vpn.postech.ac.kr";
/// Protocol spoken by the official server (F5 BIG-IP APM / Network Access).
pub const OFFICIAL_SERVER_PROTOCOL: &str = "f5";
/// Reverse-DNS application identifier.
pub const APP_ID: &str = "dev.franknoh.better-postech-vpn";
/// Product name.
pub const PRODUCT_NAME: &str = "Better POSTECH VPN";
/// Version of this build.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
