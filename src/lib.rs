//! ircbot: an IRC bot that joins an encrypted hub mesh (safe-Rust port of
//! ircbot.c).  The daemon's entry point lives in `main.rs`; every module is
//! here, so the testnet's fuzz harnesses and replays can call them as
//! `ircbot::<module>` (as they call irchub.rs).  Module map against the C
//! tree: docs/ARCHITECTURE_RUST.md.

#![cfg(unix)] // the bot is Linux-only; bot-auth.exe builds without it
#![forbid(unsafe_code)]

pub mod access;
pub mod auth;
pub mod bot_comms;
pub mod bot_resolve;
pub mod botflood;
pub mod ca_certs;
pub mod certder;
// Shared byte for byte with irchub.rs: the hub half (diff) is unused here.
pub mod cfg_delta;
pub mod chancfg;
pub mod chancmd;
pub mod chanenf;
pub mod chanflood;
pub mod chanlive;
pub mod channel;
pub mod cli_fmt;
pub mod commands;
pub mod config;
pub mod consts;
pub mod crypto;
pub mod cstr;
pub mod dcc;
pub mod elf_needs;
pub mod field_codec;
pub mod glob_overlap;
pub mod hub_client;
pub mod irc_client;
pub mod irc_parser;
pub mod logging;
pub mod net;
pub mod pool;
pub mod pool_rec;
pub mod secret;
pub mod sendq;
pub mod state;
pub mod updater;
