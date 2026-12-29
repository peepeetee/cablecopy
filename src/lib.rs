// SPDX-License-Identifier: GPL-3.0-or-later
//! cablecopy: fast file transfer over a Thunderbolt/USB4 host-to-host IP link
//! (Thunderbolt Bridge on macOS, the USB4 P2P network adapter on Windows 11,
//! thunderbolt-net on Linux).
//!
//! Copyright (C) 2026 The cablecopy authors
//!
//! This program is free software: you can redistribute it and/or modify it
//! under the terms of the GNU General Public License as published by the Free
//! Software Foundation, either version 3 of the License, or (at your option)
//! any later version. This program is distributed in the hope that it will be
//! useful, but WITHOUT ANY WARRANTY; without even the implied warranty of
//! MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General
//! Public License for more details: <https://www.gnu.org/licenses/>.

pub mod auth;
pub mod cabledhcp;
pub mod client;
pub mod connect;
pub mod dhcp;
pub mod discovery;
pub mod dropped;
pub mod names;
pub mod neighbors;
pub mod netif;
pub mod pace;
pub mod plan;
pub mod proto;
pub mod sanitize;
pub mod server;
pub mod tarstream;
pub mod util;
pub mod web;
pub mod zipstream;

/// Default TCP port.
pub const DEFAULT_PORT: u16 = 46702;
