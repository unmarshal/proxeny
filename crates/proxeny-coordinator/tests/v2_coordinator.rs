#![deny(clippy::too_many_lines)]

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode, header},
};
use ed25519_dalek::SigningKey;
use hyper::service::Service;
use hyper_util::service::TowerToHyperService;
use proxeny_coordinator::v2::{self, V2GenesisDoc, V2Node, service::Clock};
use proxeny_core::{
    crypto::{DeploymentId, Mldsa65SigningKey, sign_value},
    v2::{
        crypto as c,
        groth16::PreparedV2VerifyingKeys,
        payloads::*,
        state::{EmergencyMode, EpochAuditNote, GenesisConfig},
        state_log::{self, StateLeaf, TypeHead},
        tlog,
        types::*,
    },
};
use rusqlite::Connection;
use serde_json::{Value, from_value, json};
use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU64, Ordering},
    },
};

#[path = "v2/client.rs"]
mod client;
use client::*;
#[path = "v2/fixtures.rs"]
mod fixtures;
use fixtures::*;
#[path = "v2/admissions.rs"]
mod admissions;
#[path = "v2/authority.rs"]
mod authority;
#[path = "v2/gates.rs"]
mod gates;
#[path = "v2/history.rs"]
mod history;
#[path = "v2/lifecycle.rs"]
mod lifecycle;
#[path = "v2/storage.rs"]
mod storage;

#[path = "v2/cli.rs"]
mod cli;
#[path = "v2/freeze.rs"]
mod freeze;
