//! Embedded findings store for AegisForge.
//!
//! The store keeps engagement evidence in one transactional database file:
//! tool runs, assets, services, findings and artifacts. Documents are JSON
//! from the shared domain model, keyed by stable identifiers, so evidence can
//! be inspected or re-imported without this crate.
//!
//! ```no_run
//! use aegis_db::Store;
//! use aegis_core::model::{Asset, AssetKind};
//!
//! let store = Store::open("data/aegis.redb")?;
//! store.upsert_asset(&Asset::new(AssetKind::Domain, "example.com", "httpx"))?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod models;
pub mod schema;
pub mod store;

pub use models::{asset_key, service_key, Stats};
pub use store::{DbError, Store};

/// Store crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
