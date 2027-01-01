//! Staged library primitives. The existing server does not expose managed workspaces.
pub mod connections;
pub mod issuer_consent;
#[cfg(feature = "managed-lab")]
pub mod managed_auth;
pub mod managed_data;
#[cfg(feature = "managed-lab")]
pub mod managed_lab;
#[cfg(feature = "managed-lab")]
mod managed_ui;
pub mod managed_wakes;
pub mod workspaces;
