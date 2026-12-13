pub mod def;
pub mod desugar;
pub mod internal;
pub mod safe_paths;
mod tunnel;
pub(crate) mod utils;
pub(crate) mod yaml;
pub use def::DNSListen;
pub use internal::{InternalConfig as RuntimeConfig, *};
// Re-exported for the Android JNI layer (`clash_lib::config::OneOrMany`);
// not referenced elsewhere inside clash-lib.
#[allow(unused_imports)]
pub use utils::OneOrMany;
