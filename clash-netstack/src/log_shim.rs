//! Logging macros that compile to nothing without the `log` feature.
//!
//! The iOS build disables `log` to keep the Network Extension small. The
//! disabled macros still type-check their arguments (inside `if false`), so
//! variables used only for logging don't trigger unused warnings.

#[cfg(feature = "log")]
pub(crate) use log::{debug, error, trace, warn};

#[cfg(not(feature = "log"))]
macro_rules! noop_log {
    ($($t:tt)*) => {
        if false {
            let _ = format_args!($($t)*);
        }
    };
}

#[cfg(not(feature = "log"))]
pub(crate) use {
    noop_log as debug, noop_log as error, noop_log as trace, noop_log as warn,
};
