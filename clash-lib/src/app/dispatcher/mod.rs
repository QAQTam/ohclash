mod dial_failures;
mod dispatcher_impl;
pub(crate) mod relay;
#[cfg(feature = "mcp")]
pub(crate) use dispatcher_impl::reverse_lookup;
mod statistics_manager;
mod tracker;

#[cfg(feature = "mcp")]
pub use dial_failures::DialFailure;
pub use dispatcher_impl::Dispatcher;
#[cfg(feature = "mcp")]
pub use statistics_manager::ClosedFlowInfo;
pub use statistics_manager::{
    Manager as StatisticsManager, global_traffic_stats,
};
pub(crate) use statistics_manager::release_allocator_memory;
pub use tracker::Tracker;
