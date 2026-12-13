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
pub use statistics_manager::{
    ClosedFlowInfo, DEFAULT_CLOSED_FLOWS_CAP, Manager as StatisticsManager,
    MemLimitMode, global_traffic_stats, set_closed_flows_cap,
};
pub use tracker::Tracker;
