//! Refuses known bad websites for every app, and passes everything else to the usual resolver.

mod message;
mod resolver;
mod takeover;

pub use resolver::{Health, Resolver, is_alive};
pub use takeover::{Active, FileNetwork, LOCAL, Network, State, Takeover};
