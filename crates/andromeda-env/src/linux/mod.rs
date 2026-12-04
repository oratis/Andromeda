//! Linux probes (T07 §4.3). They only read through `HostFs`, so they are
//! compiled and tested on every platform against fixture trees.

pub mod boundary;
pub mod mountinfo;
