//! End-to-end proxy tests: real clients through the MITM against real
//! stub servers, per protocol and per transport.

mod fixture;
#[cfg(unix)]
mod handoff;
mod http;
mod https;
mod model;
mod plugin;
mod requirement_gaps;
mod session_model;
mod tcp;
mod vocab;
