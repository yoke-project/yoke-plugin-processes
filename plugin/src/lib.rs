//! The host's processes as a Yoke Plugin: the table read from /proc, the busiest processes, and a signal
//! or a renice where the application allows it.
//!
//! `backend` reads /proc and makes the two system calls, and knows nothing of Yoke; `plugin` is the Plugin
//! around it.

pub mod backend;
pub mod plugin;
