//! Runtime orchestration: pure-QMP client & multiplexer, COM1/COM2 serial mux, isolated QEMU
//! launcher (headless CI + live GUI + monitored GUI + recording), deterministic replay, and A/B bench.

pub mod bench_ab;
pub mod qemu_runner;
pub mod qmp_hub;
pub mod replay;
pub mod serial_mux;
