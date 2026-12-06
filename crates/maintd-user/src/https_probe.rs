//! Thin re-export of shared HTTPS probe runtime from `maint-win32`.

pub(crate) use maint_win32::network_win::{
    HttpsProbeRuntime as Runtime, HttpsProbeTargetState as TargetState,
};
