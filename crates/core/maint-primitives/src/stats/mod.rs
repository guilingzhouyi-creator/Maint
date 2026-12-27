//! OS-agnostic streaming statistical sketches and sequential change-point detection.
//!
//! Zero external dependencies, zero `unsafe`, deterministic across Windows and Linux:
//! - [`DdSketch`]: VLDB 2019 mergeable relative-error quantile sketch with bounded collapsing bins.
//! - [`EwmaTracker`]: Exponentially weighted moving average and variance tracker.
//! - [`CusumDetector`]: Page's two-sided cumulative sum (CUSUM) sequential drift detector.
//! - [`RobustSummary`]: Non-parametric quantile, MAD, IQR, trimmed mean, and robust CV summary.

pub mod change_point;
pub mod ddsketch;
pub mod no_std_math;
pub mod robust;

pub use change_point::{
    ChangePointAlert, ChangePointDirection, CusumDetector, EwmaState, EwmaTracker,
    detect_series_change_points,
};
pub use ddsketch::DdSketch;
pub use no_std_math::{ceil_f64, floor_f64, ln_f64, sqrt_f64};
pub use robust::{MAD_TO_SIGMA, RobustSummary, percentile_sorted, summarize_sorted};
