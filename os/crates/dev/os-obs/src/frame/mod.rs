//! Fast P6 PPM parser, text-first visual diff (`bbox`, `changed_rows`, `aa_smooth_steps`, ROI
//! assertions), 16×9 frozen-frame detector, and deduplicated frame-stream exporter (`frames.jsonl`).

pub mod exporter;
pub mod ppm_diff;
