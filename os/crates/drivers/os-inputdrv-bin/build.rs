//! Lower-half strict W^X ELF64 linker script wiring for isolated `os-inputdrv-bin` on `x86_64-unknown-none`.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=TARGET");
    println!("cargo:rerun-if-env-changed=PROFILE");
    if std::env::var("TARGET").as_deref() != Ok("x86_64-unknown-none") {
        return;
    }
    let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") else {
        return;
    };
    let ld_path = PathBuf::from(manifest_dir)
        .join("..")
        .join("..")
        .join("..")
        .join("targets")
        .join("x86_64-inputdrv.ld");
    println!("cargo:rerun-if-changed={}", ld_path.display());
    println!(
        "cargo:rustc-link-arg-bin=os-inputdrv-bin=-T{}",
        ld_path.display()
    );
    println!("cargo:rustc-link-arg-bin=os-inputdrv-bin=--no-pie");
    if std::env::var("OPT_LEVEL").as_deref() != Ok("0") {
        println!("cargo:rustc-link-arg-bin=os-inputdrv-bin=--strip-all");
        println!("cargo:rustc-link-arg-bin=os-inputdrv-bin=--icf=all");
        println!("cargo:rustc-link-arg-bin=os-inputdrv-bin=--gc-sections");
    }
}
