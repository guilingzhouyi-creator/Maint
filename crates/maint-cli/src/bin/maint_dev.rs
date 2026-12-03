#[cfg(feature = "mimalloc-alloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    let code = maint_cli::run_cli_entrypoint();
    if code != 0 {
        std::process::exit(code);
    }
}
