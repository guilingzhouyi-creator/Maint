#[cfg(feature = "mimalloc-alloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    let code = maint_dev::run_dev_cli_entrypoint();
    if code != 0 {
        std::process::exit(code);
    }
}
