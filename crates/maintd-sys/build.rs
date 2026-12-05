#[path = "../build-support/winres_embed.rs"]
mod winres_embed;

fn main() {
    winres_embed::emit("maintd-sys.exe", "Elevated Supervisor Daemon (Maint)", true);
}
