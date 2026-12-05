#[path = "../build-support/winres_embed.rs"]
mod winres_embed;

fn main() {
    winres_embed::emit("maintd-user.exe", "User Session Daemon (Maint)", false);
}
