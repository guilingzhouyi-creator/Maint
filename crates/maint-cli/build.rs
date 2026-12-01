#[path = "../build-support/winres_embed.rs"]
mod winres_embed;

fn main() {
    winres_embed::emit("maint.exe", "PC-Maintenance CLI & Automation Core", false);
}
