#[path = "../build-support/winres_embed.rs"]
mod winres_embed;

fn main() {
    winres_embed::emit("maint.exe", "Maint CLI & Automation Core", false);
}
