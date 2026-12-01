#[path = "../provenance_build.rs"]
mod provenance_build;

fn main() {
    provenance_build::emit_provenance_note("full", env!("CARGO_PKG_VERSION"));
}
