//! Debug helper: lists ToolHelp modules and every executable `MEM_IMAGE` region that is not
//! covered by them. `cargo run --example modules --release`.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

#[cfg(not(windows))]
fn main() { eprintln!("This module inventory example requires Windows."); }

#[cfg(windows)]
fn main() {
    let modules = rasp_core::platform::windows::loaded_modules_for_debug();
    eprintln!("{} modules via ToolHelp", modules.len());
    for (img, base) in &modules {
        eprintln!("  {base:#x} {}", img.path);
    }
    let unknown = rasp_core::platform::windows::unknown_exec_regions_for_debug(modules.as_slice());
    eprintln!("{} unknown executable regions", unknown.len());
    for r in unknown {
        eprintln!("  {r}");
    }
}
