//! `enishiw` — the same program as `enishi`, built for the Windows GUI subsystem so the
//! logon task's daemon never gets a console window (design D15/D24). Shipped as its own
//! release asset (`enishiw-x86_64-pc-windows-msvc.exe`), signed like the CLI; replaces the
//! old local PE patching. On other platforms it is an identical copy (not installed).
#![cfg_attr(windows, windows_subsystem = "windows")]

include!("main.rs");
