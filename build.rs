use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn find_webview2_loader_dll(search_root: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(search_root).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("webview2-com-sys-") {
                let candidate = path.join("out").join("x64").join("WebView2Loader.dll");
                if candidate.is_file() {
                    return Some(candidate);
                }
                let src_candidate = path.join("x64").join("WebView2Loader.dll");
                if src_candidate.is_file() {
                    return Some(src_candidate);
                }
            }
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/ui/app.rc");
    println!("cargo:rerun-if-changed=src/ui/icon.ico");

    let Ok(out_dir) = env::var("OUT_DIR").map(PathBuf::from) else {
        return;
    };

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "gnu" {
        let res_obj = out_dir.join("app_res.o");
        let status = std::process::Command::new("windres")
            .args(["-i", "src/ui/app.rc", "-O", "coff", "-o"])
            .arg(&res_obj)
            .status();
        if matches!(status, Ok(s) if s.success()) {
            println!("cargo:rustc-link-arg-bins={}", res_obj.display());
        } else {
            let _ = embed_resource::compile("src/ui/app.rc", embed_resource::NONE);
        }
    } else {
        let _ = embed_resource::compile("src/ui/app.rc", embed_resource::NONE);
    }

    // out_dir is target/<profile>/build/velo-browser-<hash>/out
    let Some(build_dir) = out_dir.parent().and_then(|p| p.parent()) else {
        return;
    };
    let Some(profile_dir) = build_dir.parent() else {
        return;
    };

    let dest_dll = profile_dir.join("WebView2Loader.dll");
    if let Some(src_dll) = find_webview2_loader_dll(build_dir) {
        let _ = fs::copy(&src_dll, &dest_dll);
    }
}
