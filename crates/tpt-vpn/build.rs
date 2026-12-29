use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rerun-if-env-changed=AR");

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if target_env != "gnu" || target_arch != "x86_64" {
        return;
    }

    let Ok(out_dir) = env::var("OUT_DIR").map(PathBuf::from) else {
        return;
    };

    let c_src = r#"#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#if defined(_WIN64)
/* Instruct the Windows PE loader to resolve static DLL imports strictly from System32
   before DllMain/main() runs, defeating DLL planting beside tpt-vpn.exe. */
__attribute__((used))
const IMAGE_LOAD_CONFIG_DIRECTORY64 _load_config_used = {
    .Size = sizeof(IMAGE_LOAD_CONFIG_DIRECTORY64),
    .DependentLoadFlags = LOAD_LIBRARY_SEARCH_SYSTEM32
};

const void *tpt_vpn_load_config_ptr(void) {
    return &_load_config_used;
}
#endif
"#;

    let load_cfg_c = out_dir.join("vpn_load_config.c");
    let load_cfg_o = out_dir.join("vpn_load_config.o");
    let load_cfg_a = out_dir.join("libvpn_load_config.a");

    let cc = env::var("CC").unwrap_or_else(|_| "gcc".to_string());
    let ar = env::var("AR").unwrap_or_else(|_| "ar".to_string());

    let needs_rebuild = fs::read_to_string(&load_cfg_c)
        .map(|existing| existing != c_src)
        .unwrap_or(true)
        || !load_cfg_o.is_file()
        || !load_cfg_a.is_file();

    if needs_rebuild {
        fs::write(&load_cfg_c, c_src).expect("failed to write vpn_load_config.c");
        let status = Command::new(&cc)
            .args(["-O2", "-c"])
            .arg(&load_cfg_c)
            .arg("-o")
            .arg(&load_cfg_o)
            .status()
            .unwrap_or_else(|e| panic!("failed to invoke {cc} for vpn_load_config.c: {e}"));
        assert!(status.success(), "{cc} failed compiling vpn_load_config.c");

        let _ = fs::remove_file(&load_cfg_a);
        let status = Command::new(&ar)
            .arg("crs")
            .arg(&load_cfg_a)
            .arg(&load_cfg_o)
            .status()
            .unwrap_or_else(|e| panic!("failed to invoke {ar} for libvpn_load_config.a: {e}"));
        assert!(status.success(), "{ar} failed archiving libvpn_load_config.a");
    }

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=vpn_load_config");
}
