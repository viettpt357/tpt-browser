use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn push_webview2_candidates(root: &Path, out: &mut Vec<PathBuf>) {
    for candidate in [
        root.join("out").join("x64").join("WebView2Loader.dll"),
        root.join("x64").join("WebView2Loader.dll"),
    ] {
        if candidate.is_file() {
            out.push(candidate);
            return;
        }
    }
}

fn find_webview2_loader_dlls(build_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir(build_dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("webview2-com-sys-") {
            push_webview2_candidates(&path, &mut found);
        } else if name == "webview2-com-sys" {
            if let Ok(hashes) = fs::read_dir(&path) {
                for hash_entry in hashes.flatten() {
                    if hash_entry.path().is_dir() {
                        push_webview2_candidates(&hash_entry.path(), &mut found);
                    }
                }
            }
        }
    }
    found
}

fn find_build_and_profile_dirs(out_dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut cur = Some(out_dir);
    while let Some(dir) = cur {
        if dir.file_name().is_some_and(|n| n == "build") {
            let profile_dir = dir.parent()?.to_path_buf();
            return Some((dir.to_path_buf(), profile_dir));
        }
        cur = dir.parent();
    }
    None
}

fn generate_webview2_shim_c(dll_bytes: &[u8]) -> String {
    use std::fmt::Write;

    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in dll_bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }

    let mut code = String::with_capacity(dll_bytes.len() * 5 + 8192);
    code.push_str(
        r#"#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>

static const unsigned char WEBVIEW2_LOADER_BYTES[] = {
"#,
    );

    for (idx, chunk) in dll_bytes.chunks(16).enumerate() {
        if idx > 0 {
            code.push('\n');
        }
        code.push_str("    ");
        for (j, b) in chunk.iter().enumerate() {
            if j > 0 {
                code.push(',');
            }
            let _ = write!(code, "0x{b:02x}");
        }
        if (idx + 1) * 16 < dll_bytes.len() {
            code.push(',');
        }
    }

    let _ = writeln!(
        code,
        "\n}};\n\nstatic const wchar_t WEBVIEW2_SUBDIR[] = L\"\\\\wv2_{hash:016x}\";"
    );
    code.push_str(
        r#"
static INIT_ONCE g_loader_once = INIT_ONCE_STATIC_INIT;
static HMODULE g_loader_mod = NULL;

static int ensure_dir_exists(const wchar_t *dir) {
    DWORD attr = GetFileAttributesW(dir);
    if (attr != INVALID_FILE_ATTRIBUTES) {
        return (attr & FILE_ATTRIBUTE_DIRECTORY) && !(attr & FILE_ATTRIBUTE_REPARSE_POINT);
    }
    if (CreateDirectoryW(dir, NULL)) {
        return 1;
    }
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        attr = GetFileAttributesW(dir);
        return (attr != INVALID_FILE_ATTRIBUTES)
            && (attr & FILE_ATTRIBUTE_DIRECTORY)
            && !(attr & FILE_ATTRIBUTE_REPARSE_POINT);
    }
    return 0;
}

static size_t append_wstr(wchar_t *dst, size_t cap, size_t pos, const wchar_t *src) {
    for (size_t i = 0; src[i] != L'\0'; ++i) {
        if (pos + 1 >= cap) {
            return cap;
        }
        dst[pos++] = src[i];
    }
    dst[pos] = L'\0';
    return pos;
}

static size_t append_hex32(wchar_t *dst, size_t cap, size_t pos, DWORD val) {
    static const wchar_t HEX[] = L"0123456789abcdef";
    if (pos + 8 >= cap) {
        return cap;
    }
    for (int shift = 28; shift >= 0; shift -= 4) {
        dst[pos++] = HEX[(val >> shift) & 0xF];
    }
    dst[pos] = L'\0';
    return pos;
}

static int file_matches_embedded(const wchar_t *path) {
    DWORD attr = GetFileAttributesW(path);
    if (attr == INVALID_FILE_ATTRIBUTES
        || (attr & FILE_ATTRIBUTE_DIRECTORY)
        || (attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
        return 0;
    }
    HANDLE h = CreateFileW(
        path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (h == INVALID_HANDLE_VALUE) {
        return 0;
    }
    LARGE_INTEGER fsize;
    if (!GetFileSizeEx(h, &fsize)
        || fsize.QuadPart != (LONGLONG)sizeof(WEBVIEW2_LOADER_BYTES)) {
        CloseHandle(h);
        return 0;
    }
    unsigned char buf[16384];
    size_t offset = 0;
    size_t target = sizeof(WEBVIEW2_LOADER_BYTES);
    int matched = 1;
    while (offset < target) {
        DWORD want = (DWORD)((target - offset) > sizeof(buf) ? sizeof(buf) : (target - offset));
        DWORD got = 0;
        if (!ReadFile(h, buf, want, &got, NULL) || got == 0) {
            matched = 0;
            break;
        }
        for (DWORD i = 0; i < got; ++i) {
            if (buf[i] != WEBVIEW2_LOADER_BYTES[offset + i]) {
                matched = 0;
                break;
            }
        }
        if (!matched) {
            break;
        }
        offset += (size_t)got;
    }
    CloseHandle(h);
    return matched && offset == target;
}

static HMODULE try_extract_and_load(const wchar_t *env_name) {
    enum { PATH_CAP = 1024 };
    wchar_t base[PATH_CAP];
    wchar_t dir_path[PATH_CAP];
    wchar_t dll_path[PATH_CAP];
    wchar_t tmp_path[PATH_CAP];

    DWORD n = GetEnvironmentVariableW(env_name, base, PATH_CAP);
    if (n == 0 || n >= PATH_CAP - 128) {
        return NULL;
    }
    size_t len = (size_t)n;
    while (len > 0 && (base[len - 1] == L'\\' || base[len - 1] == L'/')) {
        base[--len] = L'\0';
    }
    if (len == 0) {
        return NULL;
    }

    size_t pos = 0;
    pos = append_wstr(dir_path, PATH_CAP, pos, base);
    pos = append_wstr(dir_path, PATH_CAP, pos, L"\\TptBrowser");
    if (pos >= PATH_CAP || !ensure_dir_exists(dir_path)) {
        return NULL;
    }
    pos = append_wstr(dir_path, PATH_CAP, pos, WEBVIEW2_SUBDIR);
    if (pos >= PATH_CAP || !ensure_dir_exists(dir_path)) {
        return NULL;
    }

    size_t dll_pos = append_wstr(dll_path, PATH_CAP, 0, dir_path);
    dll_pos = append_wstr(dll_path, PATH_CAP, dll_pos, L"\\WebView2Loader.dll");
    if (dll_pos >= PATH_CAP) {
        return NULL;
    }

    if (!file_matches_embedded(dll_path)) {
        size_t tmp_pos = append_wstr(tmp_path, PATH_CAP, 0, dll_path);
        tmp_pos = append_wstr(tmp_path, PATH_CAP, tmp_pos, L".");
        tmp_pos = append_hex32(tmp_path, PATH_CAP, tmp_pos, GetCurrentProcessId());
        tmp_pos = append_wstr(tmp_path, PATH_CAP, tmp_pos, L".");
        tmp_pos = append_hex32(tmp_path, PATH_CAP, tmp_pos, GetCurrentThreadId());
        tmp_pos = append_wstr(tmp_path, PATH_CAP, tmp_pos, L".tmp");
        if (tmp_pos >= PATH_CAP) {
            return NULL;
        }

        HANDLE h = CreateFileW(
            tmp_path,
            GENERIC_WRITE,
            0,
            NULL,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            NULL
        );
        if (h == INVALID_HANDLE_VALUE) {
            return NULL;
        }
        DWORD total = 0;
        DWORD target = (DWORD)sizeof(WEBVIEW2_LOADER_BYTES);
        int write_ok = 1;
        while (total < target) {
            DWORD written = 0;
            if (!WriteFile(h, WEBVIEW2_LOADER_BYTES + total, target - total, &written, NULL) || written == 0) {
                write_ok = 0;
                break;
            }
            total += written;
        }
        CloseHandle(h);
        if (!write_ok || total != target) {
            DeleteFileW(tmp_path);
            return NULL;
        }

        if (!MoveFileExW(tmp_path, dll_path, 0)) {
            if (!file_matches_embedded(dll_path)) {
                if (!MoveFileExW(tmp_path, dll_path, MOVEFILE_REPLACE_EXISTING)) {
                    DeleteFileW(tmp_path);
                    if (!file_matches_embedded(dll_path)) {
                        return NULL;
                    }
                }
            } else {
                DeleteFileW(tmp_path);
            }
        }
    }

    if (!file_matches_embedded(dll_path)) {
        return NULL;
    }
    return LoadLibraryW(dll_path);
}

static BOOL CALLBACK init_webview2_loader(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    HMODULE mod = try_extract_and_load(L"LOCALAPPDATA");
    if (!mod) {
        mod = try_extract_and_load(L"TEMP");
    }
    g_loader_mod = mod;
    return TRUE;
}

static HMODULE get_webview2_loader(void) {
    InitOnceExecuteOnce(&g_loader_once, init_webview2_loader, NULL, NULL);
    return g_loader_mod;
}

static HRESULT err_mod_not_found(void) {
    return (HRESULT)0x8007007EL;
}

typedef HRESULT (WINAPI *PFN_CreateCoreWebView2EnvironmentWithOptions)(
    PCWSTR, PCWSTR, void *, void *);
typedef HRESULT (WINAPI *PFN_CreateCoreWebView2Environment)(void *);
typedef HRESULT (WINAPI *PFN_GetAvailableCoreWebView2BrowserVersionString)(
    PCWSTR, LPWSTR *);
typedef HRESULT (WINAPI *PFN_GetAvailableCoreWebView2BrowserVersionStringWithOptions)(
    PCWSTR, void *, LPWSTR *);
typedef HRESULT (WINAPI *PFN_CompareBrowserVersions)(PCWSTR, PCWSTR, int *);

HRESULT WINAPI CreateCoreWebView2EnvironmentWithOptions(
    PCWSTR browserExecutableFolder,
    PCWSTR userDataFolder,
    void *environmentOptions,
    void *environmentCreatedHandler
) {
    HMODULE mod = get_webview2_loader();
    if (!mod) return err_mod_not_found();
    PFN_CreateCoreWebView2EnvironmentWithOptions fn =
        (PFN_CreateCoreWebView2EnvironmentWithOptions)(uintptr_t)GetProcAddress(
            mod, "CreateCoreWebView2EnvironmentWithOptions");
    if (!fn) return err_mod_not_found();
    return fn(browserExecutableFolder, userDataFolder, environmentOptions, environmentCreatedHandler);
}

HRESULT WINAPI CreateCoreWebView2Environment(void *environmentCreatedHandler) {
    HMODULE mod = get_webview2_loader();
    if (!mod) return err_mod_not_found();
    PFN_CreateCoreWebView2Environment fn =
        (PFN_CreateCoreWebView2Environment)(uintptr_t)GetProcAddress(
            mod, "CreateCoreWebView2Environment");
    if (!fn) return err_mod_not_found();
    return fn(environmentCreatedHandler);
}

HRESULT WINAPI GetAvailableCoreWebView2BrowserVersionString(
    PCWSTR browserExecutableFolder,
    LPWSTR *versionInfo
) {
    HMODULE mod = get_webview2_loader();
    if (!mod) return err_mod_not_found();
    PFN_GetAvailableCoreWebView2BrowserVersionString fn =
        (PFN_GetAvailableCoreWebView2BrowserVersionString)(uintptr_t)GetProcAddress(
            mod, "GetAvailableCoreWebView2BrowserVersionString");
    if (!fn) return err_mod_not_found();
    return fn(browserExecutableFolder, versionInfo);
}

HRESULT WINAPI GetAvailableCoreWebView2BrowserVersionStringWithOptions(
    PCWSTR browserExecutableFolder,
    void *environmentOptions,
    LPWSTR *versionInfo
) {
    HMODULE mod = get_webview2_loader();
    if (!mod) return err_mod_not_found();
    PFN_GetAvailableCoreWebView2BrowserVersionStringWithOptions fn =
        (PFN_GetAvailableCoreWebView2BrowserVersionStringWithOptions)(uintptr_t)GetProcAddress(
            mod, "GetAvailableCoreWebView2BrowserVersionStringWithOptions");
    if (!fn) return err_mod_not_found();
    return fn(browserExecutableFolder, environmentOptions, versionInfo);
}

HRESULT WINAPI CompareBrowserVersions(
    PCWSTR version1,
    PCWSTR version2,
    int *result
) {
    HMODULE mod = get_webview2_loader();
    if (!mod) return err_mod_not_found();
    PFN_CompareBrowserVersions fn =
        (PFN_CompareBrowserVersions)(uintptr_t)GetProcAddress(mod, "CompareBrowserVersions");
    if (!fn) return err_mod_not_found();
    return fn(version1, version2, result);
}
"#,
    );
    code
}

fn build_gnu_webview2_shim(dll_source: &Path, src_dlls: &[PathBuf], out_dir: &Path) {
    let Ok(dll_bytes) = fs::read(dll_source) else {
        return;
    };
    let shim_c = out_dir.join("webview2_loader_shim.c");
    let shim_o = out_dir.join("webview2_loader_shim.o");
    let shim_a = out_dir.join("libWebView2Loader.dll.a");

    let c_source = generate_webview2_shim_c(&dll_bytes);
    let source_changed = fs::read_to_string(&shim_c)
        .map(|existing| existing != c_source)
        .unwrap_or(true);

    if source_changed || !shim_o.is_file() {
        if fs::write(&shim_c, &c_source).is_err() {
            return;
        }
        let cc = env::var("CC").unwrap_or_else(|_| "gcc".to_string());
        let ok = Command::new(cc)
            .args(["-O2", "-c"])
            .arg(&shim_c)
            .arg("-o")
            .arg(&shim_o)
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            return;
        }
    }

    if source_changed || !shim_a.is_file() {
        let _ = fs::remove_file(&shim_a);
        let ar = env::var("AR").unwrap_or_else(|_| "ar".to_string());
        let ok = Command::new(ar)
            .arg("crs")
            .arg(&shim_a)
            .arg(&shim_o)
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            return;
        }
    }

    let out_lib = out_dir.join("WebView2Loader.dll.lib");
    if fs::copy(&shim_a, &out_lib).is_ok() {
        println!("cargo:rustc-link-search=native={}", out_dir.display());
    }

    for dll in src_dlls {
        if let Some(lib_dir) = dll.parent() {
            let dest_lib = lib_dir.join("WebView2Loader.dll.lib");
            let _ = fs::copy(&shim_a, &dest_lib);
        }
    }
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
        let status = Command::new("windres")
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

    let Some((build_dir, profile_dir)) = find_build_and_profile_dirs(&out_dir) else {
        return;
    };

    // Cargo can run this build script concurrently with `webview2-com-sys`'s build script on a clean build.
    let mut src_dlls = find_webview2_loader_dlls(&build_dir);
    for _ in 0..60 {
        let ready = !src_dlls.is_empty()
            && src_dlls.iter().all(|dll| {
                dll.parent()
                    .is_some_and(|p| p.join("WebView2LoaderStatic.lib").is_file())
            });
        if ready {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        src_dlls = find_webview2_loader_dlls(&build_dir);
    }

    let manifest_dir = env::var("CARGO_MANIFEST_DIR").ok().map(PathBuf::from);
    let dll_source = src_dlls.first().cloned().or_else(|| {
        manifest_dir
            .as_ref()
            .map(|m| m.join("WebView2Loader.dll"))
            .filter(|p| p.is_file())
    });

    if let Some(dll_src) = dll_source.as_deref() {
        let dest_dll = profile_dir.join("WebView2Loader.dll");
        if dll_src != dest_dll {
            let _ = fs::copy(dll_src, &dest_dll);
        }
        if let Some(manifest_dll) = manifest_dir.as_ref().map(|m| m.join("WebView2Loader.dll")) {
            if dll_src != manifest_dll {
                let _ = fs::copy(dll_src, &manifest_dll);
            }
        }
        if target_env == "gnu" {
            build_gnu_webview2_shim(dll_src, &src_dlls, &out_dir);
        }
    }
}
