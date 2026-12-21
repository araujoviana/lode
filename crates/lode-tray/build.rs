use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=resources/lode-tray.manifest");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_os == "windows" && target_env == "msvc" {
        let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
        let raw_path = manifest_dir
            .join("resources")
            .join("lode-tray.manifest")
            .canonicalize()
            .expect("missing resources/lode-tray.manifest");
        let path_str = raw_path.to_string_lossy();
        // `link.exe` rejects verbatim `\\?\` prefixes in `/MANIFESTINPUT:`.
        let clean_path = path_str.strip_prefix(r"\\?\").unwrap_or(&path_str);

        println!("cargo:rustc-link-arg-bin=lode-tray=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bin=lode-tray=/MANIFESTINPUT:{clean_path}");
        println!("cargo:rustc-link-arg-bin=lode-tray=/MANIFESTUAC:NO");
    }
}
