fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(&["offline_bridge_info"])),
    )
    .expect("offline desktop build configuration invalid");
}
