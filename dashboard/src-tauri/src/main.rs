// One explicitly scoped, constant read-only command. No controller,
// token, filesystem, process, network or service operations.
#[tauri::command]
fn offline_bridge_info(webview: tauri::WebviewWindow) -> Result<&'static str, &'static str> {
    if webview.label() != "main" {
        return Err("offline bridge unavailable");
    }
    Ok("cifleet-offline-bridge-v1")
}
fn main() {
    let result = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![offline_bridge_info])
        .setup(|app| {
            tauri::WebviewWindowBuilder::new(
                app,
                "main",
                tauri::WebviewUrl::App("index.html".into()),
            )
            .title("CI Fleet — 離線診斷")
            .inner_size(1100.0, 760.0)
            .min_inner_size(360.0, 480.0)
            .devtools(false)
            .on_navigation(|url| {
                // App origin differs between Unix and Windows WebViews.
                let local = if cfg!(target_os = "windows") {
                    url.scheme() == "http" && url.host_str() == Some("tauri.localhost")
                } else {
                    url.scheme() == "tauri" && url.host_str() == Some("localhost")
                };
                local && url.port().is_none()
                    && url.username().is_empty() && url.password().is_none()
                    && matches!(url.path(), "/" | "/index.html")
                    && url.query().is_none() && url.fragment().is_none()
            })
            .on_new_window(|_, _| tauri::webview::NewWindowResponse::Deny)
            .build()?;
            Ok(())
        })
        .run(tauri::generate_context!());
    if result.is_err() {
        eprintln!("Offline desktop unavailable");
        std::process::exit(1);
    }
}
