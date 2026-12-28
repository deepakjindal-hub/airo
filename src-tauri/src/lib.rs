use serde::Serialize;

#[derive(Serialize)]
pub struct LocalSystemSummary {
    os: String,
    arch: String,
    family: String,
}

#[tauri::command]
fn get_local_system_summary() -> LocalSystemSummary {
    LocalSystemSummary {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        family: std::env::consts::FAMILY.to_string(),
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![get_local_system_summary])
        .run(tauri::generate_context!())
        .expect("error while running Airo desktop application");
}
