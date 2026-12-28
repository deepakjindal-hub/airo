# Build & Export Airo as a Windows `.exe`

Because AI Studio runs on a Linux sandbox without Rust, MinGW, or Windows build tools, a native Windows `.exe` cannot be compiled inside the workspace directly. Two ready-to-run build options are included in this project:

## Option 1: Cloud Build & Download via GitHub Actions (No Windows tools needed)
1. Click the **GitHub** export button in AI Studio to push this project to a GitHub repository.
2. Open your repository on GitHub → **Actions** tab → select **Build Airo Windows EXE** → **Run workflow** (it also runs automatically on pushes to `main`/`master`).
3. When it finishes, download the compiled Windows files from **Artifacts**:
   - **`Airo-Windows-Setup-EXE`** — NSIS installer (`Airo_1.0.0_x64-setup.exe`)
   - **`Airo-Windows-Portable-EXE`** — Standalone executable (`airo-security.exe`)
   - **`Airo-Windows-MSI`** — Windows Installer package (`Airo_1.0.0_x64_en-US.msi`)

Tagging a release (`git tag v1.0.0 && git push --tags`) also attaches all three installers directly to a GitHub Release.

## Option 2: One-Click Local Build on Windows 10/11
1. Install **Node.js 20+**, **Rust** (`https://rustup.rs`), and **Microsoft C++ Build Tools** (Desktop development with C++ workload).
2. Double-click **`build-windows.bat`** in the project folder.
3. The script installs dependencies, generates `src-tauri/icons/icon.ico` from `public/icon.svg`, compiles the compact Tauri v2 release binary (`opt-level = "z"`, `lto = true`, `strip = true`), and opens the output folder:
   - **Setup `.exe`:** `src-tauri/target/release/bundle/nsis/Airo_1.0.0_x64-setup.exe`
   - **Portable `.exe`:** `src-tauri/target/release/airo-security.exe`
   - **Installer `.msi`:** `src-tauri/target/release/bundle/msi/Airo_1.0.0_x64_en-US.msi`

## Backend Note
Your Gemini API routes run inside `server.ts`. For distributed desktop builds, host `server.ts` separately over HTTPS (e.g., Cloud Run) and point client `fetch()` requests to your deployed API base URL so `GEMINI_API_KEY` stays strictly on the server and is never packaged inside the Windows `.exe`.
