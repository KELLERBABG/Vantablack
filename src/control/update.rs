use super::*;

pub fn is_newer_version(latest: &str, current: &str) -> bool {
    let parse_parts = |s: &str| -> Vec<u32> {
        s.trim_start_matches('v')
            .split('.')
            .filter_map(|p| p.parse::<u32>().ok())
            .collect()
    };
    let l_parts = parse_parts(latest);
    let c_parts = parse_parts(current);
    let len = l_parts.len().max(c_parts.len());
    for i in 0..len {
        let l = l_parts.get(i).copied().unwrap_or(0);
        let c = c_parts.get(i).copied().unwrap_or(0);
        if l > c {
            return true;
        }
        if l < c {
            return false;
        }
    }
    false
}

/// Public key that signs release installers, pinned at build time from
/// `VANTABLACK_UPDATE_PUBKEY` (hex or base64, 32 bytes). A release binary must
/// be built with it set; a binary without one refuses to self-update (G17).
pub const UPDATE_PUBKEY: Option<&str> = option_env!("VANTABLACK_UPDATE_PUBKEY");

const UNSIGNED_UPDATE: &str = "This build has no update signing key, so it cannot verify the \
installer. The update is unsigned: download it from the release page and install it manually. \
Set VANTABLACK_UPDATE_PUBKEY at build time, or GHOST_UPDATE_PUBKEY at run time, to enable \
self-update.";

/// The trusted key, if this build or process has one. Compile-time pins first,
/// runtime override second, nothing last.
fn update_signing_key() -> Option<String> {
    let pinned = UPDATE_PUBKEY
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(str::to_string);
    pinned.or_else(|| {
        std::env::var("GHOST_UPDATE_PUBKEY")
            .ok()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
    })
}

/// Path of the detached signature kept beside the staged installer, so that
/// `apply_github_update` re-verifies the pair instead of trusting a file that
/// another process may have replaced since it was downloaded.
fn staged_signature_path(installer: &std::path::Path) -> std::path::PathBuf {
    let mut name = installer.file_name().unwrap_or_default().to_os_string();
    name.push(".sig");
    installer.with_file_name(name)
}

/// Read a staged installer and verify it against its detached signature.
fn verify_staged_installer(installer: &std::path::Path) -> Result<Vec<u8>, String> {
    let key = update_signing_key().ok_or_else(|| UNSIGNED_UPDATE.to_string())?;
    let bytes =
        std::fs::read(installer).map_err(|e| format!("Staged installer unreadable: {e}"))?;
    let sig_path = staged_signature_path(installer);
    let sig_text = std::fs::read_to_string(&sig_path)
        .map_err(|e| format!("Installer signature {} unreadable: {e}", sig_path.display()))?;
    verify_update_signature(&bytes, &sig_text, &key)?;
    Ok(bytes)
}

pub async fn check_github_update() -> Result<serde_json::Value, String> {
    let client = reqwest::Client::builder()
        .user_agent("Vantablack-Updater/0.8")
        .timeout(Duration::from_secs(6))
        .build()
        .map_err(|e| e.to_string())?;

    let res = client
        .get("https://api.github.com/repos/KELLERBABG/Vantablack/releases/latest")
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if !res.status().is_success() {
        return Err(format!("GitHub API returned HTTP {}", res.status()));
    }

    let json: serde_json::Value = res.json().await.map_err(|e| e.to_string())?;
    let tag = json
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let current = env!("CARGO_PKG_VERSION");
    let has_update = is_newer_version(&tag, current);

    let mut exe_url = String::new();
    let mut exe_name = String::new();
    let mut zip_url = String::new();
    let mut apk_url = String::new();
    let mut assets_seen: Vec<(String, String)> = Vec::new();

    if let Some(assets) = json.get("assets").and_then(|a| a.as_array()) {
        for asset in assets {
            if let (Some(name), Some(url)) = (
                asset.get("name").and_then(|n| n.as_str()),
                asset.get("browser_download_url").and_then(|u| u.as_str()),
            ) {
                assets_seen.push((name.to_string(), url.to_string()));
                if name.ends_with(".exe") && (name.contains("setup") || name.starts_with("ggn-")) {
                    exe_url = url.to_string();
                    exe_name = name.to_string();
                } else if name.ends_with(".zip") && name.contains("windows") {
                    zip_url = url.to_string();
                } else if name.ends_with(".apk") {
                    apk_url = url.to_string();
                }
            }
        }
    }

    // Only the signature that belongs to the chosen installer counts: a `.sig`
    // for another asset proves nothing about the bytes the updater will run.
    let sig_url = if exe_name.is_empty() {
        String::new()
    } else {
        let wanted = format!("{exe_name}.sig");
        assets_seen
            .iter()
            .find(|(name, _)| *name == wanted)
            .map(|(_, url)| url.clone())
            .unwrap_or_default()
    };

    Ok(serde_json::json!({
        "current_version": current,
        "latest_version": tag.trim_start_matches('v'),
        "tag_name": tag,
        "update_available": has_update,
        "html_url": json.get("html_url").and_then(|u| u.as_str()).unwrap_or(""),
        "release_notes": json.get("body").and_then(|b| b.as_str()).unwrap_or(""),
        "published_at": json.get("published_at").and_then(|p| p.as_str()).unwrap_or(""),
        "windows_setup_url": exe_url,
        "windows_setup_sig_url": sig_url,
        "windows_zip_url": zip_url,
        "android_apk_url": apk_url,
    }))
}

pub async fn download_github_update() -> Result<String, String> {
    // Refuse before spending bandwidth: a build with no key can never verify
    // the result, and a missing signature is a missing check, not a warning.
    let key = update_signing_key().ok_or_else(|| UNSIGNED_UPDATE.to_string())?;

    let update_info = check_github_update().await?;
    let setup_url = update_info
        .get("windows_setup_url")
        .and_then(|u| u.as_str())
        .filter(|u| !u.is_empty())
        .ok_or_else(|| "No Windows installer (.exe) found in release".to_string())?;
    let sig_url = update_info
        .get("windows_setup_sig_url")
        .and_then(|u| u.as_str())
        .filter(|u| !u.is_empty())
        .ok_or_else(|| {
            "The release has no .exe.sig asset, so the installer cannot be verified.\
             Refusing to download it."
                .to_string()
        })?;

    let client = reqwest::Client::builder()
        .user_agent("Vantablack-Updater/0.8")
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .get(setup_url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("Download failed: HTTP {}", resp.status()));
    }

    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;

    let sig_resp = client
        .get(sig_url)
        .send()
        .await
        .map_err(|e| format!("Signature download failed: {e}"))?;
    if !sig_resp.status().is_success() {
        return Err(format!(
            "Signature download failed: HTTP {}",
            sig_resp.status()
        ));
    }
    let sig_text = sig_resp
        .text()
        .await
        .map_err(|e| format!("Signature body unreadable: {e}"))?;

    // Verify the exact bytes in memory, before anything lands on disk.
    verify_update_signature(&bytes, &sig_text, &key)?;

    let temp_installer = std::env::temp_dir().join("vantablack-latest-setup.exe");
    std::fs::write(&temp_installer, &bytes).map_err(|e| e.to_string())?;
    std::fs::write(staged_signature_path(&temp_installer), &sig_text)
        .map_err(|e| format!("Could not stage the installer signature: {e}"))?;
    Ok("Update downloaded and verified".to_string())
}

pub async fn apply_github_update() -> Result<String, String> {
    let temp_installer = std::env::temp_dir().join("vantablack-latest-setup.exe");

    // Re-verify the staged pair. A temp file is not evidence: another process
    // may have replaced it, and a signature checked an hour ago says nothing
    // about the bytes that /VERYSILENT is about to execute.
    if verify_staged_installer(&temp_installer).is_err() {
        let _ = std::fs::remove_file(&temp_installer);
        let _ = std::fs::remove_file(staged_signature_path(&temp_installer));
        download_github_update().await?;
        // Check the fresh pair again: `download` verified an in-memory copy.
        verify_staged_installer(&temp_installer).map_err(|e| {
            format!("Downloaded installer failed verification and will not run: {e}")
        })?;
    }

    #[cfg(windows)]
    {
        const PS_UPDATE_SCRIPT: &str = "$ErrorActionPreference = 'SilentlyContinue'; \
             Start-Sleep -Milliseconds 900; \
             $inst = $env:VB_INSTALLER; \
             $cur = $env:VB_CURRENT; \
             $installed = Join-Path $env:LOCALAPPDATA 'Programs\\GlobalGhostNet\\ggn.exe'; \
             if ($inst -and (Test-Path -LiteralPath $inst)) { \
                 Start-Process -FilePath $inst -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/CLOSEAPPLICATIONS' -Wait; \
             }; \
             if ((Test-Path -LiteralPath $installed) -and $cur -and ($cur -ne $installed)) { \
                 Copy-Item -LiteralPath $installed -Destination $cur -Force; \
             }; \
             $target = if ($cur -and (Test-Path -LiteralPath $cur)) { $cur } elseif (Test-Path -LiteralPath $installed) { $installed } else { $null }; \
             if ($target) { Start-Process -FilePath $target }";

        let installer_path = temp_installer.to_string_lossy().to_string();
        let current_exe = std::env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        std::process::Command::new("powershell")
            .env("VB_INSTALLER", &installer_path)
            .env("VB_CURRENT", &current_exe)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                PS_UPDATE_SCRIPT,
            ])
            .spawn()
            .map_err(|e| e.to_string())?;

        tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(450)).await;
            std::process::exit(0);
        });
    }

    #[cfg(not(windows))]
    {
        Err("Silent self-update is currently supported on Windows".to_string())
    }

    #[cfg(windows)]
    Ok("Installer launched silently. Vantablack is restarting...".to_string())
}
