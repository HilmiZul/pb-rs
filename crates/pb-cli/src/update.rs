//! `pocketbase update` (`plugins/update` in the Go reference).
//!
//! The reference binary fetches its releases from the PocketBase BugStage
//! instance. This port ships its own binaries, so the same flow is pointed at
//! the `HilmiZul/pb-rs` GitHub releases instead:
//!
//! * compare `PB_RS_VERSION` with the latest release tag;
//! * pick `pocketbase-rs_<version>_<os>_<arch>.zip`;
//! * download and safely extract it under `pb_data/.pb_temp_to_delete`;
//! * replace the running executable (with a revert on failure);
//! * optionally create `pb_data/backups/@update_<tag>.zip`.

use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;

const REPOSITORY: &str = "HilmiZul/pb-rs";
const GITHUB_API: &str = "https://api.github.com";

/// The version of the port itself (not the PocketBase compatibility version).
pub const PORT_VERSION: &str = env!("PB_RS_VERSION");

#[derive(Debug, Deserialize)]
struct Release {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    assets: Vec<Asset>,
}

#[derive(Debug, Clone, Deserialize)]
struct Asset {
    name: String,
    #[serde(default)]
    browser_download_url: String,
}

pub fn run(data_dir: &Path, with_backup: bool) -> Result<()> {
    let mut need_confirm = false;

    if is_maybe_running_in_docker() {
        need_confirm = true;
        yellow("NB! It seems that you are in a Docker container.");
        yellow(
            "The update command may not work as expected in this context because usually the version of the app is managed by the container image itself.",
        );
    } else if is_maybe_running_in_nixos() {
        need_confirm = true;
        yellow("NB! It seems that you are in a NixOS.");
        yellow(
            "Due to the non-standard filesystem implementation of the environment, the update command may not work as expected.",
        );
    }

    if need_confirm && !yes_no_prompt("Do you want to proceed with the update?", false) {
        println!("The command has been cancelled.");
        return Ok(());
    }

    update(data_dir, with_backup)
}

fn update(data_dir: &Path, with_backup: bool) -> Result<()> {
    yellow("Fetching release information...");

    let latest = fetch_latest_release()?;

    let current = PORT_VERSION.trim();
    if compare_versions(strip_v(current), strip_v(&latest.tag_name)) <= 0 {
        green(&format!("You already have the latest version {current}."));
        return Ok(());
    }

    let suffix = archive_suffix(std::env::consts::OS, std::env::consts::ARCH)
        .ok_or_else(|| anyhow!("unsupported platform"))?;
    let asset = find_asset(&latest, suffix)
        .ok_or_else(|| anyhow!("failed to find release file ending with {suffix:?}"))?;

    let filename = Path::new(&asset.name)
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("invalid release asset name {:?}", asset.name))?
        .to_string();

    let release_dir = data_dir.join(".pb_temp_to_delete");
    let _ = fs::remove_dir_all(&release_dir);
    fs::create_dir_all(&release_dir)
        .with_context(|| format!("create release dir {}", release_dir.display()))?;

    let result = update_from_asset(
        data_dir,
        &release_dir,
        &latest,
        asset,
        &filename,
        with_backup,
    );

    // `defer os.RemoveAll(releaseDir)` in the reference implementation.
    let _ = fs::remove_dir_all(&release_dir);

    result
}

fn update_from_asset(
    data_dir: &Path,
    release_dir: &Path,
    latest: &Release,
    asset: &Asset,
    filename: &str,
    with_backup: bool,
) -> Result<()> {
    let asset_zip = release_dir.join(filename);

    yellow(&format!("Downloading {filename}..."));
    download_file(&asset.browser_download_url, &asset_zip)?;

    yellow(&format!("Extracting {filename}..."));
    let extract_dir = release_dir.join(format!("extracted_{filename}"));
    extract_zip(&asset_zip, &extract_dir)?;

    yellow("Replacing the executable...");

    let old_exec = std::env::current_exe().context("locate the current executable")?;
    let renamed_old_exec = with_old_suffix(&old_exec);
    let new_exec = find_extracted_executable(&extract_dir)?;
    ensure_executable(&new_exec, &old_exec)?;

    // Rename the current executable first so the new one can take its place.
    fs::rename(&old_exec, &renamed_old_exec).with_context(|| {
        format!(
            "failed to rename the current executable {}",
            old_exec.display()
        )
    })?;

    let revert = || {
        if let Err(err) = fs::rename(&renamed_old_exec, &old_exec) {
            eprintln!(
                "Failed to revert executable ({} -> {}): {err}",
                renamed_old_exec.display(),
                old_exec.display()
            );
        }
    };

    if let Err(err) = fs::rename(&new_exec, &old_exec) {
        revert();
        return Err(err).context("failed replacing the executable");
    }

    if with_backup {
        yellow("Creating pb_data backup...");
        if let Err(err) = create_backup(data_dir, &latest.tag_name) {
            revert();
            return Err(err);
        }
    }

    let _ = fs::remove_file(&renamed_old_exec);

    if !latest.body.trim().is_empty() {
        println!();
        cyan(&format!("{} release notes:", latest.tag_name));
        cyan(latest.body.trim());
        println!();
    }

    hi_black("---");
    println!();
    green("Update completed successfully! You can start the executable as usual.");
    println!();

    Ok(())
}

fn create_backup(data_dir: &Path, tag: &str) -> Result<()> {
    let conn = crate::bootstrap(data_dir)?;
    let aux = pb_core::db::open(&data_dir.join(pb_core::AUX_DB)).ok();
    let name = format!("@update_{tag}.zip");

    pb_api::backups::create_backup_at(data_dir, &conn, aux.as_ref(), &name)
        .map_err(|err| anyhow!("failed to create backup: {err}"))?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Release fetching
// ---------------------------------------------------------------------------

fn fetch_latest_release() -> Result<Release> {
    let url = format!("{GITHUB_API}/repos/{REPOSITORY}/releases/latest");
    let mut response = http_get(&url)?;

    let status = response.status().as_u16();
    let body = response
        .body_mut()
        .read_to_vec()
        .context("read release response")?;

    if status >= 400 {
        bail!(
            "({status}) failed to fetch latest releases:\n{}",
            String::from_utf8_lossy(&body)
        );
    }

    serde_json::from_slice(&body).context("decode latest release")
}

fn download_file(url: &str, dest: &Path) -> Result<()> {
    if url.is_empty() {
        bail!("release asset is missing a download URL");
    }

    let mut response = http_get(url)?;
    let status = response.status().as_u16();
    if status >= 400 {
        bail!("({status}) failed to send download file request");
    }

    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create dir {}", parent.display()))?;
    }

    let mut file = fs::File::create(dest).with_context(|| format!("create {}", dest.display()))?;
    let mut reader = response.body_mut().as_reader();
    io::copy(&mut reader, &mut file).with_context(|| format!("download {url}"))?;
    Ok(())
}

fn http_get(url: &str) -> Result<ureq::http::Response<ureq::Body>> {
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(120)))
        .build()
        .new_agent();

    agent
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", format!("pb-rs/{}", PORT_VERSION))
        .call()
        .with_context(|| format!("GET {url}"))
}

// ---------------------------------------------------------------------------
// Archive helpers
// ---------------------------------------------------------------------------

/// Returns the asset filename suffix for a Rust `(os, arch)` pair.
///
/// `std::env::consts::OS` reports `"macos"` for macOS builds, while the release
/// archives (and GitHub's runner names) use `"darwin"`. Both spellings must map
/// to the same asset, otherwise `update` fails with "unsupported platform".
fn archive_suffix(os: &str, arch: &str) -> Option<&'static str> {
    match (os, arch) {
        ("linux", "x86_64" | "amd64") => Some("_linux_amd64.zip"),
        ("linux", "aarch64" | "arm64") => Some("_linux_arm64.zip"),
        ("macos" | "darwin", "x86_64" | "amd64") => Some("_darwin_amd64.zip"),
        ("macos" | "darwin", "aarch64" | "arm64") => Some("_darwin_arm64.zip"),
        ("windows", "x86_64" | "amd64") => Some("_windows_amd64.zip"),
        ("windows", "aarch64" | "arm64") => Some("_windows_arm64.zip"),
        _ => None,
    }
}

fn find_asset<'a>(release: &'a Release, suffix: &str) -> Option<&'a Asset> {
    release
        .assets
        .iter()
        .find(|asset| asset.name.ends_with(suffix))
}

/// Extracts an archive after rejecting absolute and parent-traversal paths.
fn extract_zip(zip_path: &Path, dest: &Path) -> Result<()> {
    let file = fs::File::open(zip_path).with_context(|| format!("open {}", zip_path.display()))?;
    let mut archive = zip::ZipArchive::new(file).context("read release archive")?;

    fs::create_dir_all(dest).with_context(|| format!("create {}", dest.display()))?;

    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).context("read archive entry")?;
        let Some(relative) = entry.enclosed_name() else {
            bail!("release archive contains an unsafe path: {}", entry.name());
        };
        let out_path = dest.join(relative);

        if entry.is_dir() {
            fs::create_dir_all(&out_path)
                .with_context(|| format!("create {}", out_path.display()))?;
            continue;
        }

        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }

        let mut out_file = fs::File::create(&out_path)
            .with_context(|| format!("create {}", out_path.display()))?;
        io::copy(&mut entry, &mut out_file)
            .with_context(|| format!("extract {}", out_path.display()))?;
        drop(out_file);

        // `File::create` uses 0644 regardless of the archive metadata, which
        // would leave the freshly extracted `pocketbase` binary non-executable
        // after a self-update. Restore the mode stored in the zip entry.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mode = entry.unix_mode().unwrap_or(0o644) & 0o777;
            fs::set_permissions(&out_path, fs::Permissions::from_mode(mode))
                .with_context(|| format!("set permissions on {}", out_path.display()))?;
        }
    }

    Ok(())
}

/// Makes the replacement executable runnable, preserving the current mode when
/// it already has execute bits (and falling back to 0755 otherwise).
#[cfg(unix)]
fn ensure_executable(path: &Path, old_exec: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let old_mode = fs::metadata(old_exec)
        .map(|meta| meta.permissions().mode() & 0o777)
        .unwrap_or(0o755);
    let mode = if old_mode & 0o111 == 0 {
        0o755
    } else {
        old_mode
    };

    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("set permissions on {}", path.display()))
}

#[cfg(not(unix))]
fn ensure_executable(_path: &Path, _old_exec: &Path) -> Result<()> {
    Ok(())
}

fn find_extracted_executable(extract_dir: &Path) -> Result<PathBuf> {
    let candidates = if cfg!(windows) {
        ["pocketbase.exe", "pocketbase-rs.exe"]
    } else {
        ["pocketbase", "pocketbase-rs"]
    };

    for name in candidates {
        let path = extract_dir.join(name);
        if path.is_file() {
            return Ok(path);
        }
    }

    bail!(
        "the executable in the extracted path is missing or it is inaccessible: {}",
        extract_dir.display()
    )
}

fn with_old_suffix(path: &Path) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(".old");
    PathBuf::from(value)
}

// ---------------------------------------------------------------------------
// Version comparison (exact port of `compareVersions`)
// ---------------------------------------------------------------------------

/// Returns `1` when `b` is newer, `-1` when `a` is newer, and `0` when equal.
fn compare_versions(a: &str, b: &str) -> i32 {
    let a_split: Vec<&str> = a.split('.').collect();
    let b_split: Vec<&str> = b.split('.').collect();
    let limit = a_split.len().max(b_split.len());

    for i in 0..limit {
        let x = a_split
            .get(i)
            .and_then(|part| part.parse::<i64>().ok())
            .unwrap_or(0);
        let y = b_split
            .get(i)
            .and_then(|part| part.parse::<i64>().ok())
            .unwrap_or(0);

        if x < y {
            return 1; // b is newer
        }
        if x > y {
            return -1; // a is newer
        }
    }

    0
}

fn strip_v(value: &str) -> &str {
    value.trim().strip_prefix('v').unwrap_or(value.trim())
}

// ---------------------------------------------------------------------------
// Terminal helpers
// ---------------------------------------------------------------------------

fn color_enabled() -> bool {
    io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

fn paint(code: &str, text: &str) -> String {
    if color_enabled() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

fn yellow(text: &str) {
    println!("{}", paint("33", text));
}

fn green(text: &str) {
    println!("{}", paint("32", text));
}

fn cyan(text: &str) {
    println!("{}", paint("36", text));
}

fn hi_black(text: &str) {
    println!("{}", paint("90", text));
}

fn yes_no_prompt(message: &str, fallback: bool) -> bool {
    let options = if fallback { "Y/n" } else { "y/N" };
    let stdin = io::stdin();

    loop {
        eprint!("{message} ({options}) ");
        let _ = io::stderr().flush();

        let mut line = String::new();
        if stdin.read_line(&mut line).is_err() {
            return fallback;
        }

        match line.trim().to_lowercase().as_str() {
            "" => return fallback,
            "y" | "yes" => return true,
            "n" | "no" => return false,
            _ => {}
        }
    }
}

fn is_maybe_running_in_docker() -> bool {
    Path::new("/.dockerenv").exists()
}

fn is_maybe_running_in_nixos() -> bool {
    Path::new("/etc/NIXOS").exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_versions_matches_the_reference() {
        let scenarios = [
            ("", "", 0),
            ("0", "", 0),
            ("1", "1.0.0", 0),
            ("1.1", "1.1.0", 0),
            ("1.1", "1.1.1", 1),
            ("1.1", "1.0.1", -1),
            ("1.0", "1.0.1", 1),
            ("1.10", "1.9", -1),
            ("1.2", "1.12", 1),
            ("3.2", "1.6", -1),
            ("0.0.2", "0.0.1", -1),
            ("0.16.2", "0.17.0", 1),
            ("1.15.0", "0.16.1", -1),
            ("1.2.9", "1.2.10", 1),
            ("3.2", "4.0", 1),
            ("3.2.4", "3.2.3", -1),
        ];

        for (a, b, expected) in scenarios {
            assert_eq!(compare_versions(a, b), expected, "{a} vs {b}");
        }
    }

    #[test]
    fn archive_suffix_supports_the_release_matrix() {
        assert_eq!(
            archive_suffix("macos", "aarch64"),
            Some("_darwin_arm64.zip")
        );
        assert_eq!(
            archive_suffix("macos", "x86_64"),
            Some("_darwin_amd64.zip")
        );
        assert_eq!(
            archive_suffix("darwin", "aarch64"),
            Some("_darwin_arm64.zip")
        );
        assert_eq!(
            archive_suffix("darwin", "x86_64"),
            Some("_darwin_amd64.zip")
        );
        assert_eq!(archive_suffix("linux", "aarch64"), Some("_linux_arm64.zip"));
        assert_eq!(archive_suffix("linux", "x86_64"), Some("_linux_amd64.zip"));
        assert_eq!(
            archive_suffix("windows", "aarch64"),
            Some("_windows_arm64.zip")
        );
        assert_eq!(
            archive_suffix("windows", "x86_64"),
            Some("_windows_amd64.zip")
        );
        assert_eq!(archive_suffix("freebsd", "x86_64"), None);
    }

    #[test]
    fn archive_suffix_accepts_the_current_platform() {
        // Regression guard for the 0.2.0 release: on macOS the compile-time OS
        // is "macos", which previously returned None.
        assert!(
            archive_suffix(std::env::consts::OS, std::env::consts::ARCH).is_some(),
            "no release asset for {}/{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
    }

    #[test]
    fn find_asset_uses_the_first_matching_suffix() {
        let release = Release {
            tag_name: "v0.2.0".into(),
            body: String::new(),
            assets: vec![
                Asset {
                    name: "pocketbase-rs_0.2.0_linux_amd64.zip".into(),
                    browser_download_url: "a".into(),
                },
                Asset {
                    name: "pocketbase-rs_0.2.0_darwin_arm64.zip".into(),
                    browser_download_url: "b".into(),
                },
            ],
        };

        assert_eq!(
            find_asset(&release, "_darwin_arm64.zip")
                .map(|asset| asset.browser_download_url.as_str()),
            Some("b")
        );
        assert!(find_asset(&release, "_windows_arm64.zip").is_none());
    }

    #[test]
    fn strip_v_removes_a_single_leading_v() {
        assert_eq!(strip_v("v0.2.0"), "0.2.0");
        assert_eq!(strip_v("0.2.0"), "0.2.0");
        assert_eq!(strip_v("  v1.2.3 "), "1.2.3");
    }

    #[test]
    fn extract_zip_writes_entries_and_rejects_traversal() {
        use std::io::Write as _;

        let dir = std::env::temp_dir().join(format!("pb-rs-update-extract-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let zip_path = dir.join("release.zip");
        let mut writer = zip::ZipWriter::new(fs::File::create(&zip_path).unwrap());
        writer
            .start_file(
                "pocketbase",
                zip::write::SimpleFileOptions::default().unix_permissions(0o755),
            )
            .unwrap();
        writer.write_all(b"binary").unwrap();
        writer.finish().unwrap();

        let out = dir.join("out");
        extract_zip(&zip_path, &out).unwrap();
        assert_eq!(fs::read(out.join("pocketbase")).unwrap(), b"binary");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(out.join("pocketbase"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o755, "extracted binary lost its execute bits");
        }

        let unsafe_zip = dir.join("unsafe.zip");
        let mut writer = zip::ZipWriter::new(fs::File::create(&unsafe_zip).unwrap());
        writer
            .start_file("../escape", zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"nope").unwrap();
        writer.finish().unwrap();

        assert!(extract_zip(&unsafe_zip, &dir.join("unsafe-out")).is_err());
        assert!(!dir.join("escape").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
