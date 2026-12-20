//! Tells the human that a call is waiting, so an agent is never left stuck on an unseen approval.
//!
//! The message contains only the (cleaned) tool name, never the arguments: those can hold secrets
//! or injected text. All text reaches the helper program through environment variables or separate
//! arguments, never spliced into a script, so a hostile tool name cannot run anything.

use std::process::{Command, Stdio};

/// Title and body for the notification. Control characters are dropped and the name is shortened.
pub fn message(tool: &str, waiting: usize) -> (String, String) {
    // No control or direction-changing characters (a name could otherwise be shown reversed) and
    // no markup characters (some Linux notification servers render them).
    let clean: String = tool
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(*c as u32, 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x2069 | 0xFEFF | 0x061C)
                && !matches!(c, '<' | '>' | '&')
        })
        .take(60)
        .collect();
    let clean = if clean.trim().is_empty() { "a tool".to_string() } else { clean };
    let body = if waiting <= 1 {
        format!("The agent wants to run `{clean}`. Click to review.")
    } else {
        format!("{waiting} calls are waiting, latest: `{clean}`. Click to review.")
    };
    ("AgentLeash needs your approval".to_string(), body)
}

#[cfg(windows)]
const TOAST_PS: &str = r#"
$ErrorActionPreference = 'Stop'
[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
$e = { param($s) [System.Security.SecurityElement]::Escape($s) }
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml("<toast activationType='protocol' launch='$(& $e $env:AL_URL)'><visual><binding template='ToastGeneric'><text>$(& $e $env:AL_TITLE)</text><text>$(& $e $env:AL_BODY)</text></binding></visual></toast>")
$id = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show([Windows.UI.Notifications.ToastNotification]::new($xml))
"#;

/// `%SystemRoot%\<rest>` as an absolute path, so a planted `powershell.exe` or `explorer.exe` in the
/// current folder or earlier on PATH is never run.
#[cfg(windows)]
fn system_file(rest: &str) -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot")
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| "C:\\Windows".into());
    std::path::PathBuf::from(root).join(rest)
}

/// Shows a desktop notification. Fire and forget: failures are ignored and it never blocks.
pub fn desktop(title: &str, body: &str, url: &str) {
    #[cfg(windows)]
    let cmd = Command::new(system_file(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", TOAST_PS])
        .env("AL_TITLE", title)
        .env("AL_BODY", body)
        .env("AL_URL", url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    #[cfg(target_os = "macos")]
    let cmd = Command::new("osascript")
        .args([
            "-e",
            "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run",
            title,
            body,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let cmd = Command::new("notify-send")
        .args([title, &format!("{body}\n{url}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let _ = url;
    if let Ok(mut child) = cmd {
        // Reap it in the background so no zombie is left behind.
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

/// Opens `url` in the default browser. Only ever called with AgentLeash's own loopback address.
pub fn open_browser(url: &str) {
    #[cfg(windows)]
    let cmd = Command::new(system_file("explorer.exe")).arg(url).spawn();
    #[cfg(target_os = "macos")]
    let cmd = Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let cmd = Command::new("xdg-open").arg(url).spawn();
    if let Ok(mut child) = cmd {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}
