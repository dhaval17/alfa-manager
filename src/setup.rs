//! One-click setup that cuts down password prompts.
//!
//! * **Nicer prompt**: copies this binary to a root-owned place and installs
//!   a polkit policy for that copy. pkexec then shows what Alfa Manager wants
//!   instead of a raw command, and remembers the password for a few minutes.
//!   The copy is root-owned so nothing running as you can swap it while the
//!   password is remembered (polkit matches the program by path alone). It
//!   is used only while it matches the running build byte for byte; after a
//!   rebuild the app falls back to the standard prompt until you update it.
//! * **No prompts for card changes and captures**: grants this binary
//!   CAP_NET_ADMIN and CAP_NET_RAW (`setcap`). Rebuilding drops them. The
//!   soft AP still asks: it needs real root.
//!
//! Setup always runs through the standard prompt on *your* binary, never
//! through the installed copy, so a remembered password can't be used to
//! change the setup itself.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::Mutex;

pub const HELPER_DIR: &str = "/usr/local/libexec/alfa-manager";
pub const HELPER_PATH: &str = "/usr/local/libexec/alfa-manager/alfa-manager-helper";
pub const POLICY_PATH: &str = "/usr/share/polkit-1/actions/local.alfa-manager.helper.policy";
const RUNNING: &str = "/proc/self/exe";

const POLICY: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<!-- Installed by Alfa Manager (Settings menu); remove it there too. -->
<policyconfig>
  <vendor>Alfa Manager</vendor>
  <action id="local.alfa-manager.helper">
    <description>Manage the Alfa Wi-Fi card</description>
    <message>Alfa Manager wants to change the Wi-Fi card, capture on it, or run its lab network</message>
    <icon_name>network-wireless</icon_name>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/usr/local/libexec/alfa-manager/alfa-manager-helper</annotate>
  </action>
</policyconfig>
"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prompt {
    Standard,
    Installed,
    /// Installed for another build (e.g. after a rebuild), or half-installed.
    Outdated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caps {
    None,
    /// On the binary, but this process started before they were granted.
    NeedsRestart,
    Active,
    /// Granted to the file but not effective in this process (e.g. a
    /// `nosuid` mount), or only one of the two.
    Partial,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub prompt: Prompt,
    pub caps: Caps,
    pub is_root: bool,
}

pub fn status() -> Status {
    let prompt = match (
        Path::new(HELPER_PATH).exists(),
        Path::new(POLICY_PATH).exists(),
    ) {
        (false, false) => Prompt::Standard,
        (true, true) if installed_matches() => Prompt::Installed,
        _ => Prompt::Outdated,
    };
    let file = std::env::current_exe()
        .ok()
        .and_then(|p| file_caps(&p))
        .unwrap_or(0);
    let want = (1u32 << CAP_NET_ADMIN) | (1 << CAP_NET_RAW);
    let live = crate::privileged::has_net_admin();
    let caps = if file & want == 0 {
        if live { Caps::Active } else { Caps::None }
    } else if file & want != want {
        Caps::Partial
    } else if live {
        Caps::Active
    } else if AT_START.get().is_some_and(|start| start & want != want) {
        Caps::NeedsRestart
    } else {
        Caps::Partial
    };
    // SAFETY: plain syscall.
    let is_root = unsafe { libc::geteuid() } == 0;
    Status {
        prompt,
        caps,
        is_root,
    }
}

/// What pkexec should run: the installed helper when it matches this build,
/// else this binary (standard prompt).
pub fn pkexec_program() -> io::Result<PathBuf> {
    if installed_matches() && Path::new(POLICY_PATH).exists() {
        return Ok(PathBuf::from(HELPER_PATH));
    }
    std::env::current_exe()
}

/// Compare the installed helper with the running binary, cached on the
/// helper's identity so the 30 MB comparison runs once per change.
fn installed_matches() -> bool {
    /// inode, size, mtime, ctime of the installed helper
    type Identity = (u64, u64, i64, u64);
    static CACHE: Mutex<Option<(Identity, bool)>> = Mutex::new(None);
    let Ok(meta) = fs::metadata(HELPER_PATH) else {
        return false;
    };
    let key = (meta.ino(), meta.len(), meta.mtime(), meta.ctime() as u64);
    let mut cache = CACHE.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((k, same)) = *cache
        && k == key
    {
        return same;
    }
    // Only trust a root-owned copy that nobody else can write.
    let safe = meta.uid() == 0 && meta.permissions().mode() & 0o022 == 0;
    let same = safe && files_equal(Path::new(RUNNING), Path::new(HELPER_PATH)).unwrap_or(false);
    *cache = Some((key, same));
    same
}

fn files_equal(a: &Path, b: &Path) -> io::Result<bool> {
    let (mut fa, mut fb) = (File::open(a)?, File::open(b)?);
    if fa.metadata()?.len() != fb.metadata()?.len() {
        return Ok(false);
    }
    let (mut ba, mut bb) = (vec![0u8; 1 << 20], vec![0u8; 1 << 20]);
    loop {
        let n = read_full(&mut fa, &mut ba)?;
        let m = read_full(&mut fb, &mut bb)?;
        if n != m || ba[..n] != bb[..m] {
            return Ok(false);
        }
        if n == 0 {
            return Ok(true);
        }
    }
}

fn read_full(f: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

// linux/capability.h (checked against the C header)
const CAP_NET_ADMIN: u32 = 12;
const CAP_NET_RAW: u32 = 13;
const VFS_CAP_REVISION_MASK: u32 = 0xff00_0000;
const VFS_CAP_REVISION_2: u32 = 0x0200_0000;
const VFS_CAP_REVISION_3: u32 = 0x0300_0000;
const VFS_CAP_FLAGS_EFFECTIVE: u32 = 0x1;

/// Permitted capabilities 0–31 granted to a file with the effective flag
/// set (what `setcap …+ep` does), or None.
fn file_caps(path: &Path) -> Option<u32> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut buf = [0u8; 32];
    // SAFETY: valid NUL-terminated path and attribute name; buf is writable.
    let n = unsafe {
        libc::getxattr(
            c.as_ptr(),
            c"security.capability".as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n < 0 {
        return None;
    }
    parse_file_caps(&buf[..n as usize])
}

fn parse_file_caps(b: &[u8]) -> Option<u32> {
    let word = |i: usize| {
        b.get(i..i + 4)
            .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
    };
    let magic = word(0)?;
    let rev = magic & VFS_CAP_REVISION_MASK;
    let ok_len = match rev {
        VFS_CAP_REVISION_2 => b.len() == 20,
        VFS_CAP_REVISION_3 => b.len() == 24,
        _ => false,
    };
    if !ok_len || magic & VFS_CAP_FLAGS_EFFECTIVE == 0 {
        return None;
    }
    word(4)
}

/// Capabilities the binary had when this process started.
static AT_START: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

/// Call once at start-up, so a later grant can say "restart to use it".
pub fn note_start() {
    let caps = std::env::current_exe()
        .ok()
        .and_then(|p| file_caps(&p))
        .unwrap_or(0);
    let _ = AT_START.set(caps);
}

// ---------------------------------------------------------------- actions

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    InstallPrompt,
    RemovePrompt,
    GrantCaps,
    RemoveCaps,
}

impl Step {
    fn arg(self) -> &'static str {
        match self {
            Step::InstallPrompt => "install-prompt",
            Step::RemovePrompt => "remove-prompt",
            Step::GrantCaps => "grant-caps",
            Step::RemoveCaps => "remove-caps",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [
            Step::InstallPrompt,
            Step::RemovePrompt,
            Step::GrantCaps,
            Step::RemoveCaps,
        ]
        .into_iter()
        .find(|st| st.arg() == s)
    }

    pub fn done_message(self) -> &'static str {
        match self {
            Step::InstallPrompt => {
                "Password prompt set up: it now says what Alfa Manager wants and remembers your password for a few minutes"
            }
            Step::RemovePrompt => "Removed the custom password prompt",
            Step::GrantCaps => {
                "Granted: restart Alfa Manager to change the card and capture without a password"
            }
            Step::RemoveCaps => "Removed: card changes will ask for your password again",
        }
    }
}

/// Run a setup step. Blocks while the (standard) password prompt is open.
pub fn run(step: Step) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("Can't locate own binary: {e}"))?;
    // SAFETY: plain syscall.
    let mut cmd = if unsafe { libc::geteuid() } == 0 {
        Command::new(&exe)
    } else {
        // Always our own binary here: the standard prompt, never "remembered".
        let mut c = Command::new("pkexec");
        c.arg(&exe);
        c
    };
    let out = cmd
        .args(["--helper", "setup", step.arg()])
        .output()
        .map_err(|e| format!("Could not run pkexec: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Err(match out.status.code() {
        Some(126) => "Cancelled: the password prompt was dismissed".into(),
        _ if !stderr.is_empty() => stderr,
        code => format!("Setup failed (exit code {code:?})"),
    })
}

/// `--helper setup <step>`, as root.
pub fn helper_main(args: &[String]) -> ExitCode {
    let step = match args {
        [s] => Step::parse(s),
        _ => None,
    };
    let Some(step) = step else {
        eprintln!("usage: --helper setup install-prompt|remove-prompt|grant-caps|remove-caps");
        return ExitCode::from(2);
    };
    match apply(step) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn apply(step: Step) -> Result<(), String> {
    let exe = fs::read_link(RUNNING).map_err(|e| format!("Can't locate own binary: {e}"))?;
    // A password remembered for the installed copy must not reach setup.
    if exe.starts_with(HELPER_DIR) {
        return Err("Run setup from Alfa Manager itself, not the installed helper".into());
    }
    if exe.to_string_lossy().ends_with(" (deleted)") {
        return Err("This build was replaced on disk: restart Alfa Manager and try again".into());
    }
    match step {
        Step::InstallPrompt => install_prompt(),
        Step::RemovePrompt => remove_prompt(),
        Step::GrantCaps => setcap(&exe, &["cap_net_admin,cap_net_raw+ep"]),
        Step::RemoveCaps => setcap(&exe, &["-r"]),
    }
}

fn e(what: &'static str) -> impl Fn(io::Error) -> String {
    move |err| format!("{what}: {err}")
}

fn install_prompt() -> Result<(), String> {
    fs::create_dir_all(HELPER_DIR).map_err(e("Couldn't create the helper folder"))?;
    fs::set_permissions(HELPER_DIR, fs::Permissions::from_mode(0o755))
        .map_err(e("Couldn't set the helper folder's permissions"))?;
    let mut src = File::open(RUNNING).map_err(e("Couldn't read this binary"))?;
    write_atomic(Path::new(HELPER_PATH), 0o755, |f| {
        io::copy(&mut src, f).map(|_| ())
    })
    .map_err(e("Couldn't install the helper"))?;
    write_atomic(Path::new(POLICY_PATH), 0o644, |f| {
        f.write_all(POLICY.as_bytes())
    })
    .map_err(e("Couldn't install the polkit policy"))?;
    Ok(())
}

fn remove_prompt() -> Result<(), String> {
    for p in [POLICY_PATH, HELPER_PATH] {
        match fs::remove_file(p) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("Couldn't remove {p}: {err}")),
        }
    }
    let _ = fs::remove_dir(HELPER_DIR);
    Ok(())
}

/// Write via a temporary file in the same folder, then rename over.
fn write_atomic(
    path: &Path,
    mode: u32,
    fill: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let tmp = path.with_extension("tmp-alfa");
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    let r = fill(&mut f)
        .and_then(|()| f.set_permissions(fs::Permissions::from_mode(mode)))
        .and_then(|()| f.sync_all());
    if let Err(err) = r {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    fs::rename(&tmp, path)
}

fn setcap(exe: &Path, args: &[&str]) -> Result<(), String> {
    let tool = ["/usr/sbin/setcap", "/sbin/setcap"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .ok_or("setcap isn't installed (sudo apt install libcap2-bin)")?;
    let out = Command::new(tool)
        .args(args)
        .arg(exe)
        .env_clear()
        .output()
        .map_err(|e| format!("Couldn't run setcap: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
    // Removing what isn't there is fine.
    if args == ["-r"] && msg.contains("No data available") {
        return Ok(());
    }
    Err(format!("setcap failed: {msg}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_roundtrip() {
        for s in [
            Step::InstallPrompt,
            Step::RemovePrompt,
            Step::GrantCaps,
            Step::RemoveCaps,
        ] {
            assert_eq!(Step::parse(s.arg()), Some(s));
        }
        assert_eq!(Step::parse("install-prompt; rm -rf /"), None);
    }

    #[test]
    fn parses_file_capabilities() {
        // setcap cap_net_admin,cap_net_raw+ep (revision 2)
        let mut v2 = vec![];
        v2.extend((VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE).to_le_bytes());
        v2.extend(((1u32 << 12) | (1 << 13)).to_le_bytes());
        v2.extend([0u8; 12]);
        assert_eq!(parse_file_caps(&v2), Some(0x3000));
        // Revision 3 carries a root uid.
        let mut v3 = v2.clone();
        v3[..4].copy_from_slice(&(VFS_CAP_REVISION_3 | VFS_CAP_FLAGS_EFFECTIVE).to_le_bytes());
        v3.extend([0u8; 4]);
        assert_eq!(parse_file_caps(&v3), Some(0x3000));
        // +p without +e: not effective on exec.
        let mut no_e = v2.clone();
        no_e[..4].copy_from_slice(&VFS_CAP_REVISION_2.to_le_bytes());
        assert_eq!(parse_file_caps(&no_e), None);
        assert_eq!(parse_file_caps(&v2[..19]), None);
    }

    #[test]
    fn policy_points_at_the_installed_helper() {
        assert!(POLICY.contains(&format!(
            "\"org.freedesktop.policykit.exec.path\">{HELPER_PATH}<"
        )));
        assert!(HELPER_PATH.starts_with(HELPER_DIR));
    }

    #[test]
    fn compares_files() {
        let d = std::env::temp_dir().join(format!("alfa-setup-test-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let (a, b, c) = (d.join("a"), d.join("b"), d.join("c"));
        let big: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&a, &big).unwrap();
        fs::write(&b, &big).unwrap();
        let mut other = big.clone();
        *other.last_mut().unwrap() ^= 1;
        fs::write(&c, &other).unwrap();
        assert!(files_equal(&a, &b).unwrap());
        assert!(!files_equal(&a, &c).unwrap());
        let _ = fs::remove_dir_all(d);
    }
}
