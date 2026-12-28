//! Windows Registry helpers (read-only enumeration for Uninstall, Run, StartupApproved, OS
//! version, plus narrow `HKCU` StartupApproved toggling). Strictly isolated inside `ocu-sys`.

use crate::SysError;
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE,
    KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
    REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW,
};
use windows::core::PCWSTR;

/// Registry hive selector exposed to safe downstream crates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegHive {
    CurrentUser,
    LocalMachine,
}

impl RegHive {
    fn as_hkey(self) -> HKEY {
        match self {
            Self::CurrentUser => HKEY_CURRENT_USER,
            Self::LocalMachine => HKEY_LOCAL_MACHINE,
        }
    }
}

/// Entry read from Windows `Uninstall` registry keys.
#[derive(Debug, Clone, Default)]
pub struct UninstallEntry {
    pub hive: Option<RegHive>,
    pub key_name: String,
    pub display_name: String,
    pub display_version: Option<String>,
    pub publisher: Option<String>,
    pub install_location: Option<String>,
    pub display_icon: Option<String>,
    pub uninstall_string: Option<String>,
    pub estimated_size_kib: Option<u64>,
    pub system_component: bool,
}

/// Entry read from Windows `Run` / `StartupApproved\Run` registry keys.
#[derive(Debug, Clone)]
pub struct RunKeyEntry {
    pub hive: RegHive,
    pub subkey: String,
    pub name: String,
    pub command: String,
    pub disabled: bool,
}

struct OwnedHKey(HKEY);

impl Drop for OwnedHKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: owned key opened via RegOpenKeyExW / RegCreateKeyExW.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn from_wide_slice(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn open_key(hive: HKEY, subkey: &str, access: u32) -> Option<OwnedHKey> {
    let wide = to_wide_nul(subkey);
    let mut hkey = HKEY::default();
    // SAFETY: `wide` is NUL-terminated; `hkey` receives the opened handle on success.
    let status = unsafe {
        RegOpenKeyExW(
            hive,
            PCWSTR(wide.as_ptr()),
            Some(0),
            windows::Win32::System::Registry::REG_SAM_FLAGS(access),
            &mut hkey,
        )
    };
    if status.is_ok() {
        Some(OwnedHKey(hkey))
    } else {
        None
    }
}

fn query_string(hkey: HKEY, value_name: &str) -> Option<String> {
    let wide_name = to_wide_nul(value_name);
    let mut reg_type = REG_VALUE_TYPE::default();
    let mut byte_len: u32 = 0;
    // SAFETY: sizing query.
    let st = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut reg_type),
            None,
            Some(&mut byte_len),
        )
    };
    if !st.is_ok() || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) || byte_len == 0 {
        return None;
    }
    let u16_len = (byte_len as usize).div_ceil(2);
    let mut buf = vec![0u16; u16_len];
    // SAFETY: `buf` holds at least `byte_len` bytes.
    let st2 = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr().cast::<u8>()),
            Some(&mut byte_len),
        )
    };
    if !st2.is_ok() {
        return None;
    }
    let s = from_wide_slice(&buf).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn query_dword(hkey: HKEY, value_name: &str) -> Option<u32> {
    let wide_name = to_wide_nul(value_name);
    let mut reg_type = REG_VALUE_TYPE::default();
    let mut val: u32 = 0;
    let mut byte_len = std::mem::size_of::<u32>() as u32;
    // SAFETY: `val` is writable with exact size `byte_len`.
    let st = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut reg_type),
            Some((&mut val as *mut u32).cast::<u8>()),
            Some(&mut byte_len),
        )
    };
    if st.is_ok() && reg_type == REG_DWORD {
        Some(val)
    } else {
        None
    }
}

fn query_binary(hkey: HKEY, value_name: &str) -> Option<Vec<u8>> {
    let wide_name = to_wide_nul(value_name);
    let mut reg_type = REG_VALUE_TYPE::default();
    let mut byte_len: u32 = 0;
    // SAFETY: sizing query.
    let st = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut reg_type),
            None,
            Some(&mut byte_len),
        )
    };
    if !st.is_ok() || reg_type != REG_BINARY || byte_len == 0 || byte_len > 4096 {
        return None;
    }
    let mut buf = vec![0u8; byte_len as usize];
    // SAFETY: `buf` has exact length `byte_len`.
    let st2 = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr()),
            Some(&mut byte_len),
        )
    };
    st2.is_ok().then_some(buf)
}

/// Enumerate installed Windows applications from HKCU/HKLM Uninstall keys (64-bit and WOW6432).
pub fn list_uninstall_entries() -> Vec<UninstallEntry> {
    let roots = [
        (
            RegHive::CurrentUser,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ.0,
        ),
        (
            RegHive::LocalMachine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ.0 | KEY_WOW64_64KEY.0,
        ),
        (
            RegHive::LocalMachine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ.0 | KEY_WOW64_32KEY.0,
        ),
    ];

    let mut out = Vec::new();
    for (hive, subkey, access) in roots {
        let Some(root_key) = open_key(hive.as_hkey(), subkey, access) else {
            continue;
        };
        let mut idx = 0u32;
        let mut name_buf = vec![0u16; 512];
        loop {
            let mut name_len = name_buf.len() as u32;
            // SAFETY: `name_buf` is valid writable UTF-16 memory.
            let st = unsafe {
                RegEnumKeyExW(
                    root_key.0,
                    idx,
                    Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
                    &mut name_len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            idx += 1;
            if !st.is_ok() {
                break;
            }
            let key_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let full_sub = format!(r"{subkey}\{key_name}");
            let Some(app_key) = open_key(hive.as_hkey(), &full_sub, access) else {
                continue;
            };
            let Some(display_name) = query_string(app_key.0, "DisplayName") else {
                continue;
            };
            let system_component = query_dword(app_key.0, "SystemComponent").unwrap_or(0) == 1;
            out.push(UninstallEntry {
                hive: Some(hive),
                key_name,
                display_name,
                display_version: query_string(app_key.0, "DisplayVersion"),
                publisher: query_string(app_key.0, "Publisher"),
                install_location: query_string(app_key.0, "InstallLocation"),
                display_icon: query_string(app_key.0, "DisplayIcon"),
                uninstall_string: query_string(app_key.0, "UninstallString"),
                estimated_size_kib: query_dword(app_key.0, "EstimatedSize").map(u64::from),
                system_component,
            });
        }
    }
    out
}

/// Enumerate Windows `Run` startup entries and correlate their `StartupApproved\Run` state.
pub fn list_run_entries() -> Vec<RunKeyEntry> {
    let specs = [
        (
            RegHive::CurrentUser,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            KEY_READ.0,
        ),
        (
            RegHive::LocalMachine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            KEY_READ.0 | KEY_WOW64_64KEY.0,
        ),
    ];

    let mut out = Vec::new();
    for (hive, run_sub, approved_sub, access) in specs {
        let Some(run_key) = open_key(hive.as_hkey(), run_sub, access) else {
            continue;
        };
        let approved_key = open_key(hive.as_hkey(), approved_sub, access);

        let mut idx = 0u32;
        let mut name_buf = vec![0u16; 512];
        let mut data_buf = vec![0u8; 4096];
        loop {
            let mut name_len = name_buf.len() as u32;
            let mut data_len = data_buf.len() as u32;
            let mut val_type = 0u32;
            // SAFETY: valid writable buffers for `RegEnumValueW`.
            let st = unsafe {
                RegEnumValueW(
                    run_key.0,
                    idx,
                    Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
                    &mut name_len,
                    None,
                    Some(&mut val_type),
                    Some(data_buf.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };
            idx += 1;
            if !st.is_ok() {
                break;
            }
            if val_type != REG_SZ.0 && val_type != REG_EXPAND_SZ.0 {
                continue;
            }
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let u16_count = (data_len as usize) / 2;
            let u16_slice: Vec<u16> = data_buf[..u16_count * 2]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .collect();
            let command = from_wide_slice(&u16_slice).trim().to_string();
            if name.is_empty() || command.is_empty() {
                continue;
            }
            let disabled = approved_key
                .as_ref()
                .and_then(|ak| query_binary(ak.0, &name))
                .and_then(|b| b.first().copied())
                .is_some_and(|first| (first & 0x01) != 0);
            out.push(RunKeyEntry {
                hive,
                subkey: run_sub.to_string(),
                name,
                command,
                disabled,
            });
        }
    }
    out
}

/// Check whether a Windows Startup Folder entry is disabled in `HKCU\...\StartupApproved\StartupFolder`.
pub fn is_startup_folder_disabled(file_name: &str) -> bool {
    let Some(ak) = open_key(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        KEY_READ.0,
    ) else {
        return false;
    };
    query_binary(ak.0, file_name)
        .and_then(|b| b.first().copied())
        .is_some_and(|first| (first & 0x01) != 0)
}

/// Enable or disable a per-user `HKCU` `Run` entry via `Explorer\StartupApproved\Run`
/// (the same non-destructive mechanism Task Manager uses; never modifies `HKLM`).
pub fn set_hkcu_startup_approved(name: &str, enable: bool) -> Result<(), SysError> {
    set_hkcu_startup_approved_in(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        name,
        enable,
    )
}

/// Enable or disable a per-user Startup Folder item via `Explorer\StartupApproved\StartupFolder`.
pub fn set_hkcu_startup_folder_approved(file_name: &str, enable: bool) -> Result<(), SysError> {
    set_hkcu_startup_approved_in(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        file_name,
        enable,
    )
}

fn set_hkcu_startup_approved_in(subkey: &str, name: &str, enable: bool) -> Result<(), SysError> {
    let wide_sub = to_wide_nul(subkey);
    let mut hkey = HKEY::default();
    // SAFETY: creates or opens HKCU StartupApproved\Run for write access.
    let st = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(wide_sub.as_ptr()),
            Some(0),
            None,
            windows::Win32::System::Registry::REG_OPTION_NON_VOLATILE,
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
    };
    if !st.is_ok() {
        return Err(SysError::Io {
            op: "RegCreateKeyExW(StartupApproved)",
            source: std::io::Error::from_raw_os_error(st.0 as i32),
        });
    }
    let owned = OwnedHKey(hkey);
    let mut bytes = [0u8; 12];
    bytes[0] = if enable { 0x02 } else { 0x03 };
    let wide_name = to_wide_nul(name);
    // SAFETY: `bytes` is a 12-byte StartupApproved flag structure.
    let st2 = unsafe {
        RegSetValueExW(
            owned.0,
            PCWSTR(wide_name.as_ptr()),
            Some(0),
            REG_BINARY,
            Some(&bytes),
        )
    };
    if !st2.is_ok() {
        return Err(SysError::Io {
            op: "RegSetValueExW(StartupApproved)",
            source: std::io::Error::from_raw_os_error(st2.0 as i32),
        });
    }
    Ok(())
}

/// Query Windows product name and build string from `HKLM\...\CurrentVersion`.
pub fn query_windows_version() -> String {
    let Some(key) = open_key(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        KEY_READ.0 | KEY_WOW64_64KEY.0,
    ) else {
        return "Windows".to_string();
    };
    let product = query_string(key.0, "ProductName").unwrap_or_else(|| "Windows".to_string());
    let display_ver = query_string(key.0, "DisplayVersion").unwrap_or_default();
    let build = query_string(key.0, "CurrentBuildNumber").unwrap_or_default();
    let mut parts = vec![product];
    if !display_ver.is_empty() {
        parts.push(display_ver);
    }
    if !build.is_empty() {
        parts.push(format!("(Build {build})"));
    }
    parts.join(" ")
}
