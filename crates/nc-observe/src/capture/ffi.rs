//! Dynamic wpcap.dll loading (Phase 7, ADR 0005). No build-time wpcap.lib / Npcap SDK is needed: the
//! library is opened at runtime, and when it is absent capture reports `NotInstalled` and the app carries on.
//!
//! DLL search (DLL-planting safety): only absolute paths are tried, never the current directory.
//! 1. `%SystemRoot%\System32\Npcap\wpcap.dll` (native Npcap install).
//! 2. `%SystemRoot%\System32\wpcap.dll` (Npcap "WinPcap API-compatible mode").
//!
//! Each is loaded with `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`, so its dependency
//! `Packet.dll` resolves from the same folder and system DLLs from System32; the application directory,
//! the current directory and `PATH` are not searched.
use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use libloading::os::windows::{LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, Library};

/// `PCAP_ERRBUF_SIZE` from pcap.h.
pub const PCAP_ERRBUF_SIZE: usize = 256;
/// `DLT_EN10MB`: Ethernet (Npcap presents Wi-Fi in station mode as Ethernet).
pub const DLT_EN10MB: c_int = 1;

/// Opaque `pcap_t`.
pub type PcapT = c_void;

/// `struct pcap_addr` (addresses are `struct sockaddr *`, left untyped here).
#[repr(C)]
#[derive(Debug)]
pub struct PcapAddr {
    pub next: *mut PcapAddr,
    pub addr: *mut c_void,
    pub netmask: *mut c_void,
    pub broadaddr: *mut c_void,
    pub dstaddr: *mut c_void,
}

/// `struct pcap_if` (`pcap_if_t`).
#[repr(C)]
#[derive(Debug)]
pub struct PcapIf {
    pub next: *mut PcapIf,
    pub name: *mut c_char,
    pub description: *mut c_char,
    pub addresses: *mut PcapAddr,
    pub flags: c_uint,
}

/// `struct timeval` as on Windows: `long` is 32-bit.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Timeval {
    pub tv_sec: i32,
    pub tv_usec: i32,
}

/// `struct pcap_pkthdr`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct PcapPkthdr {
    pub ts: Timeval,
    pub caplen: u32,
    pub len: u32,
}

/// `struct pcap_stat`. On `_WIN32` pcap.h appends ps_capt/ps_sent/ps_netdrop; they are declared so the
/// buffer is never smaller than what the library may write.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct PcapStat {
    pub ps_recv: c_uint,
    pub ps_drop: c_uint,
    pub ps_ifdrop: c_uint,
    pub ps_capt: c_uint,
    pub ps_sent: c_uint,
    pub ps_netdrop: c_uint,
}

pub type PcapFindalldevs = unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
pub type PcapFreealldevs = unsafe extern "C" fn(*mut PcapIf);
pub type PcapCreate = unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut PcapT;
pub type PcapSetInt = unsafe extern "C" fn(*mut PcapT, c_int) -> c_int;
pub type PcapActivate = unsafe extern "C" fn(*mut PcapT) -> c_int;
pub type PcapDatalink = unsafe extern "C" fn(*mut PcapT) -> c_int;
pub type PcapNextEx = unsafe extern "C" fn(*mut PcapT, *mut *mut PcapPkthdr, *mut *const u8) -> c_int;
pub type PcapStats = unsafe extern "C" fn(*mut PcapT, *mut PcapStat) -> c_int;
pub type PcapClose = unsafe extern "C" fn(*mut PcapT);
pub type PcapGeterr = unsafe extern "C" fn(*mut PcapT) -> *mut c_char;
pub type PcapLibVersion = unsafe extern "C" fn() -> *const c_char;

/// Capture failures. Strings carry the library's own message where there is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureError {
    /// wpcap.dll is missing or lacks a required symbol.
    NotInstalled(String),
    /// The requested adapter is not in pcap_findalldevs.
    DeviceNotFound(String),
    /// pcap_create / pcap_set_* / pcap_activate failed.
    Open(String),
    /// The adapter's link type is not DLT_EN10MB.
    Datalink(i32),
    /// pcap_next_ex / pcap_findalldevs failed.
    Read(String),
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInstalled(s) => write!(f, "Npcap is not installed or unusable: {s}"),
            Self::DeviceNotFound(s) => write!(f, "capture device not found: {s}"),
            Self::Open(s) => write!(f, "cannot open capture device: {s}"),
            Self::Datalink(d) => write!(f, "unsupported link type {d} (need Ethernet, DLT 1)"),
            Self::Read(s) => write!(f, "capture read failed: {s}"),
        }
    }
}

impl std::error::Error for CaptureError {}

/// Loaded wpcap.dll plus the resolved entry points. The library is kept alive for as long as this value,
/// so the fn pointers stay valid (the cached instance lives for the whole process).
pub struct Wpcap {
    _lib: Library,
    pub dll_path: PathBuf,
    pub findalldevs: PcapFindalldevs,
    pub freealldevs: PcapFreealldevs,
    pub create: PcapCreate,
    pub set_snaplen: PcapSetInt,
    pub set_promisc: PcapSetInt,
    pub set_timeout: PcapSetInt,
    pub set_immediate_mode: PcapSetInt,
    pub set_buffer_size: PcapSetInt,
    pub activate: PcapActivate,
    pub datalink: PcapDatalink,
    pub next_ex: PcapNextEx,
    pub stats: PcapStats,
    pub close: PcapClose,
    pub geterr: PcapGeterr,
    pub lib_version: PcapLibVersion,
}

impl fmt::Debug for Wpcap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Wpcap").field("dll_path", &self.dll_path).finish_non_exhaustive()
    }
}

/// Npcap presence, for the capability report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpcapInfo {
    /// `pcap_lib_version()`, e.g. "Npcap version 1.90, based on libpcap version 1.10.6".
    pub version: String,
    pub dll_path: PathBuf,
}

/// Candidate wpcap.dll paths, most preferred first. Always absolute.
pub fn candidate_paths() -> Vec<PathBuf> {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let sys32 = root.join("System32");
    vec![sys32.join("Npcap").join("wpcap.dll"), sys32.join("wpcap.dll")]
}

/// Copy a NUL-terminated C string (null → empty).
///
/// # Safety
/// `p` must be null or point to a NUL-terminated string valid for the call.
pub unsafe fn cstr_lossy(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: non-null and NUL-terminated per the caller's contract.
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

/// Text in a pcap error buffer (up to the first NUL).
pub fn errbuf_text(buf: &[c_char]) -> String {
    let bytes: Vec<u8> = buf.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).trim().to_string()
}

impl Wpcap {
    /// Load wpcap.dll from the first candidate path that loads and exports every symbol we need.
    pub fn load() -> Result<Wpcap, CaptureError> {
        let mut errors = vec![];
        for path in candidate_paths() {
            if !path.is_file() {
                errors.push(format!("{}: not found", path.display()));
                continue;
            }
            match Self::load_from(&path) {
                Ok(w) => return Ok(w),
                Err(e) => errors.push(format!("{}: {e}", path.display())),
            }
        }
        Err(CaptureError::NotInstalled(errors.join("; ")))
    }

    fn load_from(path: &Path) -> Result<Wpcap, String> {
        if !path.is_absolute() {
            return Err("refusing a relative DLL path".into());
        }
        // SAFETY: loading wpcap.dll runs its DllMain; it is the system-installed Npcap library from an
        // absolute System32 path. The search flags restrict dependency lookup to the DLL's own folder and
        // System32, so nothing is picked up from the current directory.
        let lib =
            unsafe { Library::load_with_flags(path, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) }.map_err(|e| e.to_string())?;

        macro_rules! sym {
            ($name:literal, $ty:ty) => {{
                // SAFETY: the declared type matches the libpcap prototype of this export
                // (pcap.h, cdecl == the only x64 C ABI); the pointer is copied out and stays valid while
                // `lib` (stored alongside it in `Wpcap`) is loaded.
                let s = unsafe { lib.get::<$ty>(concat!($name, "\0").as_bytes()) };
                *s.map_err(|e| format!("{}: {e}", $name))?
            }};
        }

        let w = Wpcap {
            findalldevs: sym!("pcap_findalldevs", PcapFindalldevs),
            freealldevs: sym!("pcap_freealldevs", PcapFreealldevs),
            create: sym!("pcap_create", PcapCreate),
            set_snaplen: sym!("pcap_set_snaplen", PcapSetInt),
            set_promisc: sym!("pcap_set_promisc", PcapSetInt),
            set_timeout: sym!("pcap_set_timeout", PcapSetInt),
            set_immediate_mode: sym!("pcap_set_immediate_mode", PcapSetInt),
            set_buffer_size: sym!("pcap_set_buffer_size", PcapSetInt),
            activate: sym!("pcap_activate", PcapActivate),
            datalink: sym!("pcap_datalink", PcapDatalink),
            next_ex: sym!("pcap_next_ex", PcapNextEx),
            stats: sym!("pcap_stats", PcapStats),
            close: sym!("pcap_close", PcapClose),
            geterr: sym!("pcap_geterr", PcapGeterr),
            lib_version: sym!("pcap_lib_version", PcapLibVersion),
            dll_path: path.to_path_buf(),
            _lib: lib,
        };
        Ok(w)
    }

    /// `pcap_lib_version()`.
    pub fn version(&self) -> String {
        // SAFETY: pcap_lib_version takes no arguments and returns a static NUL-terminated string.
        unsafe { cstr_lossy((self.lib_version)()) }
    }
}

static WPCAP: OnceLock<Result<Wpcap, String>> = OnceLock::new();

/// The process-wide wpcap instance, loaded on first use. A load failure is cached too (Npcap installs need
/// a restart of the app to be picked up).
pub fn wpcap() -> Result<&'static Wpcap, CaptureError> {
    match WPCAP.get_or_init(|| Wpcap::load().map_err(|e| e.to_string())) {
        Ok(w) => Ok(w),
        Err(e) => Err(CaptureError::NotInstalled(e.clone())),
    }
}

/// Npcap version and DLL path, or None when wpcap.dll cannot be loaded.
pub fn npcap_info() -> Option<NpcapInfo> {
    let w = wpcap().ok()?;
    Some(NpcapInfo { version: w.version(), dll_path: w.dll_path.clone() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_are_absolute_and_npcap_first() {
        let c = candidate_paths();
        assert_eq!(c.len(), 2);
        assert!(c.iter().all(|p| p.is_absolute()));
        assert!(c[0].ends_with(r"System32\Npcap\wpcap.dll"));
        assert!(c[1].ends_with(r"System32\wpcap.dll"));
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn struct_layouts_match_windows_abi() {
        assert_eq!(std::mem::size_of::<Timeval>(), 8);
        assert_eq!(std::mem::size_of::<PcapPkthdr>(), 16);
        assert_eq!(std::mem::size_of::<PcapIf>(), 40);
        assert_eq!(std::mem::size_of::<PcapAddr>(), 40);
    }

    #[test]
    fn errbuf_stops_at_nul() {
        let mut b = [0 as c_char; 16];
        for (i, c) in b"oops \0junk".iter().enumerate() {
            b[i] = *c as c_char;
        }
        assert_eq!(errbuf_text(&b), "oops");
        assert_eq!(errbuf_text(&[0; 4]), "");
    }

    #[test]
    fn error_display() {
        assert_eq!(CaptureError::Datalink(127).to_string(), "unsupported link type 127 (need Ethernet, DLT 1)");
        assert!(CaptureError::NotInstalled("x".into()).to_string().contains("Npcap"));
    }

    #[test]
    fn cached_load_is_consistent() {
        // Works with or without Npcap: both calls must agree.
        assert_eq!(wpcap().is_ok(), npcap_info().is_some());
    }
}
