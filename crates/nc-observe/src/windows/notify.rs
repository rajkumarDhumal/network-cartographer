//! IP Helper change notifications -> a channel of coarse "network changed" signals.
//! Callbacks run on OS threads; they only forward a signal. Consumers debounce and re-snapshot.
use std::ffi::c_void;
use std::ptr;

use tokio::sync::mpsc::UnboundedSender;
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange,
    NotifyRouteChange2, NotifyUnicastIpAddressChange,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetSignal {
    Interface,
    Route,
    Address,
}

struct Ctx {
    tx: UnboundedSender<NetSignal>,
}

unsafe extern "system" fn on_iface(ctx: *const c_void, _row: *const MIB_IPINTERFACE_ROW, _t: MIB_NOTIFICATION_TYPE) {
    // SAFETY: ctx is the boxed Ctx kept alive by the Watcher until notifications are cancelled.
    let c = unsafe { &*(ctx as *const Ctx) };
    let _ = c.tx.send(NetSignal::Interface);
}
unsafe extern "system" fn on_route(ctx: *const c_void, _row: *const MIB_IPFORWARD_ROW2, _t: MIB_NOTIFICATION_TYPE) {
    // SAFETY: see on_iface.
    let c = unsafe { &*(ctx as *const Ctx) };
    let _ = c.tx.send(NetSignal::Route);
}
unsafe extern "system" fn on_addr(ctx: *const c_void, _row: *const MIB_UNICASTIPADDRESS_ROW, _t: MIB_NOTIFICATION_TYPE) {
    // SAFETY: see on_iface.
    let c = unsafe { &*(ctx as *const Ctx) };
    let _ = c.tx.send(NetSignal::Address);
}

/// Registered notifications; cancelled (and context freed) on drop.
pub struct Watcher {
    handles: Vec<HANDLE>,
    ctx: *mut Ctx,
}

// SAFETY: handles are only used for CancelMibChangeNotify2; Ctx holds a thread-safe sender.
unsafe impl Send for Watcher {}

impl Watcher {
    pub fn start(tx: UnboundedSender<NetSignal>) -> std::io::Result<Self> {
        let ctx = Box::into_raw(Box::new(Ctx { tx }));
        let mut w = Watcher { handles: vec![], ctx };
        // SAFETY: callbacks have the documented signatures; ctx outlives registrations (freed in Drop after cancel).
        unsafe {
            let mut h: HANDLE = ptr::null_mut();
            check(NotifyIpInterfaceChange(AF_UNSPEC as _, Some(on_iface), ctx as _, 0, &mut h))?;
            w.handles.push(h);
            let mut h: HANDLE = ptr::null_mut();
            check(NotifyRouteChange2(AF_UNSPEC as _, Some(on_route), ctx as _, 0, &mut h))?;
            w.handles.push(h);
            let mut h: HANDLE = ptr::null_mut();
            check(NotifyUnicastIpAddressChange(AF_UNSPEC as _, Some(on_addr), ctx as _, 0, &mut h))?;
            w.handles.push(h);
        }
        Ok(w)
    }
}

fn check(rc: u32) -> std::io::Result<()> {
    if rc == NO_ERROR { Ok(()) } else { Err(std::io::Error::from_raw_os_error(rc as i32)) }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        // SAFETY: CancelMibChangeNotify2 waits for in-flight callbacks, so freeing ctx afterwards is sound.
        unsafe {
            for h in self.handles.drain(..) {
                CancelMibChangeNotify2(h);
            }
            drop(Box::from_raw(self.ctx));
        }
    }
}
