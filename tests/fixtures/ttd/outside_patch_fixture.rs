//! The program the TTD tier records for code another process changed (`FOLLOWUPS.md` item 146): a
//! function of this image runs, is patched by another process, and runs again, as a hook placed
//! from outside is. The other process is this program started again with [`FROM_OUTSIDE`], which
//! the recorder does not follow, so nothing in the recording writes the patch: the recording
//! holds the function's second version and no write that made it.
//!
//! Kept apart from `analysis_fixture.rs` because creating a process makes calls of its own —
//! files opened, handles made and closed — that the analysis fixture's tests count around.
//! Built by the tier with the toolchain's own `rustc` at opt-level 0, std only.

use std::ffi::c_void;

type Handle = *mut c_void;

/// `STARTUPINFOW`, all of it zero but its size.
#[repr(C)]
struct StartupInfo {
    size: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    position_and_size: [u32; 7],
    flags: u32,
    show_window: u16,
    reserved_size: u16,
    reserved_bytes: *mut u8,
    standard: [Handle; 3],
}

/// `PROCESS_INFORMATION`.
#[repr(C)]
struct ProcessInformation {
    process: Handle,
    thread: Handle,
    process_id: u32,
    thread_id: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *const c_void,
        thread_attributes: *const c_void,
        inherit_handles: i32,
        flags: u32,
        environment: *const c_void,
        directory: *const u16,
        startup: *const StartupInfo,
        information: *mut ProcessInformation,
    ) -> i32;
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    fn CloseHandle(handle: Handle) -> i32;
    fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> Handle;
    fn VirtualProtectEx(
        process: Handle,
        address: *mut c_void,
        size: usize,
        protect: u32,
        old: *mut u32,
    ) -> i32;
    fn WriteProcessMemory(
        process: Handle,
        address: *mut c_void,
        buffer: *const c_void,
        size: usize,
        written: *mut usize,
    ) -> i32;
    fn FlushInstructionCache(process: Handle, address: *const c_void, size: usize) -> i32;
}

const PROCESS_VM_OPERATION: u32 = 0x8;
const PROCESS_VM_WRITE: u32 = 0x20;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const INFINITE: u32 = 0xFFFF_FFFF;

/// The first argument that makes this program the other process: it patches the function whose
/// address follows, in the process whose id follows that, with [`OUTSIDE`], and exits.
const FROM_OUTSIDE: &str = "patch-from-outside";

/// What the other process writes over [`patched_from_outside`]: `return 0x6666`.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
const OUTSIDE: [u8; 6] = [0xB8, 0x66, 0x66, 0x00, 0x00, 0xC3];
/// `movz w0, #0x6666; ret`.
#[cfg(target_arch = "aarch64")]
const OUTSIDE: [u8; 8] = [0xC0, 0xCC, 0x8C, 0x52, 0xC0, 0x03, 0x5F, 0xD6];

/// The function the other process patches: it returns `0x5555` until then.
#[inline(never)]
fn patched_from_outside() -> u32 {
    std::hint::black_box(0x5555)
}

/// Runs [`patched_from_outside`], has this program started again patch it from outside, and runs
/// it again. The child is created directly, inheriting no handle, and both its handles closed.
fn patch_from_another_process() -> (u32, u32) {
    let target: fn() -> u32 = patched_from_outside;
    let before = std::hint::black_box(target)();
    let exe = std::env::current_exe().expect("this program's path");
    let line = format!(
        "\"{}\" {FROM_OUTSIDE} {} {:x}",
        exe.display(),
        std::process::id(),
        target as usize
    );
    let mut line: Vec<u16> = line.encode_utf16().chain(Some(0)).collect();
    // SAFETY: every pointer is to a live local or null, `startup` is zeroed but its size, and the
    // handles `CreateProcessW` returns are waited on and closed once each.
    unsafe {
        let mut startup: StartupInfo = std::mem::zeroed();
        startup.size = size_of::<StartupInfo>() as u32;
        let mut child: ProcessInformation = std::mem::zeroed();
        let created = CreateProcessW(
            std::ptr::null(),
            line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            0,
            std::ptr::null(),
            std::ptr::null(),
            &startup,
            &mut child,
        );
        assert!(created != 0, "the patching process starts");
        WaitForSingleObject(child.process, INFINITE);
        CloseHandle(child.thread);
        CloseHandle(child.process);
    }
    (before, std::hint::black_box(target)())
}

/// The other process: writes [`OUTSIDE`] over the function at `address` in process `id`.
fn patch_another_process(id: &str, address: &str) {
    let id: u32 = id.parse().expect("a process id");
    let address = usize::from_str_radix(address, 16).expect("an address") as *mut c_void;
    // SAFETY: the process is the recorded one, waiting on this one; `address` is a function of at
    // least `OUTSIDE.len()` bytes in it that is not running, and its protection is put back.
    unsafe {
        let process = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE, 0, id);
        assert!(!process.is_null(), "the recorded process opens");
        let mut old = 0u32;
        VirtualProtectEx(
            process,
            address,
            OUTSIDE.len(),
            PAGE_EXECUTE_READWRITE,
            &mut old,
        );
        let mut written = 0usize;
        let wrote = WriteProcessMemory(
            process,
            address,
            OUTSIDE.as_ptr().cast(),
            OUTSIDE.len(),
            &mut written,
        );
        assert!(
            wrote != 0 && written == OUTSIDE.len(),
            "the patch is written"
        );
        VirtualProtectEx(process, address, OUTSIDE.len(), old, &mut old);
        FlushInstructionCache(process, address, OUTSIDE.len());
        CloseHandle(process);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let [_, mode, id, address] = args.as_slice()
        && mode == FROM_OUTSIDE
    {
        patch_another_process(id, address);
        return;
    }
    std::hint::black_box(patch_from_another_process());
}
