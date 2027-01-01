//! The program the TTD tier records for the exceptions in a recording (`FOLLOWUPS.md` item 166).
//! For each it prints what its handler was given and what it had really been doing, which are not
//! the same in a recording: TTD's recorder makes the record of an access violation itself, and has
//! most writes and jumps in it as reads, and most addresses rounded down.
//!
//! It writes to a page it has no access to, reads from it and jumps into it, raises an exception
//! with parameters, and writes to the page on a second thread. The handler lets each of them
//! succeed. Then a panic comes to a function that nothing may leave by one, and the runtime ends the
//! process with a `__fastfail`, as a C++ program ends that catches nothing.
//!
//! Built by the tier with the toolchain's own `rustc` at opt-level 0, std only.

use std::ffi::c_void;
use std::sync::Mutex;
use std::sync::atomic::{AtomicPtr, Ordering};

#[repr(C)]
struct Record {
    code: u32,
    flags: u32,
    nested: *const Record,
    address: usize,
    count: u32,
    parameters: [usize; 15],
}

#[repr(C)]
struct Pointers {
    record: *const Record,
    context: *mut c_void,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn AddVectoredExceptionHandler(
        first: u32,
        handler: unsafe extern "system" fn(*const Pointers) -> i32,
    ) -> *mut c_void;
    fn RaiseException(code: u32, flags: u32, count: u32, parameters: *const usize);
    fn SetErrorMode(mode: u32) -> u32;
    fn VirtualAlloc(address: *mut c_void, size: usize, kind: u32, protection: u32) -> *mut u8;
    fn VirtualProtect(address: *mut u8, size: usize, protection: u32, before: *mut u32) -> i32;
}

const ACCESS_VIOLATION: u32 = 0xc000_0005;
const RAISED: u32 = 0xe000_0166;
const SEM_NOGPFAULTERRORBOX: u32 = 2;
const CONTINUE_EXECUTION: i32 = -1;
const CONTINUE_SEARCH: i32 = 0;
const MEM_COMMIT_AND_RESERVE: u32 = 0x3000;
const PAGE_NOACCESS: u32 = 0x01;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const PAGE_SIZE: usize = 0x1000;

#[cfg(not(target_arch = "aarch64"))]
const RETURN: &[u8] = &[0xc3];
#[cfg(target_arch = "aarch64")]
const RETURN: &[u8] = &[0xc0, 0x03, 0x5f, 0xd6];

static PAGE: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
static GIVEN: Mutex<Vec<String>> = Mutex::new(Vec::new());
static TRIED: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn protect(protection: u32) {
    let (page, mut before) = (PAGE.load(Ordering::SeqCst), 0);
    let done = unsafe { VirtualProtect(page, PAGE_SIZE, protection, &mut before) };
    assert_ne!(done, 0);
}

/// Keeps what it is given, and has the instruction that failed succeed.
unsafe extern "system" fn handler(pointers: *const Pointers) -> i32 {
    let record = unsafe { &*(*pointers).record };
    match record.code {
        ACCESS_VIOLATION => protect(PAGE_EXECUTE_READWRITE),
        RAISED => {}
        _ => return CONTINUE_SEARCH,
    }
    let parameters = &record.parameters[..record.count as usize];
    let parameters: Vec<String> = parameters.iter().map(|one| format!("{one:#x}")).collect();
    GIVEN.lock().unwrap().push(format!(
        "{:#x} {:#x} {}",
        record.code,
        record.address,
        parameters.join(",")
    ));
    CONTINUE_EXECUTION
}

/// Has `touch` do something at `offset` in the page while there is no access to it.
fn attempt(operation: &str, offset: usize, size: usize, touch: fn(*mut u8)) {
    let at = unsafe { PAGE.load(Ordering::SeqCst).add(offset) };
    let tried = format!("{operation} {:#x} {size}", at as usize);
    TRIED.lock().unwrap().push(tried);
    protect(PAGE_NOACCESS);
    touch(at);
}

fn write(at: *mut u8) {
    unsafe { at.cast::<u32>().write_volatile(0x166) }
}

fn read(at: *mut u8) {
    unsafe { at.read_volatile() };
}

fn jump(at: *mut u8) {
    let code: extern "C" fn() = unsafe { std::mem::transmute(at) };
    code();
}

/// A panic that comes out of this ends the process.
extern "C" fn nothing_may_leave_this() {
    panic!("the last exception but one");
}

fn main() {
    // Or Windows would report the crash at the end of this, and keep a dump of it in the place of
    // an older one of some other program's.
    unsafe { SetErrorMode(SEM_NOGPFAULTERRORBOX) };
    let none = std::ptr::null_mut();
    let page = unsafe { VirtualAlloc(none, PAGE_SIZE, MEM_COMMIT_AND_RESERVE, 0x04) };
    assert!(!page.is_null());
    PAGE.store(page, Ordering::SeqCst);
    unsafe { page.add(0x48).copy_from(RETURN.as_ptr(), RETURN.len()) };
    assert!(!unsafe { AddVectoredExceptionHandler(1, handler) }.is_null());

    attempt("write", 0x38, 4, write);
    attempt("read", 0x3d, 1, read);
    attempt("execute", 0x48, 0, jump);
    TRIED.lock().unwrap().push("raise".to_string());
    let parameters = [0x11, 0x2222, 0x3333_3333];
    unsafe { RaiseException(RAISED, 0, 3, parameters.as_ptr()) };
    let other = std::thread::spawn(|| attempt("write", 0x94, 4, write));
    other.join().unwrap();

    let (given, tried) = (GIVEN.lock().unwrap(), TRIED.lock().unwrap());
    assert_eq!(given.len(), tried.len());
    for (given, tried) in given.iter().zip(tried.iter()) {
        println!("exception {given} {tried}");
    }
    // It would print a backtrace, and that is most of a recording.
    std::panic::set_hook(Box::new(|_| {}));
    nothing_may_leave_this();
}
