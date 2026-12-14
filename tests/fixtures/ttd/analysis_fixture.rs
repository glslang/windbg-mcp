//! The program the TTD analysis tier records. Each section is the ground truth for one question
//! the tier asks of the recording, so its answer is known before the recording is opened:
//!
//! * **what it printed**: six `WriteFile` calls — standard output, standard error, standard output
//!   twice, a file, standard output;
//! * **where the printed flag came from**: a table in this image, XORed with [`KEY`] in
//!   [`decode`], then copied to the heap twice and written from each copy — once a byte at a time
//!   ([`copy_to_heap`]), once with the runtime's `memcpy` ([`copy_with_memcpy`]), which is how
//!   most code copies and the case a value-origin walk is likeliest to lose;
//! * **which file it created**: `ttd-fixture-output.txt`, relative, so it lands in the recorder's
//!   working directory, written once and closed;
//! * **where its unpacked code is**: a page allocated read-write, filled with a stub, made
//!   executable and called.
//!
//! Built by the tier with the toolchain's own `rustc` at opt-level 0, std only, so every copy in
//! the flag's data flow stays a load and a store that a value-origin walk has to follow. Nothing
//! here goes through Rust's `std::io`, which would add writes of its own to count around.

use std::ffi::c_void;

type Handle = *mut c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(
        file: Handle,
        buffer: *const u8,
        len: u32,
        written: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *mut c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn CloseHandle(handle: Handle) -> i32;
    fn VirtualAlloc(address: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn VirtualProtect(address: *mut c_void, size: usize, protect: u32, old: *mut u32) -> i32;
    fn FlushInstructionCache(process: Handle, address: *const c_void, size: usize) -> i32;
    fn GetCurrentProcess() -> Handle;
}

const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const STD_ERROR_HANDLE: u32 = -12i32 as u32;
const GENERIC_WRITE: u32 = 0x4000_0000;
const CREATE_ALWAYS: u32 = 2;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const MEM_COMMIT_AND_RESERVE: u32 = 0x3000;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE_READ: u32 = 0x20;

/// The key [`ENCODED`] is XORed with.
const KEY: u8 = 0x5A;

/// `FLAG{time-travel}` XORed with [`KEY`], so the plain text is in no image and no write before
/// [`decode`] runs.
static ENCODED: [u8; 17] = [
    0x1C, 0x16, 0x1B, 0x1D, 0x21, 0x2E, 0x33, 0x37, 0x3F, 0x77, 0x2E, 0x28, 0x3B, 0x2C, 0x3F, 0x36,
    0x27,
];

/// `mov eax, 0x1337; ret` on x86 and x64.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
const STUB: [u8; 6] = [0xB8, 0x37, 0x13, 0x00, 0x00, 0xC3];

/// `movz w0, #0x1337; ret` on A64.
#[cfg(target_arch = "aarch64")]
const STUB: [u8; 8] = [0xE0, 0x66, 0x82, 0x52, 0xC0, 0x03, 0x5F, 0xD6];

fn write(handle: Handle, bytes: &[u8]) {
    let mut written = 0u32;
    // SAFETY: `bytes` outlives the call and its length is what is passed.
    unsafe {
        WriteFile(
            handle,
            bytes.as_ptr(),
            bytes.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        );
    }
}

/// The one place the flag's plain text is made: each byte is the table's XORed with [`KEY`].
#[inline(never)]
fn decode(out: &mut [u8; 17]) {
    for i in 0..ENCODED.len() {
        // SAFETY: `i` is in bounds of both arrays.
        let encoded = unsafe { std::ptr::read_volatile(&ENCODED[i]) };
        out[i] = encoded ^ KEY;
    }
}

/// A byte at a time, volatile, so the copy is a load and a store per byte rather than a
/// `memcpy` whose vector moves a walk would have to follow through another module.
#[inline(never)]
fn copy_to_heap(from: &[u8; 17]) -> Vec<u8> {
    let mut heap = vec![0u8; from.len() + 1];
    for i in 0..from.len() {
        // SAFETY: `i` is in bounds of both buffers.
        unsafe { std::ptr::write_volatile(&mut heap[i], std::ptr::read_volatile(&from[i])) };
    }
    heap[from.len()] = b'\n';
    heap
}

/// The same bytes, copied the way most code copies them: one `memcpy` of a length the compiler
/// cannot see, so it calls the runtime's routine rather than open-coding the copy.
#[inline(never)]
fn copy_with_memcpy(from: &[u8; 17]) -> Vec<u8> {
    let mut heap = vec![0u8; from.len() + 1];
    let len = std::hint::black_box(from.len());
    // SAFETY: `len` is `from`'s length and `heap` is one byte longer; the two do not overlap.
    unsafe { std::ptr::copy_nonoverlapping(from.as_ptr(), heap.as_mut_ptr(), len) };
    heap[from.len()] = b'\n';
    heap
}

#[inline(never)]
fn create_output_file() {
    let name: Vec<u16> = "ttd-fixture-output.txt\0".encode_utf16().collect();
    // SAFETY: `name` is NUL-terminated and outlives the call.
    let file = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            0,
            std::ptr::null_mut(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    write(file, b"payload");
    // SAFETY: `file` was returned by `CreateFileW` above and is closed once.
    unsafe { CloseHandle(file) };
}

/// Allocates a read-write page, writes [`STUB`] into it, makes it executable and calls it.
#[inline(never)]
fn run_unpacked_stub() -> u32 {
    // SAFETY: a fresh page, written within its bounds, made executable before it is called, and
    // holding a complete function of the `extern "C" fn() -> u32` shape for this architecture.
    unsafe {
        let page = VirtualAlloc(
            std::ptr::null_mut(),
            0x1000,
            MEM_COMMIT_AND_RESERVE,
            PAGE_READWRITE,
        ) as *mut u8;
        for (i, byte) in STUB.iter().enumerate() {
            std::ptr::write_volatile(page.add(i), *byte);
        }
        let mut old = 0u32;
        VirtualProtect(page.cast(), 0x1000, PAGE_EXECUTE_READ, &mut old);
        FlushInstructionCache(GetCurrentProcess(), page.cast(), STUB.len());
        let stub: extern "C" fn() -> u32 = std::mem::transmute(page);
        stub()
    }
}

fn main() {
    // SAFETY: standard handles are queried, never closed.
    let (stdout, stderr) = unsafe {
        (
            GetStdHandle(STD_OUTPUT_HANDLE),
            GetStdHandle(STD_ERROR_HANDLE),
        )
    };
    write(stdout, b"ttd-fixture: hello\n");
    write(stderr, b"ttd-fixture: warning\n");

    let mut flag = [0u8; 17];
    decode(&mut flag);
    let heap = copy_to_heap(&flag);
    write(stdout, &heap);
    let copied = copy_with_memcpy(&flag);
    write(stdout, &copied);

    create_output_file();

    let returned = run_unpacked_stub();
    write(stdout, format!("ttd-fixture: stub returned {returned:x}\n").as_bytes());
}
