//! The program the TTD analysis tier records. Each section is the ground truth for one question
//! the tier asks of the recording, so its answer is known before the recording is opened:
//!
//! * **what it printed**: seven `WriteFile` calls — standard output, standard error, standard
//!   output twice, a pipe, a file, standard output — of which the pipe's never returns;
//! * **where the printed flag came from**: a table in this image, XORed with [`KEY`] in
//!   [`decode`], then copied to the heap twice and written from each copy — once a byte at a time
//!   ([`copy_to_heap`]), once with the runtime's `memcpy` ([`copy_with_memcpy`]), which is how
//!   most code copies and the case a value-origin walk is likeliest to lose;
//! * **which file it created**: `ttd-fixture-output.txt`, relative, so it lands in the recorder's
//!   working directory, written once and closed;
//! * **where its unpacked code is**: a page allocated read-write, filled with a stub, made
//!   executable and called;
//! * **what code it wrote and then ran** (`FOLLOWUPS.md` item 146): that stub, patched once it
//!   has run and run twice more, with a byte beside it that never runs; and two functions of its
//!   own image patched in place, one after it has run, as a hook is, and one before, as a packer
//!   unpacks into its own image;
//! * **what its API calls were passed and returned** (`FOLLOWUPS.md` item 143): the file opened
//!   twice — written, then read back in two `ReadFile`s, the first into a buffer the program
//!   never reads — and two registry keys opened, one present and one absent, so a decoded
//!   listing has a path, flag words, a handle written back, a success, a named failure and a
//!   kernel write the recording never saw to show, all known here; and one environment variable
//!   nobody sets, asked for on a second thread, whose name is in that thread's registers only.
//!   (The runtime makes no other call that would be decoded on that thread: it asks for its
//!   own variables on the main thread.)
//! * **which handles it left open** (`FOLLOWUPS.md` item 144): `ttd-fixture-left-open.txt`,
//!   created and never closed, beside the output file closed both times it was opened;
//! * **which functions have one name** (`FOLLOWUPS.md` item 149): [`named_twice`], called once,
//!   and [`also_named_twice`], called twice, which the linker knows by the first one's name, so
//!   the debugger answers for the first and says nothing of the second; and two functions local
//!   to [`call_two_locals`], both called `local`, between which it cannot choose;
//! * **what its own functions were passed and returned** (`FOLLOWUPS.md` item 154), whose types
//!   the debug information gives: numbers that are not unsigned integers ([`typed_values`]), two
//!   structures that TTD does not give reliably ([`around_a_slice`] and [`wide_number`]), and
//!   calls whose return it does not find ([`calls_itself`] and [`calls_that_never_return`]);
//! * **which of its calls a panic left** (`FOLLOWUPS.md` item 159): [`returns_or_panics`], called
//!   four times from one place, of which every other one returns.
//!
//! Built by the tier with the toolchain's own `rustc` at opt-level 0, std only, so every copy in
//! the flag's data flow stays a load and a store that a value-origin walk has to follow. Nothing
//! here goes through Rust's `std::io`, which would add writes of its own to count around.

use std::ffi::c_void;

type Handle = *mut c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn GetEnvironmentVariableW(name: *const u16, value: *mut u16, size: u32) -> u32;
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
    fn GetHandleInformation(handle: Handle, flags: *mut u32) -> i32;
    fn ReadFile(
        file: Handle,
        buffer: *mut u8,
        len: u32,
        read: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn VirtualAlloc(address: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn VirtualProtect(address: *mut c_void, size: usize, protect: u32, old: *mut u32) -> i32;
    fn FlushInstructionCache(process: Handle, address: *const c_void, size: usize) -> i32;
    fn GetCurrentProcess() -> Handle;
    fn CreateFileMappingW(
        file: Handle,
        attributes: *mut c_void,
        protect: u32,
        size_high: u32,
        size_low: u32,
        name: *const u16,
    ) -> Handle;
    fn MapViewOfFile(
        mapping: Handle,
        access: u32,
        offset_high: u32,
        offset_low: u32,
        size: usize,
    ) -> *mut c_void;
    fn UnmapViewOfFile(address: *const c_void) -> i32;
    fn CreatePipe(read: *mut Handle, write: *mut Handle, attributes: *mut c_void, size: u32)
    -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        key: Handle,
        subkey: *const u16,
        options: u32,
        access: u32,
        result: *mut Handle,
    ) -> u32;
    fn RegCloseKey(key: Handle) -> u32;
}

const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const STD_ERROR_HANDLE: u32 = -12i32 as u32;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_READ: u32 = 0x8000_0000;
const FILE_SHARE_READ: u32 = 1;
const CREATE_ALWAYS: u32 = 2;
const OPEN_EXISTING: u32 = 3;
const KEY_READ: u32 = 0x2_0019;
/// `(HKEY)(ULONG_PTR)(LONG)0x80000002`: sign-extended, as the SDK header spells it.
const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const MEM_COMMIT_AND_RESERVE: u32 = 0x3000;
const MEM_COMMIT: u32 = 0x1000;
const SEC_RESERVE: u32 = 0x400_0000;
const FILE_MAP_WRITE: u32 = 2;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;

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

/// Where [`STUB`] is patched once it has run, and what with: `mov eax, 0x4242` on x86 and x64.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
const PATCH: (usize, [u8; 4]) = (1, [0x42, 0x42, 0x00, 0x00]);

/// `movz w0, #0x4242` on A64.
#[cfg(target_arch = "aarch64")]
const PATCH: (usize, [u8; 4]) = (0, [0x40, 0x48, 0x88, 0x52]);

/// Where in the stub's page a byte is written that nothing runs: data beside code.
const DATA_AT: usize = 0x800;

/// What [`hooked_in_image`] is patched to once it has run: `mov eax, 0x2222; ret` on x86 and x64.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
const HOOK: [u8; 6] = [0xB8, 0x22, 0x22, 0x00, 0x00, 0xC3];

/// `movz w0, #0x2222; ret` on A64.
#[cfg(target_arch = "aarch64")]
const HOOK: [u8; 8] = [0x40, 0x44, 0x84, 0x52, 0xC0, 0x03, 0x5F, 0xD6];

/// What [`unpacked_in_image`] is patched to before it first runs: `mov eax, 0x4444; ret` on x86
/// and x64.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
const UNPACKED: [u8; 6] = [0xB8, 0x44, 0x44, 0x00, 0x00, 0xC3];

/// `movz w0, #0x4444; ret` on A64.
#[cfg(target_arch = "aarch64")]
const UNPACKED: [u8; 8] = [0x80, 0x88, 0x88, 0x52, 0xC0, 0x03, 0x5F, 0xD6];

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

/// Reads back what [`create_output_file`] wrote, in two reads. The kernel fills both buffers;
/// the program compares the second after its call returns, which is the first read of those
/// bytes in user mode, and never reads the first at all.
#[inline(never)]
fn read_output_file() -> bool {
    let name: Vec<u16> = "ttd-fixture-output.txt\0".encode_utf16().collect();
    let mut unread = [0u8; 4];
    let mut buffer = [0u8; 16];
    let (mut first, mut read) = (0u32, 0u32);
    // SAFETY: `name` is NUL-terminated and outlives the call; both buffers and both counts
    // outlive the `ReadFile`s, each given its buffer's length; the handle is closed once.
    unsafe {
        let file = CreateFileW(
            name.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        );
        ReadFile(
            file,
            unread.as_mut_ptr(),
            unread.len() as u32,
            &mut first,
            std::ptr::null_mut(),
        );
        ReadFile(
            file,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            &mut read,
            std::ptr::null_mut(),
        );
        CloseHandle(file);
    }
    buffer.get(..read as usize) == Some(&b"oad"[..])
}

/// Creates a file and never closes it, so at the end of the recording it is the one handle the
/// program opened to a file and left open.
#[inline(never)]
fn leave_a_file_open() -> Handle {
    let name: Vec<u16> = "ttd-fixture-left-open.txt\0".encode_utf16().collect();
    // SAFETY: `name` is NUL-terminated and outlives the call; the handle is deliberately kept.
    unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            0,
            std::ptr::null_mut(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    }
}

/// Opens a key every Windows has and one no Windows has, and closes the one that opened.
#[inline(never)]
fn open_registry_keys() -> (u32, u32) {
    let present: Vec<u16> = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\0"
        .encode_utf16()
        .collect();
    let absent: Vec<u16> = "Software\\ttd-fixture-absent\0".encode_utf16().collect();
    let mut key: Handle = std::ptr::null_mut();
    let mut missing: Handle = std::ptr::null_mut();
    // SAFETY: both names are NUL-terminated and outlive the calls; each result is written by
    // the call it is passed to, and only a key that opened is closed.
    unsafe {
        let opened = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE as Handle,
            present.as_ptr(),
            0,
            KEY_READ,
            &mut key,
        );
        if opened == 0 {
            RegCloseKey(key);
        }
        let failed = RegOpenKeyExW(
            HKEY_CURRENT_USER as Handle,
            absent.as_ptr(),
            0,
            KEY_READ,
            &mut missing,
        );
        (opened, failed)
    }
}

/// Asks for a variable nobody sets, on a thread of its own: at that call's position the main
/// thread is somewhere else entirely, so a decode reading the main thread's registers would name
/// some other string, or none.
#[inline(never)]
fn read_variable_on_a_thread() -> u32 {
    std::thread::spawn(|| {
        let name: Vec<u16> = "TTD_FIXTURE_ON_A_THREAD\0".encode_utf16().collect();
        let mut value = [0u16; 8];
        // SAFETY: `name` is NUL-terminated, and `value` is the length passed; both outlive the
        // call.
        unsafe { GetEnvironmentVariableW(name.as_ptr(), value.as_mut_ptr(), value.len() as u32) }
    })
    .join()
    .unwrap_or(u32::MAX)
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
        let first = stub();
        VirtualProtect(page.cast(), 0x1000, PAGE_READWRITE, &mut old);
        for (i, byte) in PATCH.1.iter().enumerate() {
            std::ptr::write_volatile(page.add(PATCH.0 + i), *byte);
        }
        std::ptr::write_volatile(page.add(DATA_AT), 0xCC);
        VirtualProtect(page.cast(), 0x1000, PAGE_EXECUTE_READ, &mut old);
        FlushInstructionCache(GetCurrentProcess(), page.cast(), STUB.len());
        std::hint::black_box(stub());
        std::hint::black_box(stub());
        first
    }
}

/// A function of this image that runs, then is patched in place and runs again, as a hooked one
/// does.
#[inline(never)]
fn hooked_in_image() -> u32 {
    std::hint::black_box(0x1111)
}

/// A function of this image patched before it ever runs, as code a packer unpacks into its own
/// image is: these bytes never run.
#[inline(never)]
fn unpacked_in_image() -> u32 {
    std::hint::black_box(0x3333)
}

/// Writes `bytes` over the start of the function at `code`, in this image's own code.
///
/// # Safety
///
/// `code` is a function of at least `bytes.len()` bytes that is not running, and `bytes` are a
/// whole function of the same shape for this architecture.
#[inline(never)]
unsafe fn patch_in_image(code: *mut u8, bytes: &[u8]) {
    // SAFETY: the caller's contract; the page is made writable first and its protection put back.
    unsafe {
        let mut old = 0u32;
        VirtualProtect(code.cast(), bytes.len(), PAGE_EXECUTE_READWRITE, &mut old);
        for (i, byte) in bytes.iter().enumerate() {
            std::ptr::write_volatile(code.add(i), *byte);
        }
        VirtualProtect(code.cast(), bytes.len(), old, &mut old);
        FlushInstructionCache(GetCurrentProcess(), code.cast(), bytes.len());
    }
}

/// Runs [`hooked_in_image`], hooks it and runs it again; unpacks [`unpacked_in_image`] and runs
/// it.
#[inline(never)]
fn patch_own_image() -> (u32, u32, u32) {
    let hooked: fn() -> u32 = hooked_in_image;
    let unpacked: fn() -> u32 = unpacked_in_image;
    let before = std::hint::black_box(hooked)();
    // SAFETY: neither function is running, and each patch is a whole function of the `fn() ->
    // u32` shape.
    unsafe {
        patch_in_image(hooked as *mut u8, &HOOK);
        patch_in_image(unpacked as *mut u8, &UNPACKED);
    }
    (
        before,
        std::hint::black_box(hooked)(),
        std::hint::black_box(unpacked)(),
    )
}

/// Called once. The debugger finds it by its name in the debug information, `named_twice` in this
/// crate, which is the linker's name of [`also_named_twice`].
#[inline(never)]
fn named_twice() -> u32 {
    std::hint::black_box(0x149)
}

/// Called twice, and found by the name [`named_twice`] has only when both are asked for.
#[inline(never)]
#[unsafe(export_name = "analysis_fixture::named_twice")]
fn also_named_twice() -> u32 {
    std::hint::black_box(0x14A)
}

/// Two functions that the debug information gives one name, `call_two_locals::local`: the first
/// called once and the second twice.
#[inline(never)]
fn call_two_locals() -> u32 {
    let first = {
        #[inline(never)]
        fn local() -> u32 {
            std::hint::black_box(1)
        }
        local()
    };
    #[inline(never)]
    fn local() -> u32 {
        std::hint::black_box(2)
    }
    first + local() + local()
}

/// Memory committed where the program asked for no reservation: a page committed with no base and
/// `MEM_COMMIT` alone, which the kernel reserves as well; and a view of a section created
/// `SEC_RESERVE`, which is reserved until a page is committed into it.
#[inline(never)]
fn commit_without_reserving() {
    // SAFETY: each page written is committed first; the view is unmapped and the section closed
    // once, and the page left committed is never freed.
    unsafe {
        let alone =
            VirtualAlloc(std::ptr::null_mut(), 0x2000, MEM_COMMIT, PAGE_READWRITE) as *mut u8;
        if !alone.is_null() {
            std::ptr::write_volatile(alone, 1);
        }
        let section = CreateFileMappingW(
            usize::MAX as Handle,
            std::ptr::null_mut(),
            PAGE_READWRITE | SEC_RESERVE,
            0,
            0x1_0000,
            std::ptr::null(),
        );
        if section.is_null() {
            return;
        }
        let view = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0) as *mut u8;
        if !view.is_null() {
            VirtualAlloc(view.cast(), 0x1000, MEM_COMMIT, PAGE_READWRITE);
            std::ptr::write_volatile(view, 1);
            UnmapViewOfFile(view.cast());
        }
        CloseHandle(section);
    }
}

/// Writes more to a pipe than it holds, on a thread of its own, and reads one byte of it, which
/// is there once the write has begun. Nobody reads the rest, so the write is still waiting when
/// the process exits. So is another thread's call to close the handle, which waits for the write.
/// The recording has no return for either.
#[inline(never)]
fn calls_that_never_return() {
    let (mut read, mut pipe): (Handle, Handle) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: the call writes both handles, which are deliberately kept.
    if unsafe { CreatePipe(&mut read, &mut pipe, std::ptr::null_mut(), 0) } == 0 {
        return;
    }
    let pipe = pipe as usize;
    std::thread::spawn(move || write(pipe as Handle, &[b'.'; 0x1_0000]));
    let (mut first, mut count) = (0u8, 0u32);
    // SAFETY: `first` is the one byte asked for, and outlives the call.
    unsafe { ReadFile(read, &mut first, 1, &mut count, std::ptr::null_mut()) };
    // SAFETY: closes a handle of this function's own, which nothing uses after the write.
    std::thread::spawn(move || unsafe { CloseHandle(pipe as Handle) });
    // The process no longer has the handle once the close has begun.
    // SAFETY: asks about a handle, and `count` outlives the call.
    while unsafe { GetHandleInformation(pipe as Handle, &mut count) } != 0 {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// Values that are not unsigned integers: a `double`, a negative number and a `bool` passed, and
/// a negative number returned.
#[inline(never)]
fn typed_values(real: f64, negative: i32, yes: bool) -> i32 {
    std::hint::black_box((real, negative, yes));
    -9
}

/// A string slice, which is a structure, between two numbers.
#[inline(never)]
fn around_a_slice(before: u32, text: &str, after: u32) -> f64 {
    std::hint::black_box((before, text, after));
    1.5
}

/// A 16-byte integer passed and returned. TTD's analysis crashes when it is asked for one.
#[inline(never)]
fn wide_number(wide: u128) -> u128 {
    std::hint::black_box(wide)
}

/// Calls itself `depth` times, each time from the same place.
#[inline(never)]
fn calls_itself(depth: u32) -> u32 {
    match depth {
        0 => 7,
        _ => depth + calls_itself(depth - 1),
    }
}

/// Returns ten times an even number, and panics for an odd one.
#[inline(never)]
fn returns_or_panics(n: u32) -> u32 {
    assert!(n % 2 == 0);
    10 * n
}

/// Calls it from one place, and catches each panic there.
#[inline(never)]
fn call_what_panics() {
    // The hook there is by default would write to standard error.
    std::panic::set_hook(Box::new(|_| {}));
    for n in 1..=4 {
        let _ = std::panic::catch_unwind(|| std::hint::black_box(returns_or_panics(n)));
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

    calls_that_never_return();
    create_output_file();
    std::hint::black_box(read_output_file());
    std::hint::black_box(leave_a_file_open());
    std::hint::black_box(open_registry_keys());
    std::hint::black_box(read_variable_on_a_thread());

    let returned = run_unpacked_stub();
    write(stdout, format!("ttd-fixture: stub returned {returned:x}\n").as_bytes());
    commit_without_reserving();
    std::hint::black_box(patch_own_image());
    std::hint::black_box((named_twice(), also_named_twice(), also_named_twice()));
    std::hint::black_box(call_two_locals());
    std::hint::black_box(typed_values(-2.5, -7, true));
    std::hint::black_box(around_a_slice(5, "text", 6));
    std::hint::black_box(wide_number(1 << 100));
    std::hint::black_box(calls_itself(3));
    call_what_panics();
}
