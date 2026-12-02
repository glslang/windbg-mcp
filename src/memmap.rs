//! Engine-free pieces of W4 memory and handle inspection.
//!
//! DbgEng calls stay in `worker`; this module owns the byte-pattern seam and the one host snapshot
//! whose ABI has no safe wrapper in `windows-sys`. Search state is deliberately independent of a
//! debugger so overlaps and holes are testable without a target.

use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;

const SYSTEM_EXTENDED_HANDLE_INFORMATION: i32 = 64;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xc000_0004_u32 as i32;
const INITIAL_HANDLE_BYTES: usize = 64 * 1024;
const MAX_HANDLE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HostHandle {
    pub handle: u64,
    pub object: u64,
    pub object_type_index: u16,
    pub attributes: u32,
    pub granted_access: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SystemHandleEntry {
    object: *mut std::ffi::c_void,
    process_id: usize,
    handle: usize,
    granted_access: u32,
    creator_backtrace_index: u16,
    object_type_index: u16,
    attributes: u32,
    reserved: u32,
}

/// One host-wide handle snapshot, narrowed to `process_id` before it leaves this module.
///
/// The system API is needed only for enumeration and the object address. DbgEng remains the
/// authority for each returned handle's type, name and reference counts in the selected target.
pub(crate) fn host_handles(process_id: u32) -> Result<Vec<HostHandle>, String> {
    let word = std::mem::size_of::<usize>();
    let mut bytes = INITIAL_HANDLE_BYTES;
    loop {
        let words = bytes.div_ceil(word);
        let mut buffer = vec![0usize; words];
        let mut needed = 0u32;
        // SAFETY: `buffer` is writable for `words * size_of::<usize>()` bytes and is aligned for
        // every pointer-sized field in SYSTEM_HANDLE_INFORMATION_EX. The call retains no pointer.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buffer.as_mut_ptr().cast(),
                u32::try_from(buffer.len() * word).map_err(|_| "handle buffer is too large")?,
                &mut needed,
            )
        };
        if status >= 0 {
            let used = if needed == 0 {
                buffer.len() * word
            } else {
                needed as usize
            };
            return decode_host_handles(&buffer, used, process_id);
        }
        if status != STATUS_INFO_LENGTH_MISMATCH {
            return Err(format!(
                "NtQuerySystemInformation(SystemExtendedHandleInformation) returned NTSTATUS \
                 {:#010x}",
                status as u32
            ));
        }
        let requested = (needed as usize).max(bytes.saturating_mul(2));
        if requested > MAX_HANDLE_BYTES || requested <= bytes {
            return Err(format!(
                "the host handle snapshot needs {requested} bytes, above the \
                 {MAX_HANDLE_BYTES}-byte safety cap"
            ));
        }
        bytes = requested.next_multiple_of(word);
    }
}

fn decode_host_handles(
    buffer: &[usize],
    used_bytes: usize,
    process_id: u32,
) -> Result<Vec<HostHandle>, String> {
    let header_bytes = 2 * std::mem::size_of::<usize>();
    if used_bytes < header_bytes || used_bytes > std::mem::size_of_val(buffer) {
        return Err("the host handle snapshot has an invalid byte count".into());
    }
    let count = buffer[0];
    let row_bytes = std::mem::size_of::<SystemHandleEntry>();
    let available = (used_bytes - header_bytes) / row_bytes;
    if count > available {
        return Err(format!(
            "the host handle snapshot declares {count} rows but contains {available}"
        ));
    }
    // SAFETY: the allocation is `usize`-aligned, the two-word header leaves the entry alignment
    // intact, and `count <= available` proves the slice lies inside `used_bytes`.
    let entries = unsafe {
        std::slice::from_raw_parts(buffer.as_ptr().add(2).cast::<SystemHandleEntry>(), count)
    };
    let mut rows: Vec<_> = entries
        .iter()
        .filter(|entry| entry.process_id == process_id as usize)
        .map(|entry| HostHandle {
            handle: entry.handle as u64,
            object: entry.object as usize as u64,
            object_type_index: entry.object_type_index,
            attributes: entry.attributes,
            granted_access: entry.granted_access,
        })
        .collect();
    rows.sort_unstable_by_key(|entry| entry.handle);
    Ok(rows)
}

/// Incremental exact-byte matching with overlaps across adjacent reads.
pub(crate) struct MatchScanner {
    pattern: Vec<u8>,
    tail: Vec<u8>,
    next: Option<u64>,
}

impl MatchScanner {
    pub(crate) fn new(pattern: Vec<u8>) -> Self {
        assert!(!pattern.is_empty(), "a search pattern must not be empty");
        Self {
            pattern,
            tail: Vec::new(),
            next: None,
        }
    }

    /// Feed one readable range. A non-contiguous address starts a new range; no match crosses a
    /// hole. Returned addresses include overlaps (`aaa` contains `aa` at offsets 0 and 1).
    pub(crate) fn feed(&mut self, address: u64, bytes: &[u8]) -> Vec<u64> {
        if self.next != Some(address) {
            self.tail.clear();
        }
        let tail_len = self.tail.len();
        let base = address.saturating_sub(tail_len as u64);
        let mut joined = Vec::with_capacity(tail_len + bytes.len());
        joined.extend_from_slice(&self.tail);
        joined.extend_from_slice(bytes);
        let found = joined
            .windows(self.pattern.len())
            .enumerate()
            .filter_map(|(offset, window)| {
                (window == self.pattern).then_some(base.saturating_add(offset as u64))
            })
            .collect();

        let keep = self.pattern.len().saturating_sub(1).min(joined.len());
        self.tail.clear();
        self.tail.extend_from_slice(&joined[joined.len() - keep..]);
        self.next = address.checked_add(bytes.len() as u64);
        found
    }

    pub(crate) fn gap(&mut self) {
        self.tail.clear();
        self.next = None;
    }

    /// Resume far enough back to rebuild the readable suffix retained for a cross-read match.
    /// A gap clears that suffix, so a continuation never backs into unreadable memory.
    pub(crate) fn continuation(&self, start: u64, cursor: u64) -> u64 {
        cursor.saturating_sub(self.tail.len() as u64).max(start)
    }
}

/// Accept either the zero-extended or canonical sign-extended spelling of a 32-bit pointer.
pub(crate) fn pointer32(value: u64) -> Option<u32> {
    let narrowed = value as u32;
    (value == u64::from(narrowed) || value == (narrowed as i32 as i64 as u64)).then_some(narrowed)
}

pub(crate) fn protection_flags(raw: u32) -> Vec<String> {
    let base = match raw & 0xff {
        0x01 => Some("no_access"),
        0x02 => Some("read_only"),
        0x04 => Some("read_write"),
        0x08 => Some("write_copy"),
        0x10 => Some("execute"),
        0x20 => Some("execute_read"),
        0x40 => Some("execute_read_write"),
        0x80 => Some("execute_write_copy"),
        _ => None,
    };
    let mut flags = Vec::new();
    if let Some(base) = base {
        flags.push(base.into());
    }
    for (bit, name) in [
        (0x100, "guard"),
        (0x200, "no_cache"),
        (0x400, "write_combine"),
        (0x4000_0000, "targets_invalid"),
    ] {
        if raw & bit != 0 {
            flags.push(name.into());
        }
    }
    flags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_crosses_reads_but_not_holes_and_keeps_overlaps() {
        let mut scan = MatchScanner::new(b"aba".to_vec());
        assert!(scan.feed(0x1000, b"xxab").is_empty());
        assert_eq!(scan.continuation(0x1000, 0x1004), 0x1002);
        assert_eq!(scan.feed(0x1004, b"ababa"), vec![0x1002, 0x1004, 0x1006]);

        scan.gap();
        assert_eq!(scan.continuation(0x1000, 0x2000), 0x2000);
        assert!(scan.feed(0x2000, b"ab").is_empty());
        assert!(scan.feed(0x3000, b"a").is_empty());
    }

    #[test]
    fn x86_pointers_accept_canonical_extensions_only() {
        assert_eq!(pointer32(0xffa8_fe54), Some(0xffa8_fe54));
        assert_eq!(pointer32(0xffff_ffff_ffa8_fe54), Some(0xffa8_fe54));
        assert_eq!(pointer32(0x0000_0001_ffa8_fe54), None);
        assert_eq!(pointer32(0xffff_ffff_7fa8_fe54), None);
    }

    #[test]
    fn protection_names_keep_the_raw_word_for_unknown_bits() {
        assert_eq!(
            protection_flags(0x04 | 0x100 | 0x8000),
            vec!["read_write", "guard"]
        );
        assert!(protection_flags(0x8000).is_empty());
    }

    #[test]
    fn host_handle_snapshot_decoder_checks_lengths_and_filters_pid() {
        let header = 2 * std::mem::size_of::<usize>();
        let row = std::mem::size_of::<SystemHandleEntry>();
        let words = (header + 2 * row).div_ceil(std::mem::size_of::<usize>());
        let mut buffer = vec![0usize; words];
        buffer[0] = 2;
        let entries = unsafe {
            std::slice::from_raw_parts_mut(
                buffer.as_mut_ptr().add(2).cast::<SystemHandleEntry>(),
                2,
            )
        };
        entries[0] = SystemHandleEntry {
            object: 0x1234usize as *mut _,
            process_id: 42,
            handle: 0x80,
            granted_access: 0x1f0003,
            creator_backtrace_index: 0,
            object_type_index: 7,
            attributes: 2,
            reserved: 0,
        };
        entries[1] = SystemHandleEntry {
            process_id: 43,
            ..entries[0]
        };
        assert_eq!(
            decode_host_handles(&buffer, header + 2 * row, 42).unwrap(),
            vec![HostHandle {
                handle: 0x80,
                object: 0x1234,
                object_type_index: 7,
                attributes: 2,
                granted_access: 0x1f0003,
            }]
        );
        assert!(decode_host_handles(&buffer, header + row, 42).is_err());
    }
}
