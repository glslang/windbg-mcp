//! Host-side wait-chain evidence for `hang_triage`.
//!
//! WCT is deliberately narrower than the debugger inventory: a TID from a dump, trace, remote
//! machine or kernel target must never be looked up on this host, where it may name an unrelated
//! live thread. The worker enforces that provenance gate before constructing [`WaitChainReader`].

use std::cell::UnsafeCell;
use std::ffi::c_void;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_NOT_ALL_ASSIGNED, ERROR_SUCCESS,
    ERROR_TOO_MANY_THREADS, GetLastError, HANDLE, SetLastError,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_DEBUG_NAME,
    SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CloseThreadWaitChainSession, GetThreadWaitChain, OpenThreadWaitChainSession,
    WAITCHAIN_NODE_INFO, WCT_ASYNC_OPEN_FLAG, WCT_MAX_NODE_COUNT, WCT_OUT_OF_PROC_CS_FLAG,
    WCT_OUT_OF_PROC_FLAG, WctAlpcType as WCT_ALPC_TYPE,
    WctComActivationType as WCT_COM_ACTIVATION_TYPE, WctComType as WCT_COM_TYPE,
    WctCriticalSectionType as WCT_CRITICAL_SECTION_TYPE, WctMutexType as WCT_MUTEX_TYPE,
    WctProcessWaitType as WCT_PROCESS_WAIT_TYPE, WctSendMessageType as WCT_SEND_MESSAGE_TYPE,
    WctSmbIoType as WCT_SMB_IO_TYPE, WctSocketIoType as WCT_SOCKET_IO_TYPE,
    WctStatusAbandoned as WCT_STATUS_ABANDONED, WctStatusBlocked as WCT_STATUS_BLOCKED,
    WctStatusError as WCT_STATUS_ERROR, WctStatusNoAccess as WCT_STATUS_NO_ACCESS,
    WctStatusNotOwned as WCT_STATUS_NOT_OWNED, WctStatusOwned as WCT_STATUS_OWNED,
    WctStatusPidOnly as WCT_STATUS_PID_ONLY, WctStatusPidOnlyRpcss as WCT_STATUS_PID_ONLY_RPCSS,
    WctStatusRunning as WCT_STATUS_RUNNING, WctStatusUnknown as WCT_STATUS_UNKNOWN,
    WctThreadType as WCT_THREAD_TYPE, WctThreadWaitType as WCT_THREAD_WAIT_TYPE,
    WctUnknownType as WCT_UNKNOWN_TYPE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::structured::{ThreadWaitChain, WaitChainNode, WaitCycle, WaitEdge};

/// One cancellable WCT session reused across every selected thread in a local debuggee.
pub(crate) struct WaitChainReader(*mut c_void);

struct QueryState {
    count: UnsafeCell<u32>,
    nodes: UnsafeCell<[WAITCHAIN_NODE_INFO; WCT_MAX_NODE_COUNT as usize]>,
    is_cycle: UnsafeCell<i32>,
    complete: Mutex<Option<mpsc::Sender<RawWaitChain>>>,
}

// SAFETY: Windows owns the three UnsafeCell values from the accepted GetThreadWaitChain call
// through its one callback. Rust never reads them: the callback copies from the pointers Windows
// passes back, and the querying thread waits on the channel. The mutex is the only Rust-shared
// mutable value.
unsafe impl Send for QueryState {}
// SAFETY: the ownership protocol above permits one Windows writer and no Rust reader.
unsafe impl Sync for QueryState {}

struct RawWaitChain {
    status: u32,
    count: u32,
    nodes: Vec<WAITCHAIN_NODE_INFO>,
    is_cycle: bool,
}

unsafe extern "system" fn wait_chain_callback(
    _handle: *mut c_void,
    context: usize,
    status: u32,
    count: *mut u32,
    nodes: *mut WAITCHAIN_NODE_INFO,
    is_cycle: *mut i32,
) {
    // SAFETY: query() created exactly one callback-owned strong reference for this accepted WCT
    // call. WCT invokes its callback once; consuming that reference keeps the buffers and sender
    // live throughout this function.
    let query = unsafe { Arc::from_raw(context as *const QueryState) };
    let count_value = if count.is_null() {
        0
    } else {
        // SAFETY: WCT supplies the same live out pointer accepted by GetThreadWaitChain.
        unsafe { *count }
    };
    let available = count_value.min(WCT_MAX_NODE_COUNT) as usize;
    let copied = if nodes.is_null() || available == 0 {
        Vec::new()
    } else {
        // SAFETY: the query buffer holds WCT_MAX_NODE_COUNT records and remains owned by `query`.
        unsafe { std::slice::from_raw_parts(nodes, available) }.to_vec()
    };
    let cycle = if is_cycle.is_null() {
        false
    } else {
        // SAFETY: WCT supplies the live BOOL out pointer accepted by GetThreadWaitChain.
        unsafe { *is_cycle != 0 }
    };
    if let Some(sender) = query.complete.lock().expect("WCT callback mutex").take() {
        let _ = sender.send(RawWaitChain {
            status,
            count: count_value,
            nodes: copied,
            is_cycle: cycle,
        });
    }
}

impl WaitChainReader {
    pub(crate) fn open() -> Result<Self, String> {
        enable_debug_privilege()?;
        // SAFETY: the callback obeys WCT's system ABI and every query gives it an Arc-owned context.
        let handle =
            unsafe { OpenThreadWaitChainSession(WCT_ASYNC_OPEN_FLAG, Some(wait_chain_callback)) };
        if handle.is_null() {
            return Err(last_error("opening the Windows wait-chain session"));
        }
        Ok(Self(handle))
    }

    pub(crate) fn query(&mut self, thread_id: u32, within: Duration) -> ThreadWaitChain {
        if self.0.is_null() {
            return failed_chain(
                thread_id,
                "the Windows wait-chain session was cancelled after an earlier timeout".into(),
            );
        }
        if within.is_zero() {
            return failed_chain(
                thread_id,
                "the wait-chain survey budget was exhausted".into(),
            );
        }

        let (sender, receiver) = mpsc::channel();
        let query = Arc::new(QueryState {
            count: UnsafeCell::new(WCT_MAX_NODE_COUNT),
            nodes: UnsafeCell::new([WAITCHAIN_NODE_INFO::default(); WCT_MAX_NODE_COUNT as usize]),
            is_cycle: UnsafeCell::new(0),
            complete: Mutex::new(Some(sender)),
        });
        // One reference belongs to the callback. On cancellation WCT may never call it, so that
        // reference is deliberately leaked: retaining a few kilobytes in this disposable worker
        // is safer than freeing an out buffer Windows may still complete against.
        let callback_context = Arc::into_raw(Arc::clone(&query)) as usize;
        unsafe { SetLastError(ERROR_SUCCESS) };
        // SAFETY: the handle remains live, the Arc pins all out buffers through the callback, and
        // callback_context is one callback-owned strong reference.
        let ok = unsafe {
            GetThreadWaitChain(
                self.0,
                callback_context,
                // The engine worker and its debuggee are different processes by design. Follow
                // waits into that local process, including its critical sections, only after the
                // caller has proved this is not a dump, trace, remote process or kernel target.
                WCT_OUT_OF_PROC_FLAG | WCT_OUT_OF_PROC_CS_FLAG,
                thread_id,
                query.count.get(),
                (*query.nodes.get()).as_mut_ptr(),
                query.is_cycle.get(),
            )
        };
        // An accepted async call returns FALSE/ERROR_IO_PENDING. Any other immediate result has no
        // documented callback, so reclaim its callback reference before returning.
        let error = unsafe { GetLastError() };
        if ok != 0 || error != ERROR_IO_PENDING {
            // SAFETY: WCT did not accept the asynchronous call, so the callback cannot consume it.
            drop(unsafe { Arc::from_raw(callback_context as *const QueryState) });
            return failed_chain(
                thread_id,
                if ok != 0 {
                    "an asynchronous Windows wait-chain query completed without its callback".into()
                } else {
                    format!(
                        "querying the Windows wait chain failed with Windows error {error} \
                         ({error:#x})"
                    )
                },
            );
        }

        match receiver.recv_timeout(within) {
            Ok(raw) => completed_chain(thread_id, raw),
            Err(mpsc::RecvTimeoutError::Disconnected) => failed_chain(
                thread_id,
                "the Windows wait-chain callback ended without a result".into(),
            ),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // SAFETY: closing an async WCT session is the documented cancellation operation.
                unsafe { CloseThreadWaitChainSession(self.0) };
                self.0 = std::ptr::null_mut();
                failed_chain(
                    thread_id,
                    format!(
                        "the Windows wait-chain query exceeded its {} ms survey bound and was \
                         cancelled",
                        within.as_millis()
                    ),
                )
            }
        }
    }
}

fn completed_chain(thread_id: u32, raw: RawWaitChain) -> ThreadWaitChain {
    let truncated = raw.count > WCT_MAX_NODE_COUNT
        || matches!(raw.status, ERROR_MORE_DATA | ERROR_TOO_MANY_THREADS);
    if !matches!(
        raw.status,
        ERROR_SUCCESS | ERROR_MORE_DATA | ERROR_TOO_MANY_THREADS
    ) {
        return failed_chain(
            thread_id,
            format!(
                "the Windows wait-chain callback failed with Windows error {} ({:#x})",
                raw.status, raw.status
            ),
        );
    }
    let nodes: Vec<_> = raw.nodes.into_iter().map(node).collect();
    let state = match nodes.first() {
        Some(WaitChainNode::Thread { status, .. }) => Some(status.clone()),
        _ => None,
    };
    let wait_reason = match nodes.get(1) {
        Some(WaitChainNode::Object { object_type, .. }) => Some(object_type.clone()),
        _ => None,
    };
    ThreadWaitChain {
        thread_id,
        state,
        wait_reason,
        nodes,
        cycle_reported: raw.is_cycle,
        truncated,
        error: None,
    }
}

fn failed_chain(thread_id: u32, error: String) -> ThreadWaitChain {
    ThreadWaitChain {
        thread_id,
        state: None,
        wait_reason: None,
        nodes: Vec::new(),
        cycle_reported: false,
        truncated: false,
        error: Some(error),
    }
}

/// WCT requires `SeDebugPrivilege` to traverse another process. DbgEng can launch a same-user
/// target while that privilege is merely present and disabled, so make the narrower WCT
/// prerequisite explicit in this disposable per-session worker before opening the WCT handle.
fn enable_debug_privilege() -> Result<(), String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a valid pseudo-handle and `token` is writable.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &raw mut token,
        )
    } == 0
    {
        return Err(last_error("opening the engine worker token for WCT"));
    }
    struct Token(HANDLE);
    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: this is the owned non-null handle returned by OpenProcessToken.
            unsafe { CloseHandle(self.0) };
        }
    }
    let token = Token(token);
    let mut luid = Default::default();
    // SAFETY: the local-system name is null, SE_DEBUG_NAME is a static terminated string, and
    // `luid` is writable.
    if unsafe { LookupPrivilegeValueW(std::ptr::null(), SE_DEBUG_NAME, &raw mut luid) } == 0 {
        return Err(last_error("resolving SeDebugPrivilege for WCT"));
    }
    let privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // AdjustTokenPrivileges can return success while reporting ERROR_NOT_ALL_ASSIGNED through
    // last-error, so clear the slot and inspect it after the call.
    unsafe { SetLastError(ERROR_SUCCESS) };
    // SAFETY: `token` has TOKEN_ADJUST_PRIVILEGES, `privileges` contains one valid entry, and no
    // previous-state buffer is requested.
    if unsafe {
        AdjustTokenPrivileges(
            token.0,
            0,
            &raw const privileges,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(last_error("enabling SeDebugPrivilege for WCT"));
    }
    // SAFETY: read immediately after AdjustTokenPrivileges.
    let code = unsafe { GetLastError() };
    if code == ERROR_NOT_ALL_ASSIGNED {
        return Err(
            "the engine worker token does not hold SeDebugPrivilege, which Windows WCT requires \
             to inspect a separate debuggee process"
                .into(),
        );
    }
    Ok(())
}

impl Drop for WaitChainReader {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this is the non-null handle returned by OpenThreadWaitChainSession, closed
            // once here or on timeout.
            unsafe { CloseThreadWaitChainSession(self.0) };
        }
    }
}

fn last_error(action: &str) -> String {
    // Read immediately after the failing WCT call, before formatting can make another host call.
    let code = unsafe { GetLastError() };
    format!("{action} failed with Windows error {code} ({code:#x})")
}

fn node(raw: WAITCHAIN_NODE_INFO) -> WaitChainNode {
    if raw.ObjectType == WCT_THREAD_TYPE {
        // SAFETY: WCT selects ThreadObject for WctThreadType.
        let thread = unsafe { raw.Anonymous.ThreadObject };
        WaitChainNode::Thread {
            process_id: thread.ProcessId,
            thread_id: thread.ThreadId,
            status: status_name(raw.ObjectStatus).to_string(),
            status_code: raw.ObjectStatus,
            wait_time_ms: thread.WaitTime,
            context_switches: thread.ContextSwitches,
        }
    } else {
        // SAFETY: every non-thread WCT node selects LockObject.
        let object = unsafe { raw.Anonymous.LockObject };
        let end = object
            .ObjectName
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(object.ObjectName.len());
        let name = (end != 0).then(|| String::from_utf16_lossy(&object.ObjectName[..end]));
        WaitChainNode::Object {
            object_type: object_type_name(raw.ObjectType).to_string(),
            object_type_code: raw.ObjectType,
            status: status_name(raw.ObjectStatus).to_string(),
            status_code: raw.ObjectStatus,
            name,
            alertable: object.Alertable != 0,
        }
    }
}

fn object_type_name(value: i32) -> &'static str {
    match value {
        WCT_CRITICAL_SECTION_TYPE => "critical_section",
        WCT_SEND_MESSAGE_TYPE => "send_message",
        WCT_MUTEX_TYPE => "mutex",
        WCT_ALPC_TYPE => "alpc",
        WCT_COM_TYPE => "com",
        WCT_THREAD_WAIT_TYPE => "thread_wait",
        WCT_PROCESS_WAIT_TYPE => "process_wait",
        WCT_THREAD_TYPE => "thread",
        WCT_COM_ACTIVATION_TYPE => "com_activation",
        WCT_UNKNOWN_TYPE => "unknown",
        WCT_SOCKET_IO_TYPE => "socket_io",
        WCT_SMB_IO_TYPE => "smb_io",
        _ => "unrecognized",
    }
}

fn status_name(value: i32) -> &'static str {
    match value {
        WCT_STATUS_NO_ACCESS => "no_access",
        WCT_STATUS_RUNNING => "running",
        WCT_STATUS_BLOCKED => "blocked",
        WCT_STATUS_PID_ONLY => "pid_only",
        WCT_STATUS_PID_ONLY_RPCSS => "pid_only_rpcss",
        WCT_STATUS_OWNED => "owned",
        WCT_STATUS_NOT_OWNED => "not_owned",
        WCT_STATUS_ABANDONED => "abandoned",
        WCT_STATUS_UNKNOWN => "unknown",
        WCT_STATUS_ERROR => "error",
        _ => "unrecognized",
    }
}

/// Concrete waiter -> object -> owner triples in one alternating WCT chain.
pub(crate) fn edges(chain: &ThreadWaitChain) -> Vec<WaitEdge> {
    chain
        .nodes
        .windows(3)
        .step_by(2)
        .filter_map(|nodes| match (&nodes[0], &nodes[1], &nodes[2]) {
            (
                WaitChainNode::Thread {
                    process_id: waiter_process_id,
                    thread_id: waiter_thread_id,
                    ..
                },
                WaitChainNode::Object {
                    object_type,
                    object_type_code,
                    name,
                    ..
                },
                WaitChainNode::Thread {
                    process_id: owner_process_id,
                    thread_id: owner_thread_id,
                    ..
                },
            ) if *waiter_thread_id != 0 && *owner_thread_id != 0 => Some(WaitEdge {
                waiter_process_id: *waiter_process_id,
                waiter_thread_id: *waiter_thread_id,
                owner_process_id: *owner_process_id,
                owner_thread_id: *owner_thread_id,
                object_type: object_type.clone(),
                object_type_code: *object_type_code,
                object_name: name.clone(),
            }),
            _ => None,
        })
        .collect()
}

/// A deadlock only when WCT reported a cycle and the concrete owner edges close it.
pub(crate) fn closed_cycle(chain: &ThreadWaitChain) -> Option<WaitCycle> {
    if !chain.cycle_reported || chain.truncated || chain.error.is_some() {
        return None;
    }
    let edges = edges(chain);
    let last = edges.last()?;
    // WCT may put an acyclic prefix before the cycle: A -> B -> C -> B. Its final owner is the
    // repeated node that closes the cycle, not necessarily the thread this query started from.
    let start = edges.iter().rposition(|edge| {
        edge.waiter_process_id == last.owner_process_id
            && edge.waiter_thread_id == last.owner_thread_id
    })?;
    let cycle_edges = &edges[start..];
    if !cycle_edges.windows(2).all(|pair| {
        pair[0].owner_process_id == pair[1].waiter_process_id
            && pair[0].owner_thread_id == pair[1].waiter_thread_id
    }) {
        return None;
    }
    let mut thread_ids: Vec<_> = cycle_edges
        .iter()
        .map(|edge| edge.waiter_thread_id)
        .collect();
    thread_ids.push(last.owner_thread_id);
    Some(WaitCycle {
        thread_ids,
        edges: cycle_edges.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn thread(pid: u32, tid: u32, status: &str) -> WaitChainNode {
        WaitChainNode::Thread {
            process_id: pid,
            thread_id: tid,
            status: status.into(),
            status_code: 0,
            wait_time_ms: 0,
            context_switches: 0,
        }
    }

    fn object(name: &str) -> WaitChainNode {
        WaitChainNode::Object {
            object_type: "critical_section".into(),
            object_type_code: WCT_CRITICAL_SECTION_TYPE,
            status: "owned".into(),
            status_code: WCT_STATUS_OWNED,
            name: Some(name.into()),
            alertable: false,
        }
    }

    #[test]
    fn two_thread_deadlock_becomes_two_edges_and_one_closed_cycle() {
        let chain = ThreadWaitChain {
            thread_id: 10,
            state: Some("blocked".into()),
            wait_reason: Some("critical_section".into()),
            nodes: vec![
                thread(1, 10, "blocked"),
                object("B"),
                thread(1, 20, "blocked"),
                object("A"),
                thread(1, 10, "blocked"),
            ],
            cycle_reported: true,
            truncated: false,
            error: None,
        };
        let found = closed_cycle(&chain).expect("the concrete owner chain closes");
        assert_eq!(found.thread_ids, vec![10, 20, 10]);
        assert_eq!(found.edges.len(), 2);
        assert_eq!(found.edges[0].waiter_thread_id, 10);
        assert_eq!(found.edges[0].owner_thread_id, 20);
        assert_eq!(found.edges[1].waiter_thread_id, 20);
        assert_eq!(found.edges[1].owner_thread_id, 10);
    }

    #[test]
    fn blocked_chain_without_a_cycle_is_not_a_deadlock() {
        let chain = ThreadWaitChain {
            thread_id: 10,
            state: Some("blocked".into()),
            wait_reason: Some("critical_section".into()),
            nodes: vec![
                thread(1, 10, "blocked"),
                object("held"),
                thread(1, 20, "running"),
            ],
            cycle_reported: false,
            truncated: false,
            error: None,
        };
        assert_eq!(edges(&chain).len(), 1);
        assert!(closed_cycle(&chain).is_none());
    }

    #[test]
    fn unresolved_thread_ids_remain_raw_nodes_but_not_concrete_edges() {
        for nodes in [
            vec![
                thread(1, 0, "blocked"),
                object("unresolved waiter"),
                thread(1, 20, "blocked"),
            ],
            vec![
                thread(1, 10, "blocked"),
                object("unresolved owner"),
                thread(1, 0, "unknown"),
            ],
        ] {
            let chain = ThreadWaitChain {
                thread_id: 10,
                state: Some("blocked".into()),
                wait_reason: Some("critical_section".into()),
                nodes,
                cycle_reported: true,
                truncated: false,
                error: None,
            };
            assert_eq!(chain.nodes.len(), 3, "the WCT evidence remains available");
            assert!(edges(&chain).is_empty());
            assert!(closed_cycle(&chain).is_none());
        }
    }

    #[test]
    fn an_acyclic_prefix_does_not_hide_the_closed_suffix() {
        let chain = ThreadWaitChain {
            thread_id: 5,
            state: Some("blocked".into()),
            wait_reason: Some("critical_section".into()),
            nodes: vec![
                thread(1, 5, "blocked"),
                object("prefix"),
                thread(1, 10, "blocked"),
                object("B"),
                thread(1, 20, "blocked"),
                object("A"),
                thread(1, 10, "blocked"),
            ],
            cycle_reported: true,
            truncated: false,
            error: None,
        };
        let found = closed_cycle(&chain).expect("the closed suffix is concrete");
        assert_eq!(found.thread_ids, vec![10, 20, 10]);
        assert_eq!(found.edges.len(), 2);
        assert_eq!(found.edges[0].waiter_thread_id, 10);
    }

    #[test]
    fn a_same_tid_from_another_process_does_not_close_the_cycle() {
        let chain = ThreadWaitChain {
            thread_id: 10,
            state: Some("blocked".into()),
            wait_reason: Some("critical_section".into()),
            nodes: vec![
                thread(1, 10, "blocked"),
                object("held"),
                thread(2, 10, "blocked"),
            ],
            cycle_reported: true,
            truncated: false,
            error: None,
        };
        assert!(closed_cycle(&chain).is_none());
    }

    #[test]
    fn a_cycle_flag_without_a_closed_owner_chain_is_only_a_candidate() {
        let chain = ThreadWaitChain {
            thread_id: 10,
            state: Some("blocked".into()),
            wait_reason: Some("critical_section".into()),
            nodes: vec![
                thread(1, 10, "blocked"),
                object("held"),
                thread(1, 20, "blocked"),
            ],
            cycle_reported: true,
            truncated: false,
            error: None,
        };
        assert!(closed_cycle(&chain).is_none());
    }
}
