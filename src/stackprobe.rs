//! Opt-in capability probe for stack-lineage M0.
//!
//! This is deliberately not an MCP tool and produces no verdict. It launches one disposable
//! control fixture, measures the typed DbgEng surface available at its stable stop, emits a
//! versioned JSON observation, and lets the worker-owned engine tear the process down. Production
//! lineage code must consume conclusions captured from this probe, not parse its debugger-text
//! oracle.

use std::collections::BTreeSet;
use std::io::Write;
use std::mem::size_of;
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, bail};
use dbgscope::dbgeng::{DebugEngine, StackFrame, ThreadContext, WaitOutcome};
use serde::Serialize;
use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_AMD64, CONTEXT_XSTATE_AMD64,
};
#[cfg(target_arch = "x86_64")]
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT_ALL_AMD64, GetEnabledXStateFeatures, GetThreadContext, GetXStateFeaturesMask,
    InitializeContext, LocateXStateFeature, SetXStateFeaturesMask,
};
use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;
use windows_sys::Win32::System::SystemServices::PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY;
#[cfg(target_arch = "x86_64")]
use windows_sys::Win32::System::SystemServices::{XSAVE_CET_U_FORMAT, XSTATE_CET_U};
use windows_sys::Win32::System::Threading::{
    GetProcessMitigationPolicy, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    ProcessUserShadowStackPolicy,
};
#[cfg(target_arch = "x86_64")]
use windows_sys::Win32::System::Threading::{OpenThread, THREAD_GET_CONTEXT};

pub(crate) const PROBE_FLAG: &str = "--stack-lineage-probe";

const SCHEMA: &str = "windbg-mcp.stack-lineage-probe.v1";
const DEFAULT_FRAMES: usize = 64;
const DEFAULT_SHADOW_ENTRIES: usize = 64;
const DEFAULT_TIMEOUT_MS: u32 = 10_000;
const MAX_FRAMES: usize = 256;
const MAX_SHADOW_ENTRIES: usize = 512;
const CASES: [&str; 5] = ["normal", "tail", "seh", "threadpool", "fiber"];

#[derive(Debug, PartialEq, Eq)]
struct Config {
    target: PathBuf,
    dump: Option<PathBuf>,
    case_name: String,
    frames: usize,
    shadow_entries: usize,
    timeout_ms: u32,
}

impl Config {
    fn parse(args: &[String]) -> Result<Self> {
        let mut target = None;
        let mut dump = None;
        let mut case_name = "normal".to_string();
        let mut frames = DEFAULT_FRAMES;
        let mut shadow_entries = DEFAULT_SHADOW_ENTRIES;
        let mut timeout_ms = DEFAULT_TIMEOUT_MS;
        let mut at = 0;
        while at < args.len() {
            let flag = &args[at];
            at += 1;
            let value = || {
                args.get(at)
                    .ok_or_else(|| anyhow!("`{flag}` requires a value"))
            };
            match flag.as_str() {
                "--target" => target = Some(PathBuf::from(value()?)),
                "--dump" => dump = Some(PathBuf::from(value()?)),
                "--case" => case_name = value()?.clone(),
                "--frames" => frames = parse_bounded(value()?, flag, 1, MAX_FRAMES)?,
                "--shadow-entries" => {
                    shadow_entries = parse_bounded(value()?, flag, 1, MAX_SHADOW_ENTRIES)?
                }
                "--timeout-ms" => timeout_ms = parse_bounded(value()?, flag, 1, u32::MAX)?,
                _ => bail!(
                    "unknown stack-lineage probe argument `{flag}`; expected --target, --dump, \
                     --case, --frames, --shadow-entries or --timeout-ms"
                ),
            }
            at += 1;
        }
        let target = target.ok_or_else(|| anyhow!("the stack-lineage probe requires --target"))?;
        if !CASES.contains(&case_name.as_str()) {
            bail!(
                "unsupported probe case `{case_name}`; expected {}",
                CASES.join(", ")
            );
        }
        Ok(Self {
            target,
            dump,
            case_name,
            frames,
            shadow_entries,
            timeout_ms,
        })
    }

    fn command_line(&self) -> Result<String> {
        if !self.target.is_file() {
            bail!("probe target `{}` is not a file", self.target.display());
        }
        let target = self.target.to_string_lossy();
        if target.contains('"') {
            bail!("probe target path contains a double quote");
        }
        Ok(format!("\"{target}\" {}", self.case_name))
    }

    fn dump_path(&self) -> Result<Option<PathBuf>> {
        let Some(path) = &self.dump else {
            return Ok(None);
        };
        let path = if path.is_absolute() {
            path.clone()
        } else {
            std::env::current_dir()?.join(path)
        };
        if path.exists() {
            bail!(
                "refusing to overwrite existing full dump `{}`",
                path.display()
            );
        }
        let parent = path
            .parent()
            .ok_or_else(|| anyhow!("dump path `{}` has no parent", path.display()))?;
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating dump directory `{}`", parent.display()))?;
        if path.to_string_lossy().contains('"') {
            bail!("dump path contains a double quote");
        }
        Ok(Some(path))
    }
}

fn parse_bounded<T>(raw: &str, name: &str, min: T, max: T) -> Result<T>
where
    T: Copy + Ord + std::str::FromStr + std::fmt::Display,
    T::Err: std::fmt::Display,
{
    let value = raw
        .parse::<T>()
        .map_err(|error| anyhow!("`{name} {raw}` is not a number: {error}"))?;
    if value < min || value > max {
        bail!("`{name}` must be between {min} and {max}");
    }
    Ok(value)
}

#[derive(Serialize)]
struct Report {
    schema: &'static str,
    case_name: String,
    host: HostObservation,
    debugger: DebuggerObservation,
    target: TargetObservation,
    process_policy: PolicyObservation,
    stop: StopObservation,
    frames: Vec<FrameObservation>,
    shadow: ShadowObservation,
    oracle: OracleObservation,
    context_transport: ContextTransportObservation,
    dump: Option<DumpObservation>,
}

#[derive(Serialize)]
struct HostObservation {
    os_version: Option<String>,
    cpu_cet_shadow_stack: Option<bool>,
    process_architecture: &'static str,
}

#[derive(Serialize)]
struct DebuggerObservation {
    version_command: Observation<String>,
    register_count: Option<usize>,
    register_enumeration_error: Option<String>,
    cet_related_registers: Vec<RegisterObservation>,
    typed_ssp_attempts: Vec<TypedRegisterObservation>,
    selected_ssp_register: Option<String>,
}

#[derive(Serialize)]
struct TargetObservation {
    kind: &'static str,
    process_id: u32,
    thread_id: u32,
    debug_class: u32,
    debug_qualifier: u32,
    processor_type: u32,
    effective_processor_type: u32,
}

#[derive(Serialize)]
struct PolicyObservation {
    status: &'static str,
    flags: Option<u32>,
    enable_user_shadow_stack: Option<bool>,
    audit_user_shadow_stack: Option<bool>,
    strict_mode: Option<bool>,
    block_non_cet_binaries: Option<bool>,
    error: Option<String>,
}

impl PolicyObservation {
    fn available(flags: u32) -> Self {
        Self {
            status: "available",
            flags: Some(flags),
            enable_user_shadow_stack: Some(flags & (1 << 0) != 0),
            audit_user_shadow_stack: Some(flags & (1 << 1) != 0),
            strict_mode: Some(flags & (1 << 4) != 0),
            block_non_cet_binaries: Some(flags & (1 << 5) != 0),
            error: None,
        }
    }

    fn unavailable(error: impl Into<String>) -> Self {
        Self {
            status: "unavailable",
            flags: None,
            enable_user_shadow_stack: None,
            audit_user_shadow_stack: None,
            strict_mode: None,
            block_non_cet_binaries: None,
            error: Some(error.into()),
        }
    }
}

#[derive(Serialize)]
struct StopObservation {
    command: &'static str,
    output: String,
    cut_short: bool,
}

#[derive(Serialize)]
struct FrameObservation {
    index: u32,
    instruction_offset: u64,
    return_offset: u64,
    frame_offset: u64,
    stack_offset: u64,
    symbol: Option<String>,
    displacement: u64,
    matching_shadow_indices: Vec<usize>,
}

#[derive(Serialize)]
struct ShadowObservation {
    status: &'static str,
    ssp: Option<u64>,
    requested_entries: usize,
    readable_entries: usize,
    entries: Vec<ShadowEntryObservation>,
    reason: Option<String>,
}

#[derive(Serialize)]
struct ShadowEntryObservation {
    index: usize,
    address: u64,
    value: Option<u64>,
    error: Option<String>,
}

#[derive(Serialize)]
struct OracleObservation {
    warning: &'static str,
    dps_at_ssp: Observation<String>,
}

#[derive(Serialize)]
struct ContextTransportObservation {
    dbgeng_scope: DbgEngScopeObservation,
    os_thread_xstate: XstateObservation,
}

#[derive(Serialize)]
struct DbgEngScopeObservation {
    status: &'static str,
    has_context: Option<bool>,
    instruction_offset: Option<u64>,
    frame_number: Option<u32>,
    reason: Option<String>,
}

#[derive(Serialize)]
struct XstateObservation {
    status: &'static str,
    requested_context_flags: u32,
    context_buffer_length: Option<u32>,
    returned_context_flags: Option<u32>,
    enabled_xstate_features: u64,
    returned_xstate_features: Option<u64>,
    cet_u_present: Option<bool>,
    cet_u_length: Option<u32>,
    ia32_cet_u_msr: Option<u64>,
    ia32_pl3_ssp_msr: Option<u64>,
    matches_typed_ssp: Option<bool>,
    error: Option<String>,
}

#[derive(Serialize)]
struct DumpObservation {
    path: String,
    file_size: u64,
    creation_output: String,
    load_outcome: &'static str,
    typed_ssp_attempts: Vec<TypedRegisterObservation>,
    selected_ssp_register: Option<String>,
    ssp_matches_live: Option<bool>,
    stored_event_context: StoredContextObservation,
    frames: Vec<FrameObservation>,
    shadow: ShadowObservation,
    readable_shadow_matches_live: Option<bool>,
}

#[derive(Serialize)]
struct StoredContextObservation {
    status: &'static str,
    length: Option<usize>,
    base_context_length: usize,
    bytes_beyond_base_context: Option<bool>,
    context_flags: Option<u32>,
    xstate_flag: Option<bool>,
    error: Option<String>,
}

struct DumpCreation {
    path: PathBuf,
    file_size: u64,
    output: String,
}

#[derive(Serialize)]
struct TypedRegisterObservation {
    name: String,
    status: &'static str,
    value: Option<u64>,
    error: Option<String>,
}

#[derive(Serialize)]
struct RegisterObservation {
    name: String,
    value: Option<u64>,
    error: Option<String>,
}

#[derive(Serialize)]
struct Observation<T> {
    status: &'static str,
    value: Option<T>,
    error: Option<String>,
}

impl<T> Observation<T> {
    fn from_result<E: std::fmt::Display>(result: std::result::Result<T, E>) -> Self {
        match result {
            Ok(value) => Self {
                status: "available",
                value: Some(value),
                error: None,
            },
            Err(error) => Self {
                status: "unavailable",
                value: None,
                error: Some(error.to_string()),
            },
        }
    }
}

pub(crate) fn run(args: &[String], engine: &DebugEngine) -> Result<()> {
    if std::env::consts::ARCH != "x86_64" {
        bail!("the stack-lineage M0 probe requires the x64 worker image");
    }
    let config = Config::parse(args)?;
    let command_line = config.command_line()?;
    let dump_path = config.dump_path()?;
    let pending = engine
        .launch_process_begin(&command_line)
        .with_context(|| format!("launching `{command_line}`"))?;

    let measured = (|| -> Result<(Report, Option<DumpCreation>)> {
        pending
            .wait()
            .context("waiting for the fixture's initial break")?;
        let run = engine
            .execute_and_wait("g", config.timeout_ms)
            .context("running the fixture to its stable stop")?;
        if run.target_gone {
            bail!(
                "the fixture exited before its stable stop; debugger output: {}",
                run.output.trim()
            );
        }
        if run.cut_short.is_some() {
            bail!(
                "the fixture did not reach its stable stop within {} ms",
                config.timeout_ms
            );
        }
        let report = collect_report(engine, &config, run.output)?;
        let dump = dump_path
            .as_deref()
            .map(|path| create_full_dump(engine, path))
            .transpose()?;
        Ok((report, dump))
    })();

    let teardown = engine.end_session();
    let (mut report, dump) = measured?;
    teardown.context("ending the disposable stack-lineage probe session")?;
    if let Some(dump) = dump {
        report.dump = Some(measure_full_dump(engine, &config, dump, &report.shadow)?);
    }
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &report)?;
    writeln!(stdout)?;
    Ok(())
}

fn collect_report(engine: &DebugEngine, config: &Config, stop_output: String) -> Result<Report> {
    let process_id = engine
        .current_process_system_id()
        .context("reading the fixture process id")?;
    let thread_id = engine
        .current_thread_system_id()
        .context("reading the fixture thread id")?;
    let debuggee = engine.debuggee_type().context("reading the target kind")?;
    let processor_type = engine.processor_type().context("reading processor type")?;
    let effective_processor_type = engine
        .effective_processor_type()
        .context("reading effective processor type")?;
    let raw_frames = engine
        .stack_frames(config.frames)
        .context("walking raw fixture frames")?;

    let descriptions = engine.register_descriptions();
    let (register_count, register_enumeration_error, cet_related_names) = match descriptions {
        Ok(descriptions) => {
            let candidates = descriptions
                .iter()
                .filter(|register| register.name.contains("ssp") || register.name.contains("cet"))
                .map(|register| register.name.clone())
                .collect::<Vec<_>>();
            (Some(descriptions.len()), None, candidates)
        }
        Err(error) => (None, Some(error.to_string()), Vec::new()),
    };

    let cet_related_registers = cet_related_names
        .iter()
        .cloned()
        .map(|name| register_value(engine, name))
        .collect::<Vec<_>>();
    let typed_ssp_attempts = probe_typed_ssp(
        engine,
        cet_related_names
            .iter()
            .filter(|name| name.contains("ssp"))
            .cloned(),
    );
    let selected = typed_ssp_attempts
        .iter()
        .find(|attempt| attempt.status == "available")
        .and_then(|attempt| attempt.value.map(|value| (attempt.name.clone(), value)));
    let selected_ssp_register = selected.as_ref().map(|(name, _)| name.clone());
    let shadow = read_shadow(
        engine,
        selected.as_ref().map(|(_, value)| *value),
        config.shadow_entries,
    );
    let frames = correlate_frames(raw_frames, &shadow.entries);

    Ok(Report {
        schema: SCHEMA,
        case_name: config.case_name.clone(),
        host: HostObservation {
            os_version: os_version(),
            cpu_cet_shadow_stack: cpu_cet_shadow_stack(),
            process_architecture: std::env::consts::ARCH,
        },
        debugger: DebuggerObservation {
            version_command: Observation::from_result(engine.execute_command("version")),
            register_count,
            register_enumeration_error,
            cet_related_registers,
            typed_ssp_attempts,
            selected_ssp_register,
        },
        target: TargetObservation {
            kind: "live_user",
            process_id,
            thread_id,
            debug_class: debuggee.class,
            debug_qualifier: debuggee.qualifier,
            processor_type,
            effective_processor_type,
        },
        process_policy: process_shadow_stack_policy(process_id),
        stop: StopObservation {
            command: "g",
            output: stop_output,
            cut_short: false,
        },
        frames,
        shadow,
        oracle: OracleObservation {
            warning: "diagnostic oracle only; debugger text is not a production input",
            dps_at_ssp: Observation::from_result(
                engine.execute_command(&format!("dps @ssp L{:x}", config.shadow_entries)),
            ),
        },
        context_transport: context_transport(
            engine,
            thread_id,
            selected.as_ref().map(|(_, value)| *value),
        ),
        dump: None,
    })
}

fn create_full_dump(engine: &DebugEngine, path: &std::path::Path) -> Result<DumpCreation> {
    let path_text = path.to_string_lossy();
    let command = format!(".dump /ma \"{path_text}\"");
    let output = engine
        .execute_command(&command)
        .with_context(|| format!("writing full user dump `{}`", path.display()))?;
    let file_size = std::fs::metadata(path)
        .with_context(|| format!("reading full dump metadata `{}`", path.display()))?
        .len();
    if file_size == 0 {
        bail!("DbgEng wrote an empty full dump `{}`", path.display());
    }
    Ok(DumpCreation {
        path: path.to_path_buf(),
        file_size,
        output,
    })
}

fn measure_full_dump(
    engine: &DebugEngine,
    config: &Config,
    creation: DumpCreation,
    live_shadow: &ShadowObservation,
) -> Result<DumpObservation> {
    let path = creation.path.to_string_lossy();
    engine
        .open_dump(&path)
        .with_context(|| format!("opening generated full dump `{path}`"))?;
    let measured = (|| -> Result<DumpObservation> {
        let load_outcome = match engine
            .wait_for_event(config.timeout_ms)
            .context("waiting for the generated full dump to load")?
        {
            WaitOutcome::Stopped { .. } => "stopped",
            WaitOutcome::Expired => bail!(
                "generated full dump had not loaded after {} ms",
                config.timeout_ms
            ),
            WaitOutcome::Deadline => bail!("generated full dump load hit the watchdog"),
            WaitOutcome::OnRequest => bail!("generated full dump load was interrupted"),
        };
        let extra_names = engine
            .register_descriptions()
            .unwrap_or_default()
            .into_iter()
            .filter(|register| register.name.contains("ssp"))
            .map(|register| register.name);
        let typed_ssp_attempts = probe_typed_ssp(engine, extra_names);
        let selected = typed_ssp_attempts
            .iter()
            .find(|attempt| attempt.status == "available")
            .and_then(|attempt| attempt.value.map(|value| (attempt.name.clone(), value)));
        let selected_ssp_register = selected.as_ref().map(|(name, _)| name.clone());
        let shadow = read_shadow(
            engine,
            selected.as_ref().map(|(_, value)| *value),
            config.shadow_entries,
        );
        let raw_frames = engine
            .stack_frames(config.frames)
            .context("walking generated full-dump frames")?;
        let frames = correlate_frames(raw_frames, &shadow.entries);
        let ssp_matches_live = live_shadow
            .ssp
            .zip(shadow.ssp)
            .map(|(live, dump)| live == dump);
        let readable = live_shadow
            .entries
            .iter()
            .filter_map(|entry| entry.value.map(|value| (entry.index, value)))
            .collect::<Vec<_>>();
        let readable_shadow_matches_live = (!readable.is_empty()).then(|| {
            readable.iter().all(|(index, value)| {
                shadow.entries.get(*index).and_then(|entry| entry.value) == Some(*value)
            })
        });
        Ok(DumpObservation {
            path: creation.path.display().to_string(),
            file_size: creation.file_size,
            creation_output: creation.output,
            load_outcome,
            typed_ssp_attempts,
            selected_ssp_register,
            ssp_matches_live,
            stored_event_context: stored_event_context(engine),
            frames,
            shadow,
            readable_shadow_matches_live,
        })
    })();
    let teardown = engine.end_session();
    let observation = measured?;
    teardown.context("ending the generated full-dump probe session")?;
    Ok(observation)
}

fn stored_event_context(engine: &DebugEngine) -> StoredContextObservation {
    match engine.stored_event() {
        Ok(Some(event)) => inspect_stored_context(event.context.as_ref()),
        Ok(None) => inspect_stored_context(None),
        Err(error) => StoredContextObservation {
            status: "unavailable",
            length: None,
            base_context_length: size_of::<CONTEXT>(),
            bytes_beyond_base_context: None,
            context_flags: None,
            xstate_flag: None,
            error: Some(error.to_string()),
        },
    }
}

fn inspect_stored_context(context: Option<&ThreadContext>) -> StoredContextObservation {
    let Some(context) = context else {
        return StoredContextObservation {
            status: "unavailable",
            length: None,
            base_context_length: size_of::<CONTEXT>(),
            bytes_beyond_base_context: None,
            context_flags: None,
            xstate_flag: None,
            error: Some("the stored dump event carries no register context".to_string()),
        };
    };
    let bytes = context.as_bytes();
    let at = std::mem::offset_of!(CONTEXT, ContextFlags);
    let context_flags = bytes
        .get(at..at + size_of::<u32>())
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes);
    let xstate_bit = CONTEXT_XSTATE_AMD64 & !CONTEXT_AMD64;
    StoredContextObservation {
        status: if context_flags.is_some() {
            "available"
        } else {
            "partial"
        },
        length: Some(context.len()),
        base_context_length: size_of::<CONTEXT>(),
        bytes_beyond_base_context: Some(context.len() > size_of::<CONTEXT>()),
        context_flags,
        xstate_flag: context_flags.map(|flags| flags & xstate_bit != 0),
        error: context_flags
            .is_none()
            .then(|| "stored context is too short to contain ContextFlags".to_string()),
    }
}

fn probe_typed_ssp(
    engine: &DebugEngine,
    extra_names: impl IntoIterator<Item = String>,
) -> Vec<TypedRegisterObservation> {
    let mut names = BTreeSet::from([
        "ssp".to_string(),
        "pl3_ssp".to_string(),
        "ia32_pl3_ssp".to_string(),
        "ia32_pl3_ssp_msr".to_string(),
    ]);
    names.extend(extra_names);
    names
        .into_iter()
        .map(|name| typed_register(engine, name))
        .collect()
}

fn context_transport(
    engine: &DebugEngine,
    thread_id: u32,
    typed_ssp: Option<u64>,
) -> ContextTransportObservation {
    let dbgeng_scope = match engine.scope() {
        Ok(scope) => DbgEngScopeObservation {
            status: "available",
            has_context: Some(scope.has_context()),
            instruction_offset: Some(scope.instruction_offset()),
            frame_number: Some(scope.frame().FrameNumber),
            reason: Some(
                "the pinned dbgscope preserves GetScope context bytes but intentionally exposes \
                 only their presence; the byte count and XSTATE payload are not public"
                    .to_string(),
            ),
        },
        Err(error) => DbgEngScopeObservation {
            status: "unavailable",
            has_context: None,
            instruction_offset: None,
            frame_number: None,
            reason: Some(error.to_string()),
        },
    };
    ContextTransportObservation {
        dbgeng_scope,
        os_thread_xstate: thread_xstate(thread_id, typed_ssp),
    }
}

/// Converts an API-returned pointer into an offset only when the whole record is inside `buffer`.
/// No pointer is dereferenced here; integer bounds are established before safe slice reads below.
#[cfg(target_arch = "x86_64")]
fn contained_offset(buffer: &[u8], pointer: *const u8, length: usize) -> Option<usize> {
    if pointer.is_null() {
        return None;
    }
    let start = buffer.as_ptr() as usize;
    let offset = (pointer as usize).checked_sub(start)?;
    let end = offset.checked_add(length)?;
    (end <= buffer.len()).then_some(offset)
}

#[cfg(target_arch = "x86_64")]
fn thread_xstate(thread_id: u32, typed_ssp: Option<u64>) -> XstateObservation {
    let requested_context_flags = CONTEXT_ALL_AMD64 | CONTEXT_XSTATE_AMD64;
    // SAFETY: this host query takes no pointer and returns the system feature mask by value.
    let enabled_xstate_features = unsafe { GetEnabledXStateFeatures() };
    let unavailable = |error: String, buffer_length: Option<u32>| XstateObservation {
        status: "unavailable",
        requested_context_flags,
        context_buffer_length: buffer_length,
        returned_context_flags: None,
        enabled_xstate_features,
        returned_xstate_features: None,
        cet_u_present: None,
        cet_u_length: None,
        ia32_cet_u_msr: None,
        ia32_pl3_ssp_msr: None,
        matches_typed_ssp: None,
        error: Some(error),
    };

    let mut context_length = 0u32;
    let mut context = std::ptr::null_mut::<CONTEXT>();
    // SAFETY: the documented sizing call uses a null buffer and writes only the required length
    // and context pointer out-parameters. Failure with a nonzero length is the expected result.
    unsafe {
        InitializeContext(
            std::ptr::null_mut(),
            requested_context_flags,
            &mut context,
            &mut context_length,
        );
    }
    if context_length == 0 {
        return unavailable(
            format!(
                "InitializeContext sizing failed: {}",
                std::io::Error::last_os_error()
            ),
            None,
        );
    }
    let mut buffer = vec![0u8; context_length as usize];
    // SAFETY: `buffer` has the size returned by the sizing call and remains alive until every
    // CONTEXT/XSTATE read below is complete. InitializeContext selects any required alignment
    // inside that buffer and returns the resulting pointer through `context`.
    if unsafe {
        InitializeContext(
            buffer.as_mut_ptr().cast(),
            requested_context_flags,
            &mut context,
            &mut context_length,
        )
    } == 0
    {
        return unavailable(
            format!(
                "InitializeContext failed: {}",
                std::io::Error::last_os_error()
            ),
            Some(context_length),
        );
    }
    let Some(context_offset) = contained_offset(
        &buffer,
        context.cast::<u8>().cast_const(),
        size_of::<CONTEXT>(),
    ) else {
        return unavailable(
            "InitializeContext returned a CONTEXT pointer outside its caller-owned buffer"
                .to_string(),
            Some(context_length),
        );
    };

    let cet_u_mask = 1u64 << XSTATE_CET_U;
    // SAFETY: `context` points into the initialized buffer above. The requested feature mask is
    // one SDK-defined XSTATE bit and is set before GetThreadContext fills the buffer.
    if unsafe { SetXStateFeaturesMask(context, cet_u_mask) } == 0 {
        return unavailable(
            format!(
                "SetXStateFeaturesMask(CET_U) failed: {}",
                std::io::Error::last_os_error()
            ),
            Some(context_length),
        );
    }

    // SAFETY: the id came from DbgEng's current stopped thread. The handle is checked and closed
    // below, and no operation on it can resume or modify the thread.
    let thread: HANDLE = unsafe { OpenThread(THREAD_GET_CONTEXT, 0, thread_id) };
    if thread.is_null() {
        return unavailable(
            format!("OpenThread failed: {}", std::io::Error::last_os_error()),
            Some(context_length),
        );
    }
    // SAFETY: the debug event has the target thread stopped, the handle grants GET_CONTEXT, and
    // `context` is a writable initialized extended CONTEXT buffer.
    let got_context = unsafe { GetThreadContext(thread, context) };
    let context_error = (got_context == 0).then(std::io::Error::last_os_error);
    // SAFETY: `thread` is the owned handle returned by OpenThread and is no longer used.
    unsafe {
        CloseHandle(thread);
    }
    if let Some(error) = context_error {
        return unavailable(
            format!("GetThreadContext failed: {error}"),
            Some(context_length),
        );
    }

    let mut returned_xstate_features = 0u64;
    // SAFETY: `context` still points into the live initialized buffer filled above.
    if unsafe { GetXStateFeaturesMask(context, &mut returned_xstate_features) } == 0 {
        return unavailable(
            format!(
                "GetXStateFeaturesMask failed: {}",
                std::io::Error::last_os_error()
            ),
            Some(context_length),
        );
    }
    let cet_u_present = returned_xstate_features & cet_u_mask != 0;
    let mut cet_u_length = 0u32;
    // SAFETY: this asks Windows to locate one feature within the initialized context buffer.
    let cet_u = unsafe { LocateXStateFeature(context, XSTATE_CET_U, &mut cet_u_length) };
    let cet = if cet_u.is_null() || (cet_u_length as usize) < size_of::<XSAVE_CET_U_FORMAT>() {
        None
    } else {
        let Some(cet_offset) = contained_offset(
            &buffer,
            cet_u.cast::<u8>().cast_const(),
            size_of::<XSAVE_CET_U_FORMAT>(),
        ) else {
            return unavailable(
                "LocateXStateFeature returned a CET_U pointer outside the CONTEXT buffer"
                    .to_string(),
                Some(context_length),
            );
        };
        let read_u64 = |field: usize| {
            let at = cet_offset + field;
            u64::from_ne_bytes(
                buffer[at..at + size_of::<u64>()]
                    .try_into()
                    .expect("the complete CET_U record was bounds-checked"),
            )
        };
        Some((
            read_u64(std::mem::offset_of!(XSAVE_CET_U_FORMAT, Ia32CetUMsr)),
            read_u64(std::mem::offset_of!(XSAVE_CET_U_FORMAT, Ia32Pl3SspMsr)),
        ))
    };
    let context_flags_at = context_offset + std::mem::offset_of!(CONTEXT, ContextFlags);
    let returned_context_flags = u32::from_ne_bytes(
        buffer[context_flags_at..context_flags_at + size_of::<u32>()]
            .try_into()
            .expect("the complete CONTEXT record was bounds-checked"),
    );
    XstateObservation {
        status: "available",
        requested_context_flags,
        context_buffer_length: Some(context_length),
        returned_context_flags: Some(returned_context_flags),
        enabled_xstate_features,
        returned_xstate_features: Some(returned_xstate_features),
        cet_u_present: Some(cet_u_present && cet.is_some()),
        cet_u_length: Some(cet_u_length),
        ia32_cet_u_msr: cet.map(|value| value.0),
        ia32_pl3_ssp_msr: cet.map(|value| value.1),
        matches_typed_ssp: typed_ssp.zip(cet).map(|(ssp, value)| ssp == value.1),
        error: None,
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn thread_xstate(_thread_id: u32, _typed_ssp: Option<u64>) -> XstateObservation {
    XstateObservation {
        status: "unavailable",
        requested_context_flags: 0,
        context_buffer_length: None,
        returned_context_flags: None,
        enabled_xstate_features: 0,
        returned_xstate_features: None,
        cet_u_present: None,
        cet_u_length: None,
        ia32_cet_u_msr: None,
        ia32_pl3_ssp_msr: None,
        matches_typed_ssp: None,
        error: Some("the stack-lineage XSTATE probe requires an x64 build".to_string()),
    }
}

fn typed_register(engine: &DebugEngine, name: String) -> TypedRegisterObservation {
    match engine.integer_register(&name) {
        Ok(value) if value != 0 && value % 8 == 0 => TypedRegisterObservation {
            name,
            status: "available",
            value: Some(value),
            error: None,
        },
        Ok(value) => TypedRegisterObservation {
            name,
            status: "malformed",
            value: Some(value),
            error: Some("the value is zero or not eight-byte aligned".to_string()),
        },
        Err(error) => TypedRegisterObservation {
            name,
            status: "unavailable",
            value: None,
            error: Some(error.to_string()),
        },
    }
}

fn register_value(engine: &DebugEngine, name: String) -> RegisterObservation {
    match engine.integer_register(&name) {
        Ok(value) => RegisterObservation {
            name,
            value: Some(value),
            error: None,
        },
        Err(error) => RegisterObservation {
            name,
            value: None,
            error: Some(error.to_string()),
        },
    }
}

fn read_shadow(engine: &DebugEngine, ssp: Option<u64>, count: usize) -> ShadowObservation {
    let Some(ssp) = ssp else {
        return ShadowObservation {
            status: "unavailable",
            ssp: None,
            requested_entries: count,
            readable_entries: 0,
            entries: Vec::new(),
            reason: Some("no typed SSP register produced a usable value".to_string()),
        };
    };
    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        let Some(address) = (index as u64)
            .checked_mul(8)
            .and_then(|offset| ssp.checked_add(offset))
        else {
            entries.push(ShadowEntryObservation {
                index,
                address: u64::MAX,
                value: None,
                error: Some("SSP range overflowed the address space".to_string()),
            });
            break;
        };
        match engine.read_memory(address, 8) {
            Ok(bytes) if bytes.len() == 8 => {
                let value = u64::from_le_bytes(bytes.try_into().expect("length checked"));
                entries.push(ShadowEntryObservation {
                    index,
                    address,
                    value: Some(value),
                    error: None,
                });
            }
            Ok(bytes) => entries.push(ShadowEntryObservation {
                index,
                address,
                value: None,
                error: Some(format!(
                    "short read: expected 8 bytes, received {}",
                    bytes.len()
                )),
            }),
            Err(error) => entries.push(ShadowEntryObservation {
                index,
                address,
                value: None,
                error: Some(error.to_string()),
            }),
        }
    }
    let readable_entries = entries.iter().filter(|entry| entry.value.is_some()).count();
    ShadowObservation {
        status: if readable_entries == count {
            "available"
        } else if readable_entries == 0 {
            "unavailable"
        } else {
            "partial"
        },
        ssp: Some(ssp),
        requested_entries: count,
        readable_entries,
        entries,
        reason: None,
    }
}

fn correlate_frames(
    frames: Vec<StackFrame>,
    shadow: &[ShadowEntryObservation],
) -> Vec<FrameObservation> {
    frames
        .into_iter()
        .map(|frame| FrameObservation {
            matching_shadow_indices: shadow
                .iter()
                .filter(|entry| entry.value == Some(frame.return_offset))
                .map(|entry| entry.index)
                .collect(),
            index: frame.index,
            instruction_offset: frame.instruction_offset,
            return_offset: frame.return_offset,
            frame_offset: frame.frame_offset,
            stack_offset: frame.stack_offset,
            symbol: frame.symbol,
            displacement: frame.displacement,
        })
        .collect()
}

fn process_shadow_stack_policy(pid: u32) -> PolicyObservation {
    // SAFETY: the pid came from DbgEng's current live process. The returned handle is checked and
    // closed on every path after creation; the policy buffer has the exact SDK type and size.
    let process: HANDLE = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return PolicyObservation::unavailable(std::io::Error::last_os_error().to_string());
    }
    let mut policy = PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY::default();
    let ok = unsafe {
        GetProcessMitigationPolicy(
            process,
            ProcessUserShadowStackPolicy,
            (&mut policy as *mut PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY).cast(),
            size_of::<PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY>(),
        )
    };
    let error = (ok == 0).then(|| std::io::Error::last_os_error().to_string());
    unsafe {
        CloseHandle(process);
    }
    match error {
        Some(error) => PolicyObservation::unavailable(error),
        // SAFETY: GetProcessMitigationPolicy initialized the union through its Flags member.
        None => PolicyObservation::available(unsafe { policy.Anonymous.Flags }),
    }
}

fn os_version() -> Option<String> {
    let mut version = OSVERSIONINFOW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };
    // SAFETY: RtlGetVersion receives a correctly sized writable OSVERSIONINFOW.
    let status = unsafe { RtlGetVersion(&mut version) };
    (status >= 0).then(|| {
        format!(
            "{}.{}.{}",
            version.dwMajorVersion, version.dwMinorVersion, version.dwBuildNumber
        )
    })
}

fn cpu_cet_shadow_stack() -> Option<bool> {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        #[cfg(target_arch = "x86")]
        use std::arch::x86::{__cpuid, __cpuid_count};
        #[cfg(target_arch = "x86_64")]
        use std::arch::x86_64::{__cpuid, __cpuid_count};

        let maximum = __cpuid(0).eax;
        if maximum < 7 {
            return Some(false);
        }
        // CPUID.(EAX=7,ECX=0):ECX[7] is CET shadow-stack support.
        Some(__cpuid_count(7, 0).ecx & (1 << 7) != 0)
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    #[test]
    fn parses_a_bounded_probe_request() {
        let parsed = Config::parse(&words(&[
            "--target",
            "fixture.exe",
            "--dump",
            "fixture-full.dmp",
            "--case",
            "fiber",
            "--frames",
            "12",
            "--shadow-entries",
            "24",
            "--timeout-ms",
            "5000",
        ]))
        .unwrap();
        assert_eq!(parsed.target, PathBuf::from("fixture.exe"));
        assert_eq!(parsed.dump, Some(PathBuf::from("fixture-full.dmp")));
        assert_eq!(parsed.case_name, "fiber");
        assert_eq!(parsed.frames, 12);
        assert_eq!(parsed.shadow_entries, 24);
        assert_eq!(parsed.timeout_ms, 5000);
    }

    #[test]
    fn refuses_an_unmeasured_control_case() {
        let error = Config::parse(&words(&["--target", "fixture.exe", "--case", "guess"]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("unsupported probe case `guess`"));
    }

    #[test]
    fn policy_bits_are_kept_distinct() {
        let policy = PolicyObservation::available((1 << 0) | (1 << 4));
        assert_eq!(policy.enable_user_shadow_stack, Some(true));
        assert_eq!(policy.audit_user_shadow_stack, Some(false));
        assert_eq!(policy.strict_mode, Some(true));
        assert_eq!(policy.block_non_cet_binaries, Some(false));
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn api_pointer_ranges_must_be_wholly_inside_the_owned_buffer() {
        let buffer = [0u8; 32];
        assert_eq!(contained_offset(&buffer, buffer.as_ptr(), 32), Some(0));
        assert_eq!(
            contained_offset(&buffer, buffer.as_ptr().wrapping_add(8), 16),
            Some(8)
        );
        assert_eq!(
            contained_offset(&buffer, buffer.as_ptr().wrapping_add(24), 9),
            None
        );
        assert_eq!(contained_offset(&buffer, std::ptr::null(), 1), None);
    }
}
