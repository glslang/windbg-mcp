//! The measured SOS text contract behind the opt-in managed tools.
//!
//! SOS has no stable structured DbgEng interface for these workflows. The parser is therefore
//! deliberately small, command-specific and pinned by captures from .NET Framework 4.8 x86 and
//! current .NET x64. Unknown output becomes `partial`, `unavailable` or `error`; it never becomes
//! an empty heap or an invented thread.

use crate::structured::{
    self, ManagedException, ManagedExceptionSection, ManagedFrame, ManagedHeapCensus,
    ManagedHeapObject, ManagedHeapType, ManagedModule, ManagedModuleSection, ManagedObjectField,
    ManagedObjectInspection, ManagedObjectSection, ManagedProvenance, ManagedProviderIdentity,
    ManagedRootsSection, ManagedRuntimeIdentity, ManagedRuntimeSection, ManagedSectionStatus,
    ManagedStackSection, ManagedThread, ManagedThreadSection, ManagedTriage,
};

use std::collections::BTreeMap;

pub(crate) const PROVIDER: &str = "sos_text_v1";
pub(crate) const SOS_PATH_ENV: &str = "WINDBG_MCP_SOS_PATH";

#[derive(Debug, Clone)]
pub(crate) struct Context {
    pub selected: ManagedRuntimeIdentity,
    pub runtimes: Vec<ManagedRuntimeIdentity>,
    pub provider_version: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct Run {
    pub command: String,
    pub output: String,
    pub cut_short: Option<String>,
    pub error: Option<String>,
    pub unavailable: Option<String>,
    pub not_started: Option<String>,
}

impl Run {
    pub(crate) fn not_started(command: impl Into<String>, why: impl Into<String>) -> Self {
        Self {
            command: command.into(),
            output: String::new(),
            cut_short: None,
            error: None,
            unavailable: None,
            not_started: Some(why.into()),
        }
    }
}

pub(crate) fn runtime_and_provider_versions(output: &str) -> Option<(String, Option<String>)> {
    let runtime = output.lines().find_map(|line| {
        let line = line.trim();
        let token = line.split_whitespace().next()?;
        (token.chars().all(|c| c.is_ascii_digit() || c == '.') && token.matches('.').count() >= 2)
            .then(|| token.to_string())
    })?;
    let provider = output.lines().find_map(|line| {
        line.trim()
            .strip_prefix("SOS Version:")
            .and_then(|rest| rest.split_whitespace().next())
            .map(str::to_string)
    });
    Some((runtime, provider))
}

fn provider(version: Option<String>) -> ManagedProviderIdentity {
    ManagedProviderIdentity {
        name: PROVIDER.to_string(),
        version,
    }
}

fn provenance(context: Option<&Context>, command: &str) -> ManagedProvenance {
    ManagedProvenance {
        runtime: context.map(|context| context.selected.clone()),
        provider: provider(context.and_then(|context| context.provider_version.clone())),
        command: command.to_string(),
    }
}

fn note(run: &Run) -> Option<String> {
    run.not_started
        .clone()
        .or_else(|| run.error.clone())
        .or_else(|| run.unavailable.clone())
        .or_else(|| run.cut_short.clone())
}

fn status(run: &Run, has_data: bool, unavailable: bool) -> ManagedSectionStatus {
    if run.not_started.is_some() {
        ManagedSectionStatus::NotStarted
    } else if run.error.is_some() {
        ManagedSectionStatus::Error
    } else if run.unavailable.is_some() {
        ManagedSectionStatus::Unavailable
    } else if run.cut_short.is_some() {
        if has_data {
            ManagedSectionStatus::Partial
        } else {
            ManagedSectionStatus::Error
        }
    } else if unavailable {
        ManagedSectionStatus::Unavailable
    } else if has_data {
        ManagedSectionStatus::Ok
    } else {
        ManagedSectionStatus::Error
    }
}

fn without_echo<'a>(output: &'a str, command: &str) -> impl Iterator<Item = &'a str> {
    output.lines().filter(move |line| line.trim() != command)
}

fn has_provider_failure(run: &Run) -> bool {
    let lower = run.output.to_ascii_lowercase();
    lower.contains("failed to load extension")
        || lower.contains("no export")
        || lower.contains("not a valid win32 application")
        || lower.contains("failed to find runtime")
            && runtime_and_provider_versions(&run.output).is_none()
}

fn missing_capture(run: &Run) -> bool {
    let lower = run.output.to_ascii_lowercase();
    has_provider_failure(run)
        || lower.contains("unable to read")
        || lower.contains("failed to request")
        || lower.contains("not present in the minidump")
        || without_echo(&run.output, &run.command).all(|line| line.trim().is_empty())
}

fn parse_hex(token: &str) -> Option<u64> {
    let token = token
        .trim()
        .trim_end_matches(':')
        .trim_start_matches("0x")
        .replace('`', "");
    (!token.is_empty())
        .then(|| u64::from_str_radix(&token, 16).ok())
        .flatten()
}

fn parse_count(token: &str) -> Option<u64> {
    token
        .trim_matches(|c: char| !c.is_ascii_digit() && c != ',')
        .replace(',', "")
        .parse()
        .ok()
}

fn label(output: &str, name: &str) -> Option<String> {
    output.lines().find_map(|line| {
        line.trim()
            .strip_prefix(name)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    })
}

fn parse_threads(output: &str) -> (usize, Vec<ManagedThread>) {
    let total = label(output, "ThreadCount:")
        .and_then(|value| parse_count(&value))
        .unwrap_or(0) as usize;
    let threads = output
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10
                || fields[1].parse::<u32>().is_err()
                || parse_hex(fields[2]).is_none()
                || parse_hex(fields[3]).is_none()
                || !matches!(
                    fields[5],
                    "Preemptive" | "Cooperative" | "Enabled" | "Disabled"
                )
            {
                return None;
            }
            let exception_address = fields.last().and_then(|value| parse_hex(value));
            let exception_type = exception_address.and_then(|_| {
                let value = fields.get(10..fields.len().saturating_sub(1))?.join(" ");
                (!value.is_empty() && !value.starts_with('(')).then_some(value)
            });
            Some(ManagedThread {
                debugger_id: fields[0].to_string(),
                managed_id: fields[1].parse().ok()?,
                os_id: structured::addr(parse_hex(fields[2])?),
                thread_object: structured::addr(parse_hex(fields[3])?),
                state: fields[4].to_string(),
                gc_mode: fields[5].to_ascii_lowercase(),
                apartment: fields[9].to_string(),
                exception_type,
                exception_address: exception_address.map(structured::addr),
            })
        })
        .collect();
    (total, threads)
}

fn parse_frames(output: &str) -> Vec<ManagedFrame> {
    output
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let sp = parse_hex(fields.next()?)?;
            let ip = parse_hex(fields.next()?)?;
            let call_site = fields.collect::<Vec<_>>().join(" ");
            (!call_site.is_empty()).then_some(ManagedFrame {
                stack_pointer: structured::addr(sp),
                instruction_pointer: structured::addr(ip),
                call_site,
            })
        })
        .collect()
}

fn parse_exception(output: &str, frame_limit: usize) -> Option<ManagedException> {
    let address = parse_hex(&label(output, "Exception object:")?)?;
    let type_name = label(output, "Exception type:")?;
    let message = label(output, "Message:").filter(|value| value != "<none>");
    let inner_exception = label(output, "InnerException:").filter(|value| value != "<none>");
    let hresult = label(output, "HResult:").and_then(|value| {
        parse_hex(&value)
            .map(|value| format!("0x{value:08x}"))
            .or(Some(value))
    });
    let mut frames = parse_frames(output);
    let total_frames = frames.len();
    frames.truncate(frame_limit);
    Some(ManagedException {
        address: structured::addr(address),
        type_name,
        message,
        inner_exception,
        hresult,
        frames,
        total_frames,
        truncated: total_frames > frame_limit,
    })
}

fn parse_os_thread_id(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let value = line.trim().strip_prefix("OS Thread Id: 0x")?;
        parse_hex(value.split_whitespace().next()?).map(structured::addr)
    })
}

fn bracketed_path(line: &str) -> Option<String> {
    let (_, rest) = line.split_once('[')?;
    let (path, _) = rest.rsplit_once(']')?;
    Some(path.to_string())
}

fn parse_modules(output: &str, limit: usize) -> (usize, Vec<ManagedModule>) {
    let mut domain = String::new();
    let mut assembly = None;
    let mut assembly_path = None;
    let mut expect_module = false;
    let mut modules: BTreeMap<(u64, String), ManagedModule> = BTreeMap::new();

    for line in output.lines() {
        let trimmed = line.trim();
        let is_domain = trimmed.starts_with("System Domain:")
            || trimmed.starts_with("Shared Domain:")
            || trimmed.starts_with("Domain ");
        if is_domain {
            domain = trimmed
                .split_once(':')
                .map(|(name, _)| name.to_string())
                .unwrap_or_default();
            assembly = None;
            assembly_path = None;
            expect_module = false;
            continue;
        }
        if let Some(name) = trimmed.strip_prefix("Name:").map(str::trim)
            && !name.is_empty()
            && name != "None"
        {
            domain = name.to_string();
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Assembly:").map(str::trim) {
            assembly = rest.split_whitespace().next().and_then(parse_hex);
            assembly_path = bracketed_path(trimmed);
            expect_module = false;
            continue;
        }
        if matches!(trimmed, "Module" | "Module Name") {
            expect_module = true;
            continue;
        }
        if !expect_module {
            continue;
        }
        expect_module = false;
        let mut fields = trimmed.split_whitespace();
        let Some(address) = fields.next().and_then(parse_hex) else {
            continue;
        };
        let path = fields.collect::<Vec<_>>().join(" ");
        let (Some(assembly), Some(assembly_path)) = (assembly, assembly_path.clone()) else {
            continue;
        };
        if path.is_empty() {
            continue;
        }
        let key = (address, path.clone());
        let entry = modules.entry(key).or_insert_with(|| ManagedModule {
            address: structured::addr(address),
            path,
            assembly: structured::addr(assembly),
            assembly_path,
            domains: Vec::new(),
        });
        if !domain.is_empty() && !entry.domains.contains(&domain) {
            entry.domains.push(domain.clone());
        }
    }

    let total = modules.len();
    let mut modules = modules.into_values().collect::<Vec<_>>();
    modules.sort_by(|left, right| left.path.cmp(&right.path));
    modules.truncate(limit);
    (total, modules)
}

pub(crate) struct TriageRuns {
    pub runtime: Run,
    pub threads: Run,
    pub managed_stack: Run,
    pub mixed_stack: Run,
    pub exception: Run,
    pub modules: Run,
}

pub(crate) struct TriageLimits {
    pub threads: usize,
    pub frames: usize,
    pub modules: usize,
}

pub(crate) fn triage(context: &Context, runs: TriageRuns, limits: TriageLimits) -> ManagedTriage {
    let TriageRuns {
        runtime: runtime_run,
        threads: threads_run,
        managed_stack: managed_stack_run,
        mixed_stack: mixed_stack_run,
        exception: exception_run,
        modules: modules_run,
    } = runs;
    let TriageLimits {
        threads: thread_limit,
        frames: frame_limit,
        modules: module_limit,
    } = limits;
    let (total, mut threads) = parse_threads(&threads_run.output);
    let returned_threads = threads.len();
    threads.truncate(thread_limit);
    let mut managed_frames = parse_frames(&managed_stack_run.output);
    let managed_total = managed_frames.len();
    managed_frames.truncate(frame_limit);
    let mut mixed_frames = parse_frames(&mixed_stack_run.output);
    let mixed_total = mixed_frames.len();
    mixed_frames.truncate(frame_limit);
    let exception = parse_exception(&exception_run.output, frame_limit);
    let exception_missing = exception.is_none() && missing_capture(&exception_run);
    let (module_total, modules) = parse_modules(&modules_run.output, module_limit);
    ManagedTriage {
        runtime: ManagedRuntimeSection {
            status: status(&runtime_run, true, false),
            note: note(&runtime_run),
            provenance: provenance(Some(context), &runtime_run.command),
            runtimes: context.runtimes.clone(),
        },
        threads: ManagedThreadSection {
            status: status(
                &threads_run,
                !threads.is_empty() || total == 0 && threads_run.output.contains("ThreadCount:"),
                missing_capture(&threads_run),
            ),
            note: note(&threads_run),
            provenance: provenance(Some(context), &threads_run.command),
            threads,
            total,
            truncated: returned_threads > thread_limit || total > thread_limit,
        },
        managed_stack: ManagedStackSection {
            status: status(
                &managed_stack_run,
                !managed_frames.is_empty(),
                missing_capture(&managed_stack_run),
            ),
            note: note(&managed_stack_run),
            provenance: provenance(Some(context), &managed_stack_run.command),
            os_thread_id: parse_os_thread_id(&managed_stack_run.output),
            frames: managed_frames,
            total: managed_total,
            truncated: managed_total > frame_limit,
        },
        mixed_stack: ManagedStackSection {
            status: status(
                &mixed_stack_run,
                !mixed_frames.is_empty(),
                missing_capture(&mixed_stack_run),
            ),
            note: note(&mixed_stack_run),
            provenance: provenance(Some(context), &mixed_stack_run.command),
            os_thread_id: parse_os_thread_id(&mixed_stack_run.output),
            frames: mixed_frames,
            total: mixed_total,
            truncated: mixed_total > frame_limit,
        },
        exception: ManagedExceptionSection {
            status: status(
                &exception_run,
                exception.is_some()
                    || exception_run
                        .output
                        .contains("There is no current managed exception"),
                exception_missing,
            ),
            note: note(&exception_run),
            provenance: provenance(Some(context), &exception_run.command),
            exception,
        },
        modules: ManagedModuleSection {
            status: status(
                &modules_run,
                module_total > 0,
                missing_capture(&modules_run),
            ),
            note: note(&modules_run),
            provenance: provenance(Some(context), &modules_run.command),
            modules,
            total: module_total,
            truncated: module_total > module_limit,
        },
    }
}

pub(crate) fn unavailable_triage(runtimes: Vec<ManagedRuntimeIdentity>, run: Run) -> ManagedTriage {
    let why = note(&run).unwrap_or_else(|| "managed-provider discovery did not complete".into());
    let provenance = ManagedProvenance {
        runtime: runtimes.first().cloned(),
        provider: provider(None),
        command: run.command.clone(),
    };
    ManagedTriage {
        runtime: ManagedRuntimeSection {
            status: status(&run, false, run.unavailable.is_some()),
            note: Some(why.clone()),
            provenance: provenance.clone(),
            runtimes,
        },
        threads: ManagedThreadSection {
            status: ManagedSectionStatus::NotStarted,
            note: Some(why.clone()),
            provenance: ManagedProvenance {
                command: "!sos.threads".into(),
                ..provenance.clone()
            },
            threads: Vec::new(),
            total: 0,
            truncated: false,
        },
        managed_stack: ManagedStackSection {
            status: ManagedSectionStatus::NotStarted,
            note: Some(why.clone()),
            provenance: ManagedProvenance {
                command: "!sos.clrstack".into(),
                ..provenance.clone()
            },
            os_thread_id: None,
            frames: Vec::new(),
            total: 0,
            truncated: false,
        },
        mixed_stack: ManagedStackSection {
            status: ManagedSectionStatus::NotStarted,
            note: Some(why.clone()),
            provenance: ManagedProvenance {
                command: "!sos.dumpstack".into(),
                ..provenance.clone()
            },
            os_thread_id: None,
            frames: Vec::new(),
            total: 0,
            truncated: false,
        },
        exception: ManagedExceptionSection {
            status: ManagedSectionStatus::NotStarted,
            note: Some(why.clone()),
            provenance: ManagedProvenance {
                command: "!sos.pe".into(),
                ..provenance.clone()
            },
            exception: None,
        },
        modules: ManagedModuleSection {
            status: ManagedSectionStatus::NotStarted,
            note: Some(why),
            provenance: ManagedProvenance {
                command: "!sos.dumpdomain".into(),
                ..provenance
            },
            modules: Vec::new(),
            total: 0,
            truncated: false,
        },
    }
}

pub(crate) fn heap(
    context: Option<&Context>,
    type_filter: Option<String>,
    run: Run,
    limit: usize,
) -> ManagedHeapCensus {
    let mut in_objects = false;
    let mut in_statistics = false;
    let mut objects = Vec::new();
    let mut types = Vec::new();
    for line in run.output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Address") || trimmed.starts_with("Address ") {
            in_objects = true;
            continue;
        }
        if trimmed == "Statistics:" {
            in_objects = false;
            in_statistics = true;
            continue;
        }
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if in_objects && fields.len() == 3 {
            if let (Some(address), Some(method_table), Some(size)) = (
                parse_hex(fields[0]),
                parse_hex(fields[1]),
                parse_count(fields[2]),
            ) {
                objects.push(ManagedHeapObject {
                    address: structured::addr(address),
                    method_table: structured::addr(method_table),
                    size,
                });
            }
        } else if in_statistics
            && fields.len() >= 4
            && let (Some(method_table), Some(count), Some(total_size)) = (
                parse_hex(fields[0]),
                parse_count(fields[1]),
                parse_count(fields[2]),
            )
        {
            types.push(ManagedHeapType {
                method_table: structured::addr(method_table),
                count,
                total_size,
                type_name: fields[3..].join(" "),
            });
        }
    }
    let total_line = run
        .output
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("Total ") && line.contains(" objects"));
    let total_objects = total_line
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(parse_count);
    let total_bytes = total_line.and_then(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields
            .iter()
            .position(|field| field.starts_with("objects"))
            .and_then(|at| fields.get(at + 1))
            .and_then(|value| parse_count(value))
    });
    let parsed = !types.is_empty() || !objects.is_empty() || total_objects.is_some();
    let unavailable =
        missing_capture(&run) || (!run.output.contains("Statistics:") && total_objects.is_none());
    let total_types = types.len();
    let mut truncated = total_types > limit || objects.len() > limit;
    types.sort_by_key(|row| std::cmp::Reverse(row.total_size));
    types.truncate(limit);
    objects.truncate(limit);
    if run.cut_short.is_some() {
        truncated = true;
    }
    let mut section_note = note(&run);
    if unavailable && section_note.is_none() {
        section_note = Some(
            "SOS found the runtime but the dump does not contain enough CLR heap pages to produce a census."
                .into(),
        );
    }
    ManagedHeapCensus {
        analysis_status: status(&run, parsed, unavailable),
        note: section_note,
        provenance: provenance(context, &run.command),
        type_filter,
        types,
        total_types,
        objects,
        total_objects,
        total_bytes,
        truncated,
    }
}

fn parse_object(
    run: &Run,
    context: Option<&Context>,
    address: u64,
    limit: usize,
) -> ManagedObjectSection {
    let type_name = label(&run.output, "Name:");
    let method_table = label(&run.output, "MethodTable:")
        .and_then(|value| parse_hex(&value))
        .map(structured::addr);
    let size = label(&run.output, "Size:")
        .and_then(|value| value.split(['(', ' ']).next().and_then(parse_count));
    let module_path = label(&run.output, "File:");
    let mut fields = Vec::new();
    let mut in_fields = false;
    for line in run.output.lines() {
        let trimmed = line.trim();
        if trimmed == "Fields:" {
            in_fields = true;
            continue;
        }
        if !in_fields {
            continue;
        }
        let columns: Vec<&str> = trimmed.split_whitespace().collect();
        if columns.len() < 8 || parse_hex(columns[0]).is_none() || parse_hex(columns[1]).is_none() {
            continue;
        }
        fields.push(ManagedObjectField {
            method_table: structured::addr(parse_hex(columns[0]).unwrap_or_default()),
            token: format!("0x{:08x}", parse_hex(columns[1]).unwrap_or_default()),
            offset: format!("0x{}", columns[2].trim_start_matches("0x")),
            type_name: columns[3].to_string(),
            value_type: matches!(columns[4], "1" | "Yes" | "yes"),
            attribute: columns[5].to_string(),
            value: columns[6].to_string(),
            name: columns[7..].join(" "),
        });
    }
    let has_data = type_name.is_some();
    let total_fields = fields.len();
    fields.truncate(limit);
    ManagedObjectSection {
        status: status(run, has_data, missing_capture(run)),
        note: note(run),
        provenance: provenance(context, &run.command),
        address: structured::addr(address),
        type_name,
        method_table,
        size,
        module_path,
        fields,
        total_fields,
        truncated: total_fields > limit,
    }
}

fn parse_roots(run: &Run, context: Option<&Context>, limit: usize) -> ManagedRootsSection {
    let unique_roots = run.output.lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields.first() == Some(&"Found") && fields.get(2) == Some(&"unique"))
            .then(|| fields.get(1).and_then(|value| parse_count(value)))
            .flatten()
    });
    let mut evidence = without_echo(&run.output, &run.command)
        .map(str::trim_end)
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty()
                && !trimmed.starts_with("Caching GC roots")
                && !trimmed.starts_with("Subsequent runs")
                && !trimmed.starts_with("Found ")
        })
        .map(str::to_string)
        .collect::<Vec<_>>();
    let recognized_path = evidence.iter().any(|line| {
        let mut fields = line.split_whitespace();
        fields.next() == Some("->") && fields.next().and_then(parse_hex).is_some()
    });
    let unavailable = missing_capture(run);
    let mut section_status = status(run, unique_roots.is_some() || recognized_path, unavailable);
    if unique_roots.is_none() && recognized_path && section_status == ManagedSectionStatus::Ok {
        section_status = ManagedSectionStatus::Partial;
    }
    let mut section_note = note(run);
    if section_note.is_none() && unique_roots.is_none() {
        section_note = Some(if recognized_path {
            "SOS returned recognizable root-path evidence without its completion summary.".into()
        } else {
            "SOS output contained no recognized root path or root-count summary.".into()
        });
    }
    let total_evidence = evidence.len();
    evidence.truncate(limit);
    ManagedRootsSection {
        status: section_status,
        note: section_note,
        provenance: provenance(context, &run.command),
        unique_roots,
        evidence,
        total_evidence,
        truncated: total_evidence > limit,
    }
}

pub(crate) fn object(
    context: Option<&Context>,
    address: u64,
    object_run: Run,
    roots_run: Run,
    limit: usize,
) -> ManagedObjectInspection {
    ManagedObjectInspection {
        object: parse_object(&object_run, context, address, limit),
        roots: parse_roots(&roots_run, context, limit),
    }
}

pub(crate) fn render_triage(report: &ManagedTriage) -> String {
    let runtime = report
        .runtime
        .provenance
        .runtime
        .as_ref()
        .map(|runtime| {
            format!(
                "{:?} {} ({})",
                runtime.flavor, runtime.version, runtime.worker_arch
            )
        })
        .unwrap_or_else(|| "unavailable".into());
    let mut text = format!(
        "MANAGED RUNTIME: {:?} {runtime}\nTHREADS: {:?} {} of {}\nMANAGED STACK: {:?} {} of {} frame(s)\nMIXED STACK: {:?} {} of {} frame(s)\nEXCEPTION: {:?}\nMODULES: {:?} {} of {}",
        report.runtime.status,
        report.threads.status,
        report.threads.threads.len(),
        report.threads.total,
        report.managed_stack.status,
        report.managed_stack.frames.len(),
        report.managed_stack.total,
        report.mixed_stack.status,
        report.mixed_stack.frames.len(),
        report.mixed_stack.total,
        report.exception.status,
        report.modules.status,
        report.modules.modules.len(),
        report.modules.total,
    );
    if let Some(exception) = &report.exception.exception {
        text.push_str(&format!(
            " {}: {}",
            exception.type_name,
            exception.message.as_deref().unwrap_or("<no message>")
        ));
    }
    for frame in &report.managed_stack.frames {
        text.push_str(&format!(
            "\n  {} {}",
            frame.instruction_pointer, frame.call_site
        ));
    }
    text
}

pub(crate) fn render_heap(report: &ManagedHeapCensus) -> String {
    let mut text = format!(
        "MANAGED HEAP: {:?}; {} of {} type row(s), {} object row(s)",
        report.analysis_status,
        report.types.len(),
        report.total_types,
        report.objects.len()
    );
    if let Some(note) = &report.note {
        text.push_str(&format!("\n{note}"));
    }
    for row in &report.types {
        text.push_str(&format!(
            "\n  {:>8} {:>12} {}",
            row.count, row.total_size, row.type_name
        ));
    }
    for row in &report.objects {
        text.push_str(&format!("\n  {} {:>8} bytes", row.address, row.size));
    }
    text
}

pub(crate) fn render_object(report: &ManagedObjectInspection) -> String {
    let mut text = format!(
        "MANAGED OBJECT: {:?} {} {}\nFIELDS: {} of {}",
        report.object.status,
        report.object.address,
        report.object.type_name.as_deref().unwrap_or("<unknown>"),
        report.object.fields.len(),
        report.object.total_fields,
    );
    for field in &report.object.fields {
        text.push_str(&format!(
            "\n  {} = {}",
            structured::renderable(&field.name),
            structured::renderable(&field.value),
        ));
    }
    text.push_str(&format!("\nROOTS: {:?}", report.roots.status));
    if let Some(count) = report.roots.unique_roots {
        text.push_str(&format!("; {count} unique"));
    }
    for line in &report.roots.evidence {
        text.push_str(&format!("\n  {line}"));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::structured::ManagedRuntimeFlavor;

    fn context(flavor: ManagedRuntimeFlavor, version: &str) -> Context {
        let selected = ManagedRuntimeIdentity {
            flavor,
            version: version.into(),
            module: "runtime".into(),
            module_path: "runtime.dll".into(),
            worker_arch: "test".into(),
        };
        Context {
            selected: selected.clone(),
            runtimes: vec![selected],
            provider_version: None,
        }
    }

    fn run(command: &str, output: &str) -> Run {
        Run {
            command: command.into(),
            output: output.into(),
            cut_short: None,
            error: None,
            unavailable: None,
            not_started: None,
        }
    }

    #[test]
    fn both_runtime_captures_parse_threads_stacks_and_exceptions() {
        for (directory, flavor, version) in [
            (
                "net10.0.15-x64-full",
                ManagedRuntimeFlavor::CoreClr,
                "10.0.1526.53008",
            ),
            (
                "netfx4.8.9032-x86-full",
                ManagedRuntimeFlavor::NetFramework,
                "4.8.9032.0",
            ),
        ] {
            let root = format!(
                "{}/tests/fixtures/managed/captures/{directory}",
                env!("CARGO_MANIFEST_DIR")
            );
            let read = |name: &str| std::fs::read_to_string(format!("{root}/{name}")).unwrap();
            let version_output = read("02-runtime-version.txt");
            assert_eq!(
                runtime_and_provider_versions(&version_output).unwrap().0,
                version
            );
            let report = triage(
                &context(flavor, version),
                TriageRuns {
                    runtime: run("!sos.eeversion", &version_output),
                    threads: run("!sos.threads", &read("10-threads.txt")),
                    managed_stack: run("!sos.clrstack", &read("11-managed-stack.txt")),
                    mixed_stack: run("!sos.dumpstack", &read("13-mixed-stack.txt")),
                    exception: run("!sos.pe", &read("12-current-exception.txt")),
                    modules: run("!sos.dumpdomain", &read("14-managed-modules.txt")),
                },
                TriageLimits {
                    threads: 64,
                    frames: 64,
                    modules: 64,
                },
            );
            assert!(!report.threads.threads.is_empty(), "{directory}");
            assert!(
                report
                    .managed_stack
                    .frames
                    .iter()
                    .any(|frame| frame.call_site.contains("ThrowAndHold"))
            );
            assert_eq!(
                report.exception.exception.as_ref().unwrap().type_name,
                "System.InvalidOperationException"
            );
            assert!(
                report
                    .modules
                    .modules
                    .iter()
                    .any(|module| module.path.to_ascii_lowercase().contains("managed"))
            );
        }
    }

    #[test]
    fn heap_captures_distinguish_rows_from_missing_pages() {
        let full =
            include_str!("../tests/fixtures/managed/captures/net10.0.15-x64-full/20-heap-stat.txt");
        let report = heap(
            Some(&context(ManagedRuntimeFlavor::CoreClr, "10")),
            None,
            run("!sos.dumpheap -stat", full),
            40,
        );
        assert_eq!(report.analysis_status, ManagedSectionStatus::Ok);
        assert_eq!(report.total_objects, Some(8_158));
        assert!(report.total_types > 1);
        assert!(
            report
                .types
                .iter()
                .any(|row| row.type_name == "System.String")
        );

        let small = include_str!(
            "../tests/fixtures/managed/captures/net10.0.15-x64-small/20-heap-stat.txt"
        );
        let report = heap(None, None, run("!sos.dumpheap -stat", small), 40);
        assert_eq!(report.analysis_status, ManagedSectionStatus::Unavailable);
        assert!(report.types.is_empty());
        assert!(report.note.unwrap().contains("CLR heap pages"));
    }

    #[test]
    fn object_and_roots_parse_on_both_runtimes() {
        for directory in ["net10.0.15-x64-full", "netfx4.8.9032-x86-full"] {
            let root = format!(
                "{}/tests/fixtures/managed/captures/{directory}",
                env!("CARGO_MANIFEST_DIR")
            );
            let object_output = std::fs::read_to_string(format!("{root}/22-object.txt")).unwrap();
            let roots_output = std::fs::read_to_string(format!("{root}/23-roots.txt")).unwrap();
            let address = object_output
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().last())
                .and_then(parse_hex)
                .unwrap();
            let report = object(
                None,
                address,
                run(&format!("!sos.dumpobj {address:x}"), &object_output),
                run(&format!("!sos.gcroot {address:x}"), &roots_output),
                1,
            );
            assert_eq!(
                report.object.type_name.as_deref(),
                Some("WindbgMcpManagedFixture.RootedObject")
            );
            assert_eq!(report.object.fields.len(), 1);
            assert_eq!(report.object.total_fields, 2);
            assert!(report.object.truncated);
            assert!(report.roots.unique_roots.unwrap() >= 1);
            assert!(report.roots.total_evidence >= report.roots.evidence.len());
            assert!(report.roots.truncated);
            let rendered = render_object(&report);
            assert!(
                rendered.contains(&report.object.fields[0].name)
                    && rendered.contains(&report.object.fields[0].value),
                "{rendered}"
            );
        }
    }

    #[test]
    fn an_exception_message_is_not_a_provider_missing_memory_diagnostic() {
        let output = "Exception object: 1234\nException type: Example.Exception\nMessage: Unable to read configuration\nHResult: 80004005\n";
        let report = triage(
            &context(ManagedRuntimeFlavor::CoreClr, "10"),
            TriageRuns {
                runtime: run("!sos.eeversion", "10.0.0\n"),
                threads: run("!sos.threads", "ThreadCount: 0\n"),
                managed_stack: run("!sos.clrstack", ""),
                mixed_stack: run("!sos.dumpstack", ""),
                exception: run("!sos.pe", output),
                modules: run("!sos.dumpdomain", ""),
            },
            TriageLimits {
                threads: 8,
                frames: 8,
                modules: 8,
            },
        );

        assert!(report.exception.exception.is_some());
        assert_eq!(report.exception.status, ManagedSectionStatus::Ok);
    }

    #[test]
    fn legacy_enabled_and_disabled_gc_thread_modes_parse() {
        let output = include_str!(
            "../tests/fixtures/managed/captures/netfx4.8.9032-x86-full/10-threads.txt"
        )
        .replacen("Preemptive", "Enabled", 1)
        .replacen("Preemptive", "Disabled", 1);

        let (total, threads) = parse_threads(&output);
        assert_eq!(total, 2);
        assert_eq!(threads.len(), 2);
        assert_eq!(threads[0].gc_mode, "enabled");
        assert_eq!(threads[1].gc_mode, "disabled");
    }

    #[test]
    fn roots_require_a_recognized_path_or_completion_summary() {
        let unknown = parse_roots(&run("!sos.gcroot 1234", "Unexpected SOS output\n"), None, 8);
        assert_eq!(unknown.status, ManagedSectionStatus::Error);
        assert!(unknown.note.unwrap().contains("no recognized root"));

        let partial = parse_roots(
            &run("!sos.gcroot 1234", "HandleTable:\n  -> 1234 Example.Type\n"),
            None,
            8,
        );
        assert_eq!(partial.status, ManagedSectionStatus::Partial);

        let complete = parse_roots(&run("!sos.gcroot 1234", "Found 0 unique roots.\n"), None, 8);
        assert_eq!(complete.status, ManagedSectionStatus::Ok);
        assert_eq!(complete.unique_roots, Some(0));
    }
}
