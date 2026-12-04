//! The measured SOS text contract behind the opt-in managed tools.
//!
//! SOS has no stable structured DbgEng interface for these workflows. The parser is therefore
//! deliberately small, command-specific and pinned by captures from .NET Framework 4.8 x86 and
//! current .NET x64. Unknown output becomes `partial`, `unavailable` or `error`; it never becomes
//! an empty heap or an invented thread.

use crate::structured::{
    self, ManagedException, ManagedExceptionSection, ManagedFrame, ManagedHeapCensus,
    ManagedHeapObject, ManagedHeapType, ManagedObjectField, ManagedObjectInspection,
    ManagedObjectSection, ManagedProvenance, ManagedProviderIdentity, ManagedRootsSection,
    ManagedRuntimeIdentity, ManagedRuntimeSection, ManagedSectionStatus, ManagedStackSection,
    ManagedThread, ManagedThreadSection, ManagedTriage,
};

pub(crate) const PROVIDER: &str = "sos_text_v1";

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
                || !matches!(fields[5], "Preemptive" | "Cooperative")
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

fn parse_exception(output: &str) -> Option<ManagedException> {
    let address = parse_hex(&label(output, "Exception object:")?)?;
    let type_name = label(output, "Exception type:")?;
    let message = label(output, "Message:").filter(|value| value != "<none>");
    let inner_exception = label(output, "InnerException:").filter(|value| value != "<none>");
    let hresult = label(output, "HResult:").and_then(|value| {
        parse_hex(&value)
            .map(|value| format!("0x{value:08x}"))
            .or(Some(value))
    });
    Some(ManagedException {
        address: structured::addr(address),
        type_name,
        message,
        inner_exception,
        hresult,
        frames: parse_frames(output),
    })
}

pub(crate) fn triage(
    context: &Context,
    runtime_run: Run,
    threads_run: Run,
    managed_stack_run: Run,
    mixed_stack_run: Run,
    exception_run: Run,
) -> ManagedTriage {
    let (total, threads) = parse_threads(&threads_run.output);
    let managed_frames = parse_frames(&managed_stack_run.output);
    let mixed_frames = parse_frames(&mixed_stack_run.output);
    let exception = parse_exception(&exception_run.output);
    let os_thread_id = managed_stack_run.output.lines().find_map(|line| {
        let value = line.trim().strip_prefix("OS Thread Id: 0x")?;
        parse_hex(value.split_whitespace().next()?).map(structured::addr)
    });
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
        },
        managed_stack: ManagedStackSection {
            status: status(
                &managed_stack_run,
                !managed_frames.is_empty(),
                missing_capture(&managed_stack_run),
            ),
            note: note(&managed_stack_run),
            provenance: provenance(Some(context), &managed_stack_run.command),
            os_thread_id,
            frames: managed_frames,
        },
        mixed_stack: ManagedStackSection {
            status: status(
                &mixed_stack_run,
                !mixed_frames.is_empty(),
                missing_capture(&mixed_stack_run),
            ),
            note: note(&mixed_stack_run),
            provenance: provenance(Some(context), &mixed_stack_run.command),
            os_thread_id: None,
            frames: mixed_frames,
        },
        exception: ManagedExceptionSection {
            status: status(
                &exception_run,
                exception.is_some(),
                missing_capture(&exception_run)
                    || exception_run
                        .output
                        .contains("There is no current managed exception"),
            ),
            note: note(&exception_run),
            provenance: provenance(Some(context), &exception_run.command),
            exception,
        },
    }
}

pub(crate) fn unavailable_triage(
    runtimes: Vec<ManagedRuntimeIdentity>,
    command: &str,
    why: String,
) -> ManagedTriage {
    let provenance = ManagedProvenance {
        runtime: runtimes.first().cloned(),
        provider: provider(None),
        command: command.to_string(),
    };
    ManagedTriage {
        runtime: ManagedRuntimeSection {
            status: ManagedSectionStatus::Unavailable,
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
        },
        exception: ManagedExceptionSection {
            status: ManagedSectionStatus::NotStarted,
            note: Some(why),
            provenance: ManagedProvenance {
                command: "!sos.pe".into(),
                ..provenance
            },
            exception: None,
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
        } else if in_statistics && fields.len() >= 4 {
            if let (Some(method_table), Some(count), Some(total_size)) = (
                parse_hex(fields[0]),
                parse_count(fields[1]),
                parse_count(fields[2]),
            ) {
                types.push(ManagedHeapType {
                    method_table: structured::addr(method_table),
                    count,
                    total_size,
                    type_name: fields[3..].join(" "),
                });
            }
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
    let mut truncated = types.len() > limit || objects.len() > limit;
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
        status: status(&run, parsed, unavailable),
        note: section_note,
        provenance: provenance(context, &run.command),
        type_filter,
        types,
        objects,
        total_objects,
        total_bytes,
        truncated,
    }
}

fn parse_object(run: &Run, context: Option<&Context>, address: u64) -> ManagedObjectSection {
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
    }
}

fn parse_roots(run: &Run, context: Option<&Context>) -> ManagedRootsSection {
    let unique_roots = run.output.lines().find_map(|line| {
        let fields: Vec<&str> = line.trim().split_whitespace().collect();
        (fields.first() == Some(&"Found") && fields.get(2) == Some(&"unique"))
            .then(|| fields.get(1).and_then(|value| parse_count(value)))
            .flatten()
    });
    let evidence = without_echo(&run.output, &run.command)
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
    let has_data = unique_roots.is_some() || !evidence.is_empty();
    ManagedRootsSection {
        status: status(run, has_data, missing_capture(run)),
        note: note(run),
        provenance: provenance(context, &run.command),
        unique_roots,
        evidence,
    }
}

pub(crate) fn object(
    context: Option<&Context>,
    address: u64,
    object_run: Run,
    roots_run: Run,
) -> ManagedObjectInspection {
    ManagedObjectInspection {
        object: parse_object(&object_run, context, address),
        roots: parse_roots(&roots_run, context),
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
        "MANAGED RUNTIME: {:?} {runtime}\nTHREADS: {:?} {} of {}\nMANAGED STACK: {:?} {} frame(s)\nMIXED STACK: {:?} {} frame(s)\nEXCEPTION: {:?}",
        report.runtime.status,
        report.threads.status,
        report.threads.threads.len(),
        report.threads.total,
        report.managed_stack.status,
        report.managed_stack.frames.len(),
        report.mixed_stack.status,
        report.mixed_stack.frames.len(),
        report.exception.status,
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
        "MANAGED HEAP: {:?}; {} type row(s), {} object row(s)",
        report.status,
        report.types.len(),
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
        "MANAGED OBJECT: {:?} {} {}\nROOTS: {:?}",
        report.object.status,
        report.object.address,
        report.object.type_name.as_deref().unwrap_or("<unknown>"),
        report.roots.status,
    );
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
                run("!sos.eeversion", &version_output),
                run("!sos.threads", &read("10-threads.txt")),
                run("!sos.clrstack", &read("11-managed-stack.txt")),
                run("!sos.dumpstack", &read("13-mixed-stack.txt")),
                run("!sos.pe", &read("12-current-exception.txt")),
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
        assert_eq!(report.status, ManagedSectionStatus::Ok);
        assert_eq!(report.total_objects, Some(8_158));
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
        assert_eq!(report.status, ManagedSectionStatus::Unavailable);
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
            );
            assert_eq!(
                report.object.type_name.as_deref(),
                Some("WindbgMcpManagedFixture.RootedObject")
            );
            assert_eq!(report.object.fields.len(), 2);
            assert!(report.roots.unique_roots.unwrap() >= 1);
        }
    }
}
