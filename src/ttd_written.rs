//! Code a recorded program wrote and then ran (`FOLLOWUPS.md` item 146): what `ttd_written_code`
//! answers.
//!
//! Two TTD queries and a join. TTD's memory query with `ec` — execute, and `c`, which narrows it
//! to executes whose bytes differ from the last execute at that address — gives each address's
//! first run and every run after its bytes changed. Measured on ARM64, a stub that ran, was
//! patched and ran twice more gave three rows, its two instructions and then the patched one,
//! where `e` gave six. So every row is a version of some code that ran, and a recorded write to
//! its bytes before it ran is what makes it written code.
//!
//! **Images are searched like everything else**, because the classic packer unpacks into a
//! section of its own image and a hook patches one: a row's place in an image only names the
//! image. What differs is the code nothing in the recording wrote. Outside every image it is
//! listed apart as unwritten, because it came from somewhere the recording does not hold —
//! written before it began, by another process or the kernel, or mapped from a file — and leaving
//! it out would answer a process another one injected code into with nothing. Inside an image it
//! is the image's own code and is left out, unless it ran changed since the image was loaded: a
//! second or later version that nothing in the recording wrote, after earlier bytes there ran in
//! the same image, is its bytes changed from outside it, which is what a hook another process
//! placed looks like. Measured: when another process patches a function the recorded one has
//! already run, TTD reports the next run as a change, with the new bytes. Code of a module mapped
//! where another one's had run is not a change to it, whatever TTD reports of it; and a change made
//! before the code first ran cannot be told from the image's own bytes. Neither is listed. An image is any range a module event loaded at or
//! before the row's run, unloaded or not since, for the reason `crate::ttd_fold` gives: TTD logs
//! an unload before the unmap that makes it.
//!
//! **The writes are read only on the pages code ran on**, in runs merged across gaps of less than
//! [`RUN_GAP`], because the writes are what costs. A range query returns every access overlapping
//! it — measured: an execute at a page's start came back for `[page+2, page+3)` — so a write that
//! starts before a run and crosses into it is still read. A TTD memory query costs about 66 ms
//! whatever it returns, and reading a row 12 to 14 µs. Measured on the analysis fixture: reading
//! every write in the trace in one query took 1.3 s for 107,074 rows; one query per run of
//! adjacent executed pages, 12.6 s for 188 queries; runs merged across a mebibyte, 0.8 s for 12
//! queries and 15 writes. Most of a program's writes go to its stacks and heaps, away from its
//! code, so reading every write grows with how long it ran and reading only the code's pages need
//! not.
//!
//! **A version is counted per byte**, from the earlier rows a row's bytes overlap: none makes it
//! version 1, and otherwise it is one more than the highest of theirs. A block is the
//! instructions of one version, in one image or in none, less than a page apart.
//!
//! The bytes a row ran were produced, byte by byte, by the last recorded write to each before it
//! ran, so a writer whose bytes were all overwritten first is not named. Where a patch rewrites
//! part of an instruction — an x86 `mov`'s immediate and not its opcode, as in the fixture on x64
//! and x86 — the instruction's new version names both the patch and the earlier writer of the byte
//! it left; on ARM64 a patch rewrites whole instructions, and the fixture's second version names
//! the patch alone. An `ec` row is one instruction: four bytes on ARM64, and on x64 and x86 the
//! length of the instruction at its address, for each of 6,399 rows of two recordings
//! (2026-12-30).

use std::collections::BTreeMap;

use dbgscope::dbgeng::{DebugEngine, TtdAccessMask, TtdEventKind, TtdMemoryAccess, TtdPosition};

use crate::proto::{Failed, Output};
use crate::structured::{self, WalkHalt, addr};
use crate::ttd_analysis::{halt_of, symbol_text, ttd_failed};

/// Executes of bytes new at their address: TTD's `ec`. dbgscope calls the `c` letter
/// `code_fetch`; TTD's word for it is change, and every row it gives is an `Execute` (measured).
const NEW_CODE: TtdAccessMask = TtdAccessMask {
    read: false,
    write: false,
    execute: true,
    code_fetch: true,
};

/// Executed pages closer than this are one run, and one write query.
const RUN_GAP: u64 = 0x10_0000;

const PAGE: u64 = 0x1000;

/// x86's longest instruction, the furthest back an earlier row can start and still overlap.
const LONGEST_INSTRUCTION: u64 = 15;

/// The most rows of either kind kept; past them the answer says it is not whole.
const MAX_EXECUTED: usize = 1 << 21;
const MAX_WRITES: usize = 1 << 22;
const MAX_EVENTS: usize = 1 << 16;

/// The most writers named per block; the rest are counted.
const MAX_WRITERS: usize = 8;

/// A module's range, from the position it was loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Image {
    loaded: TtdPosition,
    base: u64,
    end: u64,
    name: String,
}

/// The image last loaded over `address` at or before `at`.
fn image_at(images: &[Image], address: u64, at: TtdPosition) -> Option<usize> {
    images
        .iter()
        .enumerate()
        .rfind(|(_, image)| image.loaded <= at && image.base <= address && address < image.end)
        .map(|(index, _)| index)
}

/// The bytes an access covers, `[address, end)`. Sized at least one and at most a page, which
/// bounds what one row costs to join whatever the model says its size is.
fn span(access: &TtdMemoryAccess) -> (u64, u64) {
    let size = access.size.clamp(1, PAGE);
    (access.address, access.address.saturating_add(size))
}

/// The pages `executed` ran on, merged into runs across gaps of less than [`RUN_GAP`].
fn runs(executed: &[TtdMemoryAccess]) -> Vec<(u64, u64)> {
    let mut pages: Vec<u64> = executed
        .iter()
        .flat_map(|access| {
            let (start, end) = span(access);
            [start & !(PAGE - 1), (end - 1) & !(PAGE - 1)]
        })
        .collect();
    pages.sort_unstable();
    pages.dedup();
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for page in pages {
        let end = page.saturating_add(PAGE);
        match runs.last_mut() {
            Some(run) if page - run.1 < RUN_GAP => run.1 = end,
            _ => runs.push((page, end)),
        }
    }
    runs
}

/// Each row's version, from the earlier rows (by position) whose bytes it overlaps, and when the
/// latest of those ran: `None` for a version 1.
fn versions(executed: &[TtdMemoryAccess]) -> Vec<(u32, Option<TtdPosition>)> {
    let mut order: Vec<usize> = (0..executed.len()).collect();
    order.sort_by_key(|index| (executed[*index].start, *index));
    // Keyed by address and version, so a shorter instruction at an address does not hide what a
    // longer one there covered; each holds where the row ends and when it ran.
    let mut seen: BTreeMap<(u64, u32), (u64, TtdPosition)> = BTreeMap::new();
    let mut out = vec![(1, None); executed.len()];
    for index in order {
        let (start, end) = span(&executed[index]);
        let from = start.saturating_sub(LONGEST_INSTRUCTION - 1);
        let earlier = seen
            .range((from, 0)..(end, 0))
            .filter(|(_, (until, _))| *until > start);
        let version = earlier
            .clone()
            .map(|((_, version), _)| version + 1)
            .max()
            .unwrap_or(1);
        let after = earlier.map(|(_, (_, ran))| *ran).max();
        seen.insert((start, version), (end, executed[index].start));
        out[index] = (version, after);
    }
    out
}

/// The writes that produced the bytes `ran` ran — for each byte, the last write to it before the
/// run — with how many bytes each produced: indexes into `writes`. `by_address` orders `writes`
/// by address, and `widest` is the largest of them.
fn produced(
    ran: &TtdMemoryAccess,
    writes: &[TtdMemoryAccess],
    by_address: &[usize],
    widest: u64,
) -> Vec<(usize, u64)> {
    let (start, end) = span(ran);
    let from = start.saturating_sub(widest.saturating_sub(1));
    let first = by_address.partition_point(|index| writes[*index].address < from);
    let mut last: Vec<Option<usize>> = vec![None; (end - start) as usize];
    for &index in &by_address[first..] {
        let write = &writes[index];
        if write.address >= end {
            break;
        }
        if write.start >= ran.start {
            continue;
        }
        let (written, until) = span(write);
        for byte in written.max(start)..until.min(end) {
            let slot = &mut last[(byte - start) as usize];
            if slot.is_none_or(|kept| writes[kept].start < write.start) {
                *slot = Some(index);
            }
        }
    }
    let mut counts: BTreeMap<usize, u64> = BTreeMap::new();
    for index in last.into_iter().flatten() {
        *counts.entry(index).or_default() += 1;
    }
    counts.into_iter().collect()
}

/// A row of the join: an executed version, what produced it, and the image it ran in.
#[derive(Debug)]
struct Row {
    index: usize,
    version: u32,
    image: Option<usize>,
    produced: Vec<(usize, u64)>,
}

/// The rows, written code first and unwritten code second: outside every image, or in one where it
/// ran changed. Unwritten code that ran unchanged in an image is the image's own, and is in
/// neither.
fn classify(
    executed: &[TtdMemoryAccess],
    writes: &[TtdMemoryAccess],
    images: Option<&[Image]>,
) -> (Vec<Row>, Vec<Row>) {
    let mut by_address: Vec<usize> = (0..writes.len()).collect();
    by_address.sort_by_key(|index| (writes[*index].address, writes[*index].start));
    let widest = writes
        .iter()
        .map(|w| span(w).1 - span(w).0)
        .max()
        .unwrap_or(1);
    let versions = versions(executed);
    let (mut written, mut unwritten) = (Vec::new(), Vec::new());
    for (index, access) in executed.iter().enumerate() {
        let produced = produced(access, writes, &by_address, widest);
        let image = images.and_then(|images| image_at(images, access.address, access.start));
        let (version, after) = versions[index];
        // Code nothing recorded wrote is the image's own unless it ran changed since the image
        // was loaded: another module's code that ran at those addresses before is not a change.
        let changed = |image: usize| {
            images.is_some_and(|images| after.is_some_and(|ran| images[image].loaded <= ran))
        };
        let unwritten_here = images.is_some() && image.is_none_or(changed);
        let row = Row {
            index,
            version,
            image,
            produced,
        };
        if !row.produced.is_empty() {
            written.push(row);
        } else if unwritten_here {
            unwritten.push(row);
        }
    }
    (written, unwritten)
}

/// A writer's share of a block, before its symbol is looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Writer {
    instruction: u64,
    thread_id: u32,
    bytes: u64,
    first: TtdPosition,
    last: TtdPosition,
}

/// A block, before its symbols are looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Block {
    start: u64,
    end: u64,
    instructions: u64,
    version: u32,
    image: Option<usize>,
    entry: u64,
    first_run: TtdPosition,
    thread_id: u32,
    written: Option<(TtdPosition, TtdPosition)>,
    writers: Vec<Writer>,
}

/// The rows grouped into blocks — one version, one image or none, less than a page apart — in
/// the order each block first ran.
fn blocks(
    mut rows: Vec<Row>,
    executed: &[TtdMemoryAccess],
    writes: &[TtdMemoryAccess],
) -> Vec<Block> {
    rows.sort_by_key(|row| (row.version, row.image, executed[row.index].address));
    let mut groups: Vec<Vec<Row>> = Vec::new();
    let mut end: u64 = 0;
    for row in rows {
        let (start, until) = span(&executed[row.index]);
        let joins = groups
            .last()
            .and_then(|group| group.last())
            .is_some_and(|last| {
                last.version == row.version
                    && last.image == row.image
                    && start < end.saturating_add(PAGE)
            });
        if joins {
            end = end.max(until);
            groups.last_mut().expect("a group to join").push(row);
        } else {
            end = until;
            groups.push(vec![row]);
        }
    }
    let mut blocks: Vec<Block> = groups
        .into_iter()
        .map(|group| block(&group, executed, writes))
        .collect();
    blocks.sort_by_key(|block| (block.first_run, block.start));
    blocks
}

fn block(group: &[Row], executed: &[TtdMemoryAccess], writes: &[TtdMemoryAccess]) -> Block {
    let first = group
        .iter()
        .min_by_key(|row| (executed[row.index].start, executed[row.index].address))
        .expect("a group has a row");
    let mut by_writer: BTreeMap<(u64, u32), Writer> = BTreeMap::new();
    let mut written: Option<(TtdPosition, TtdPosition)> = None;
    for (index, bytes) in group.iter().flat_map(|row| row.produced.iter().copied()) {
        let write = &writes[index];
        written = Some(match written {
            None => (write.start, write.start),
            Some((from, to)) => (from.min(write.start), to.max(write.start)),
        });
        let writer = by_writer
            .entry((write.instruction, write.thread_id))
            .or_insert(Writer {
                instruction: write.instruction,
                thread_id: write.thread_id,
                bytes: 0,
                first: write.start,
                last: write.start,
            });
        writer.bytes += bytes;
        writer.first = writer.first.min(write.start);
        writer.last = writer.last.max(write.start);
    }
    let mut writers: Vec<Writer> = by_writer.into_values().collect();
    writers.sort_by_key(|writer| (std::cmp::Reverse(writer.bytes), writer.first));
    Block {
        start: group
            .iter()
            .map(|row| executed[row.index].address)
            .min()
            .unwrap_or_default(),
        end: group
            .iter()
            .map(|row| span(&executed[row.index]).1)
            .max()
            .unwrap_or_default(),
        instructions: group.len() as u64,
        version: first.version,
        image: first.image,
        entry: executed[first.index].address,
        first_run: executed[first.index].start,
        thread_id: executed[first.index].thread_id,
        written,
        writers,
    }
}

/// The parts of the answer the queries leave unread, and why.
#[derive(Debug, Default)]
struct Coverage {
    complete: bool,
    halted: Option<WalkHalt>,
}

impl Coverage {
    /// A listing counts as whole only if it ran to its end and every row it found was kept.
    fn listing<T>(&mut self, listing: &dbgscope::dbgeng::TtdListing<T>) {
        if !listing.complete || (listing.records.len() as u64) < listing.total {
            self.complete = false;
        }
        if let Some(cut) = listing.cut_short {
            self.halted = self.halted.or(Some(halt_of(cut)));
        }
    }

    fn stopped(&mut self, why: WalkHalt) {
        self.complete = false;
        self.halted = self.halted.or(Some(why));
    }
}

/// `ttd_written_code`: code in `[start, end)` that the recording wrote before it ran, and code
/// that ran with no recorded write outside every image or changed in one.
pub(crate) fn written_code(
    e: &DebugEngine,
    budget: &dyn Fn() -> Option<u32>,
    halt: &dyn Fn() -> Option<WalkHalt>,
    start: u64,
    end: u64,
    limit: usize,
) -> Result<Output, Failed> {
    let mut coverage = Coverage {
        complete: true,
        halted: None,
    };
    let (executed, executed_total) = match budget() {
        Some(ms) => {
            let listing = e
                .ttd_memory(start, end, NEW_CODE, MAX_EXECUTED, ms)
                .map_err(ttd_failed)?;
            coverage.listing(&listing);
            (listing.records, listing.total)
        }
        None => {
            coverage.stopped(WalkHalt::Deadline);
            (Vec::new(), 0)
        }
    };
    // Without the modules, nothing says which unwritten code is an image's own, so none is
    // listed as unwritten.
    let images = match budget() {
        Some(ms) => {
            let listing = e.ttd_events(MAX_EVENTS, ms).map_err(ttd_failed)?;
            coverage.listing(&listing);
            let loads = listing
                .records
                .iter()
                .filter_map(|event| match &event.kind {
                    TtdEventKind::ModuleLoaded(module) => Some(Image {
                        loaded: event.position,
                        base: module.base,
                        end: module.base.saturating_add(module.size),
                        name: module.name.clone(),
                    }),
                    _ => None,
                })
                .collect::<Vec<_>>();
            (listing.complete && listing.records.len() as u64 == listing.total).then_some(loads)
        }
        None => {
            coverage.stopped(WalkHalt::Deadline);
            None
        }
    };
    let mut writes: Vec<TtdMemoryAccess> = Vec::new();
    for (from, to) in runs(&executed) {
        if let Some(why) = halt() {
            coverage.stopped(why);
            break;
        }
        let Some(ms) = budget() else {
            coverage.stopped(WalkHalt::Deadline);
            break;
        };
        let room = MAX_WRITES.saturating_sub(writes.len()).max(1);
        let listing = e
            .ttd_memory(from, to, TtdAccessMask::WRITES, room, ms)
            .map_err(ttd_failed)?;
        coverage.listing(&listing);
        writes.extend(listing.records);
    }
    let (written, unwritten) = classify(&executed, &writes, images.as_deref());
    let written = blocks(written, &executed, &writes);
    let unwritten = blocks(unwritten, &executed, &writes);
    let images = images.unwrap_or_default();
    let symbol = |address| symbol_text(e, budget, address);
    let report = structured::WrittenCode {
        start: addr(start),
        end: addr(end),
        written_total: written.len() as u64,
        written: written
            .iter()
            .take(limit)
            .map(|block| record(block, &images, &symbol))
            .collect(),
        unwritten_total: unwritten.len() as u64,
        unwritten: unwritten
            .iter()
            .take(limit)
            .map(|block| record(block, &images, &symbol))
            .collect(),
        executed: executed_total,
        writes: writes.len() as u64,
        complete: coverage.complete,
        halted: coverage.halted,
    };
    Ok(Output::typed(render(&report), report))
}

/// A block as the answer gives it: its image named, and its busiest writers with their symbols.
fn record(
    block: &Block,
    images: &[Image],
    symbol: &dyn Fn(u64) -> Option<String>,
) -> structured::CodeBlock {
    structured::CodeBlock {
        start: addr(block.start),
        end: addr(block.end),
        instructions: block.instructions,
        version: block.version,
        image: block.image.map(|index| images[index].name.clone()),
        first_run: structured::CodeRun {
            address: addr(block.entry),
            position: block.first_run.to_string(),
            thread_id: block.thread_id,
        },
        written_from: block.written.map(|(from, _)| from.to_string()),
        written_to: block.written.map(|(_, to)| to.to_string()),
        writers: block
            .writers
            .iter()
            .take(MAX_WRITERS)
            .map(|writer| structured::CodeWriter {
                instruction: addr(writer.instruction),
                symbol: symbol(writer.instruction),
                thread_id: writer.thread_id,
                bytes: writer.bytes,
                first: writer.first.to_string(),
                last: writer.last.to_string(),
            })
            .collect(),
        writers_total: match block.writers.len() {
            n if n > MAX_WRITERS => n as u64,
            _ => 0,
        },
    }
}

fn block_lines(out: &mut String, block: &structured::CodeBlock) {
    out.push_str(&format!(
        "  {}..{}  version {}, {} instruction{}{}; first ran {} on thread {} at {}\n",
        block.start,
        block.end,
        block.version,
        block.instructions,
        if block.instructions == 1 { "" } else { "s" },
        block
            .image
            .as_deref()
            .map(|image| format!(" in {image}"))
            .unwrap_or_default(),
        block.first_run.position,
        block.first_run.thread_id,
        block.first_run.address,
    ));
    for writer in &block.writers {
        out.push_str(&format!(
            "      {} byte{} written {}..{} by {}{} on thread {}\n",
            writer.bytes,
            if writer.bytes == 1 { "" } else { "s" },
            writer.first,
            writer.last,
            writer.instruction,
            writer
                .symbol
                .as_deref()
                .map(|symbol| format!(" {symbol}"))
                .unwrap_or_default(),
            writer.thread_id,
        ));
    }
    if block.writers_total > 0 {
        out.push_str(&format!(
            "      and {} more writers\n",
            block.writers_total - block.writers.len() as u64
        ));
    }
}

pub(crate) fn render(report: &structured::WrittenCode) -> String {
    let shown = |kept: usize, total: u64| match kept as u64 == total {
        true => String::new(),
        false => format!(", {kept} shown; raise `limit` to see more"),
    };
    let mut out = format!(
        "Code written and then run in [{}, {}): {} block{}{}.\n",
        report.start,
        report.end,
        report.written_total,
        if report.written_total == 1 { "" } else { "s" },
        shown(report.written.len(), report.written_total),
    );
    for block in &report.written {
        block_lines(&mut out, block);
    }
    out.push_str(&format!(
        "Code run with no recorded write to it, outside every image or changed in one (written \
         before the recording began, by another process or the kernel, or mapped from a file): {} \
         block{}{}.\n",
        report.unwritten_total,
        if report.unwritten_total == 1 { "" } else { "s" },
        shown(report.unwritten.len(), report.unwritten_total),
    ));
    for block in &report.unwritten {
        block_lines(&mut out, block);
    }
    out.push_str(&format!(
        "Read {} executes of new or changed code and {} writes to the pages they ran on.\n",
        report.executed, report.writes
    ));
    if !report.complete {
        out.push_str(&match report.halted {
            Some(halt) => format!("Not whole: the search {}.\n", halt.phrase()),
            None => "Not whole: a query found more than this reads.\n".into(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use dbgscope::dbgeng::TtdAccessKind;

    fn numbers(executed: &[TtdMemoryAccess]) -> Vec<u32> {
        versions(executed).into_iter().map(|(n, _)| n).collect()
    }

    fn at(sequence: u64, steps: u64) -> TtdPosition {
        TtdPosition { sequence, steps }
    }

    fn access(kind: TtdAccessKind, address: u64, size: u64, when: TtdPosition) -> TtdMemoryAccess {
        TtdMemoryAccess {
            kind,
            address,
            size,
            value: 0,
            instruction: 0,
            thread_id: 1,
            unique_thread_id: 1,
            start: when,
            end: when,
        }
    }

    fn ran(address: u64, size: u64, when: TtdPosition) -> TtdMemoryAccess {
        access(TtdAccessKind::Execute, address, size, when)
    }

    fn wrote(address: u64, size: u64, when: TtdPosition, by: u64) -> TtdMemoryAccess {
        TtdMemoryAccess {
            instruction: by,
            ..access(TtdAccessKind::Write, address, size, when)
        }
    }

    const PAGE_AT: u64 = 0x1_0000;

    /// The fixture's stub, as the ARM64 recording listed it: eight bytes written one at a time,
    /// run; four rewritten, and a byte beside it that never runs; run again. `ec` lists the patched
    /// instruction again and not the `ret` it left alone.
    fn patched_stub() -> (Vec<TtdMemoryAccess>, Vec<TtdMemoryAccess>) {
        let mut writes: Vec<TtdMemoryAccess> = (0..8)
            .map(|i| wrote(PAGE_AT + i, 1, at(0x8a, i), 0xa))
            .collect();
        writes.extend((0..4).map(|i| wrote(PAGE_AT + i, 1, at(0x91, i), 0xb)));
        writes.push(wrote(PAGE_AT + 0x800, 1, at(0x91, 9), 0xc));
        let executed = vec![
            ran(PAGE_AT, 4, at(0x8f, 0xe)),
            ran(PAGE_AT + 4, 4, at(0x8f, 0xf)),
            ran(PAGE_AT, 4, at(0x96, 0xd)),
        ];
        (executed, writes)
    }

    #[test]
    fn a_patched_stub_is_two_versions_each_named_by_what_wrote_it() {
        let (executed, writes) = patched_stub();
        let (written, unwritten) = classify(&executed, &writes, Some(&[]));
        assert!(unwritten.is_empty(), "{unwritten:?}");
        let blocks = blocks(written, &executed, &writes);
        assert_eq!(blocks.len(), 2, "{blocks:?}");
        let (first, second) = (&blocks[0], &blocks[1]);
        assert_eq!(
            (first.start, first.end, first.version, first.instructions),
            (PAGE_AT, PAGE_AT + 8, 1, 2)
        );
        assert_eq!((first.entry, first.first_run), (PAGE_AT, at(0x8f, 0xe)));
        assert_eq!(first.written, Some((at(0x8a, 0), at(0x8a, 7))));
        assert_eq!(
            first
                .writers
                .iter()
                .map(|w| (w.instruction, w.bytes))
                .collect::<Vec<_>>(),
            [(0xa, 8)]
        );
        assert_eq!(
            (
                second.start,
                second.end,
                second.version,
                second.instructions
            ),
            (PAGE_AT, PAGE_AT + 4, 2, 1)
        );
        assert_eq!(second.first_run, at(0x96, 0xd));
        // What ran the second time was the patch alone: the writes before the first run were
        // all overwritten, and the byte at +0x800 never ran.
        assert_eq!(
            second
                .writers
                .iter()
                .map(|w| (w.instruction, w.bytes))
                .collect::<Vec<_>>(),
            [(0xb, 4)]
        );
        assert_eq!(second.written, Some((at(0x91, 0), at(0x91, 3))));
    }

    #[test]
    fn a_byte_is_produced_by_its_last_write_before_the_run_and_never_by_one_after() {
        let writes = vec![
            wrote(0x100, 4, at(1, 0), 0xa),
            wrote(0x102, 2, at(2, 0), 0xb),
            wrote(0x100, 4, at(9, 0), 0xc),
        ];
        let mut by_address: Vec<usize> = (0..writes.len()).collect();
        by_address.sort_by_key(|i| (writes[*i].address, writes[*i].start));
        let row = ran(0x100, 4, at(5, 0));
        assert_eq!(
            produced(&row, &writes, &by_address, 4),
            [(0, 2), (1, 2)],
            "two bytes each from the first two writes; the third came after the run"
        );
        // A wide write that starts before the instruction still produces its bytes.
        let wide = vec![wrote(0xf8, 16, at(1, 0), 0xd)];
        assert_eq!(
            produced(&row, &wide, &[0], 16),
            [(0, 4)],
            "found from up to `widest` bytes before"
        );
        assert_eq!(produced(&row, &wide, &[0], 1), [], "and only from there");
    }

    #[test]
    fn a_version_counts_the_earlier_runs_a_row_overlaps() {
        // x86: a five-byte instruction, then two that start inside it once it was rewritten, and
        // one beside it that overlaps nothing.
        let executed = vec![
            ran(0x100, 5, at(1, 0)),
            ran(0x102, 2, at(3, 0)),
            ran(0x104, 1, at(4, 0)),
            ran(0x105, 1, at(5, 0)),
            ran(0x102, 2, at(6, 0)),
        ];
        assert_eq!(numbers(&executed), [1, 2, 2, 1, 3]);
        // In the order run, not the order listed.
        let reversed: Vec<TtdMemoryAccess> = executed.iter().rev().cloned().collect();
        assert_eq!(numbers(&reversed), [3, 1, 2, 2, 1]);
        // A shorter instruction run at an address does not hide what a longer one there covered.
        let shorter = vec![
            ran(0x100, 5, at(1, 0)),
            ran(0x100, 1, at(2, 0)),
            ran(0x103, 1, at(3, 0)),
        ];
        assert_eq!(numbers(&shorter), [1, 2, 2]);
    }

    #[test]
    fn unwritten_code_is_listed_outside_every_image_and_not_inside_one() {
        let images = [Image {
            loaded: at(2, 0),
            base: 0x7000,
            end: 0x8000,
            name: "lib.dll".into(),
        }];
        let executed = vec![
            ran(0x7100, 4, at(3, 0)),
            ran(0x9000, 4, at(3, 1)),
            // Before the module was loaded the range was not an image.
            ran(0x7200, 4, at(1, 0)),
        ];
        let (written, unwritten) = classify(&executed, &[], Some(&images));
        assert!(written.is_empty());
        assert_eq!(
            unwritten.iter().map(|row| row.index).collect::<Vec<_>>(),
            [1, 2]
        );
        // In an image, code that ran changed with no recorded write to it is listed: something
        // outside the recording changed the image's bytes after they had run.
        let mut changed = executed.clone();
        changed.push(ran(0x7100, 4, at(4, 0)));
        let (written, unwritten) = classify(&changed, &[], Some(&images));
        assert!(written.is_empty());
        assert_eq!(
            unwritten
                .iter()
                .map(|row| (row.index, row.version, row.image))
                .collect::<Vec<_>>(),
            [(1, 1, None), (2, 1, None), (3, 2, Some(0))]
        );
        // Another module loaded where the first had run is not a change to it; a change to it
        // after its own code ran is — judged by the latest earlier run, not the first.
        let swapped = [
            images[0].clone(),
            Image {
                loaded: at(5, 0),
                base: 0x7000,
                end: 0x8000,
                name: "other.dll".into(),
            },
        ];
        let replaced = vec![
            ran(0x7100, 4, at(3, 0)),
            ran(0x7100, 4, at(6, 0)),
            ran(0x7100, 4, at(7, 0)),
        ];
        let (written, unwritten) = classify(&replaced, &[], Some(&swapped));
        assert!(written.is_empty());
        assert_eq!(
            unwritten
                .iter()
                .map(|row| (row.index, row.version, row.image))
                .collect::<Vec<_>>(),
            [(2, 3, Some(1))]
        );
        // Without the modules nothing is known to be outside one.
        let (_, unknown) = classify(&executed, &[], None);
        assert!(unknown.is_empty());
        // Written code in an image is written code, and says which image.
        let patched = [wrote(0x7100, 4, at(2, 5), 0xa)];
        let (written, _) = classify(&executed, &patched, Some(&images));
        let blocks = blocks(written, &executed, &patched);
        assert_eq!(blocks.len(), 1);
        assert_eq!((blocks[0].start, blocks[0].image), (0x7100, Some(0)));
    }

    #[test]
    fn a_block_is_one_version_in_one_image_less_than_a_page_apart() {
        let images = [Image {
            loaded: at(1, 0),
            base: 0x1_0000,
            end: 0x2_0000,
            name: "a.dll".into(),
        }];
        let executed = vec![
            ran(0x1_f000, 4, at(5, 0)),
            ran(0x1_fff8, 4, at(5, 1)),
            // Contiguous with the image's last instruction, outside it.
            ran(0x2_0000, 4, at(5, 2)),
            // A page past the last.
            ran(0x2_1004, 4, at(5, 3)),
            ran(0x2_1ffc, 4, at(4, 0)),
        ];
        let writes: Vec<TtdMemoryAccess> = executed
            .iter()
            .map(|row| wrote(row.address, 4, at(0, 0), 0xa))
            .collect();
        let (written, _) = classify(&executed, &writes, Some(&images));
        let blocks = blocks(written, &executed, &writes);
        let spans: Vec<(u64, u64, Option<usize>)> = blocks
            .iter()
            .map(|block| (block.start, block.end, block.image))
            .collect();
        assert_eq!(
            spans,
            [
                // Ordered by first run: the last block ran first.
                (0x2_1004, 0x2_2000, None),
                (0x1_f000, 0x1_fffc, Some(0)),
                (0x2_0000, 0x2_0004, None),
            ]
        );
        assert_eq!(blocks[0].entry, 0x2_1ffc, "entered where it first ran");
        assert_eq!(
            blocks[1]
                .writers
                .iter()
                .map(|w| (w.instruction, w.bytes))
                .collect::<Vec<_>>(),
            [(0xa, 8)],
            "two four-byte writes by one instruction: its bytes, not its writes"
        );
    }

    #[test]
    fn writes_are_read_on_the_pages_code_ran_on_merged_across_small_gaps() {
        let executed = vec![
            ran(0x1_0ffe, 4, at(1, 0)),
            ran(0x1_0000 + RUN_GAP + 0x1000, 4, at(1, 1)),
            ran(0x10_0000_0000, 4, at(1, 2)),
        ];
        assert_eq!(
            runs(&executed),
            [
                // An instruction across a page boundary needs both pages; the next page less
                // than RUN_GAP past the run joins it.
                (0x1_0000, 0x1_0000 + RUN_GAP + 0x2000),
                (0x10_0000_0000, 0x10_0000_1000),
            ]
        );
        let apart = vec![ran(0, 4, at(1, 0)), ran(RUN_GAP + PAGE, 4, at(1, 1))];
        assert_eq!(
            runs(&apart),
            [(0, PAGE), (RUN_GAP + PAGE, RUN_GAP + 2 * PAGE)]
        );
    }

    #[test]
    fn a_block_names_at_most_its_busiest_writers_and_counts_the_rest() {
        let executed = vec![ran(0x100, 4, at(9, 0)), ran(0x104, 12, at(9, 1))];
        // Sixteen one-byte writers, the last also writing the second byte again later: what ran
        // there is its byte, so the writer it replaced wrote nothing that ran and is not named.
        let mut writes: Vec<TtdMemoryAccess> = (0..16)
            .map(|i| wrote(0x100 + i, 1, at(1, i), 0x1000 + i))
            .collect();
        writes.push(wrote(0x101, 1, at(2, 0), 0x100f));
        let (written, _) = classify(&executed, &writes, Some(&[]));
        let blocks = blocks(written, &executed, &writes);
        assert_eq!(blocks[0].writers.len(), 15);
        assert!(!blocks[0].writers.iter().any(|w| w.instruction == 0x1001));
        let block = record(&blocks[0], &[], &|address| Some(format!("f{address:x}")));
        assert_eq!(block.writers.len(), MAX_WRITERS);
        assert_eq!(block.writers_total, 15);
        let first = &block.writers[0];
        assert_eq!(
            (
                first.instruction.as_str(),
                first.bytes,
                first.symbol.as_deref()
            ),
            ("0x000000000000100f", 2, Some("f100f")),
            "the writer of most bytes first"
        );
        assert_eq!((first.first.as_str(), first.last.as_str()), ("1:F", "2:0"));
        let mut text = String::new();
        block_lines(&mut text, &block);
        assert!(text.contains("and 7 more writers"), "{text}");
    }
}
