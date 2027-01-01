# Token budget

What this server costs the model driving it, and how that is kept from drifting.

A debugging session shares one context window between the transcript, the reasoning and every
answer this server returns. That makes payload size a correctness-adjacent property: a `modules`
call that spends 13k tokens has not failed, but it has taken the space the investigation needed.
Nothing measured this until [`tests/mcp_smoke.rs`](../tests/mcp_smoke.rs) grew the two tests below,
and the numbers turned out to be larger than anyone had guessed — a careful reading of the source
put the tool surface at 90–130 KB, and the wire was 391 KB. Finding 1 below is where 217 KB of that
went, taking it to 177 KB — figures from that measurement, not from today's surface, which has
gained tools and output schemas since and stood at 221,376 B on 2026-09-10.

## Two costs, and they are not the same

**The tool surface** is paid once per conversation, before anything is debugged. **A result** is
paid on every call. They need separate budgets because they grow for different reasons and are
fixed in different places.

There is a second split inside the first, and it is the one that matters most:

| | On the wire | Reaches the model |
|---|---|---|
| `name`, `description`, `inputSchema` | yes | **yes** |
| `outputSchema`, `annotations` | yes | no |
| `content[].text` | yes | only when there is no `structuredContent` |
| `structuredContent` | yes | **yes, and it wins** |

Both rows in the second half were measured against a real client rather than assumed:

- A tool definition reaching the model carries name, description and input schema only. The
  Anthropic tool spec has no field for an output schema, so the `outputSchema` this server emits is
  a client-side parse, validation and memory cost — never a context cost. It was 286 KB when that
  was measured, and finding 1 is what followed from the measurement: if nothing reads it, the
  documentation inside it is being paid for and never delivered.
- `structuredContent` **replaces** the text block rather than accompanying it. A `session_status`
  call arrives as `{"max_sessions":4,…}` with the human summary dropped; `decode_ioctl`, which
  emits no structured content, arrives as text.

The second point reverses an assumption in [`DECISIONS.md`](../DECISIONS.md) ("A typed result is a
second channel, not a replacement", 2026-08-12, #84). That decision was argued for machine
parseability, against a Python client scraping prose, and it is still right for that reader. What
it did not consider is that a *model* client picks one — so for the 33 tools with an output schema,
the rendering is paid for on the wire and read by nobody, and the half the model does read is the
larger one. `src/structured.rs:1651` already made the other call for `debug_batch`, and states the
reason: carrying both "would make the typed answer the larger of the two channels while adding no
fact this does not already name".

## Why bytes and not tokens

Every figure here is **bytes of minified UTF-8 JSON**. No tokenizer exists in this crate's
dependency tree, and adding one would pull in BPE data to produce a number that varies by model and
would churn the golden on a tokenizer bump rather than on a change to this server. Bytes are
deterministic, diff cleanly, and move with tokens for a fixed content style.

For reporting, **≈4 bytes per token** is the rule of thumb used in this document. It is an
approximation for JSON of this shape, not a measurement.

## The baseline

Recorded in [`tests/golden/tool_budget.json`](../tests/golden/tool_budget.json), which is the
authority — the tables below are a reading of it at the time of writing.

### Tool surface (51 tools)

> Measured before `continue_async`, `wait_for_stop` and `break_in` were added (2026-08-29), which
> took the surface to 54. Every figure in this section is the measurement it was, not a claim about
> today's surface; re-recording `tests/golden/tool_budget.json` on a Windows host is what moves them.

The first column is the baseline this page was written from; the second is today, and the only
thing between them is finding 1 — the prose taken out of every `outputSchema`.

| Component | Baseline | Today | Reaches the model |
|---|---:|---:|---|
| **Whole `tools/list` payload** | **391,172** | **177,568** | partly |
| — the 51 tools themselves | 391,054 | 177,450 | partly |
| — result-level fields (`resultType`, `ttlMs`, `cacheScope`) | 118 | 118 | no |
| `outputSchema` (the 33 tools that have one) | 317,236 | 102,942 | no |
| `inputSchema` (all 51) | 39,667 | 40,207 | yes |
| `description` (all 51) | 24,752 | 24,902 | yes |
| `annotations` | 5,449 | 5,449 | no |
| **Model-visible total** | **67,076** | **67,766** (~17k tokens) | — |
| `initialize` instructions | 1,996 | 1,983 | yes, **all of it** |

**Every figure here is the *whole* surface**, which since `FOLLOWUPS.md` item 41 is the only one a
golden can record: a description carries the sentences pointing at other tools only when the client
is served all of them, so a narrowed surface reads shorter descriptions as well as fewer of them.
That is 108 of the 150 bytes `description` has gained — the price the fifty-one-tool client pays so
that the eleven-tool one stops reading about `modules`.

The two halves moved independently, which is the whole argument for measuring them apart: the wire
fell by 55% and the model-visible column did not move at all except for what the tools themselves
have accumulated since.

Worst single tool, **today** rather than at the baseline above: `debug_batch` at 10,296
model-visible bytes (2026-10-14), because its `inputSchema` pulls the whole `StepAction`/`Check`
vocabulary out of `src/batch.rs`. It is dated because it is the one figure in this section that has
been kept current rather than frozen — it was updated 9,746 → 10,021 on 2026-08-30, which the
finding below refers to as "the figure above", and 10,842 → 10,308 on 2026-10-05, when item 52 took
four "the `X` tool" pointers out of that vocabulary and then the `steps` description's catalogue of
the ops, which each variant documents anyway, and 10,308 → 10,296 on 2026-10-14, when item 126
corrected the `command` step's example of a failure the engine reports as a success — and a reader
reconstructing the 51-tool surface should take the table, not this line.

The payload is measured as the **serialized result**, not as the sum of its tools, and the 118-byte
gap between those two is the reason. Result-level fields live in it, and on `2026-07-28` those are
SEP-2549's `ttlMs`/`cacheScope` — the fields the `rmcp` floor exists for. Asking the same server at
two revisions shows what a sum would miss:

| Revision | payload | sum of tools | result-level |
|---|---:|---:|---|
| `2026-07-28` | 177,460 | 177,342 | `resultType`, `ttlMs`, `cacheScope` |
| `2025-06-18` | 177,404 | 177,342 | none |

The sum is **identical** across the two; only the payload figure can tell them apart. The golden
records both, so the gap stays visible.

**Reaching the top row takes the stateless path**, and that is a change from when these were
measured. Since `rmcp` 3.2.0 an `initialize` naming `2026-07-28` negotiates down to `2025-11-25`, so
a handshake now lands on the *bottom* row's shape whichever revision it offers; the fields come back
only for a client that carries its revision per request. The golden moved by exactly that difference
when the SDK bumped — 216,895 → 216,839, the 56 bytes this table already prices — which is the
measurement working rather than a budget being spent.

### Results, against `docs/samples/052126-34312-01.dmp`

`model` is whichever half the client forwards; `wire` is the whole result, which every client pays.

| Tool | model | wire | text | structured | ratio |
|---|---:|---:|---:|---:|---:|
| `modules` (the whole table, which was the default then) | 53,897 | 74,016 | 19,732 | 53,897 | 2.7x |
| `execute` (`lm`) | 19,420 | 19,788 | 19,420 | — | — |
| `registers` (before finding 7 was fixed; 3,480 / 4,210 / 5.6x now) | 9,804 | 10,534 | 618 | 9,804 | **15.9x** |
| `crash_triage` | 1,855 | 3,133 | 1,159 | 1,855 | 1.6x |
| `open_dump` | 1,347 | 2,277 | 814 | 1,347 | 1.7x |
| `disassemble` | 2,018 | 3,429 | 1,291 | 2,018 | 1.6x |
| `backtrace` | 945 | 1,588 | 532 | 945 | 1.8x |
| `session_status` | 297 | 823 | 420 | 297 | 0.7x |

**`modules` no longer answers with that table**, and the row is kept as the baseline it was: the
default is one page of it (finding 5). The tier re-measures both halves against **this same dump**
and prints them under `--nocapture` — 12,268 B model / 16,871 B wire for the page, against
53,933 B / 74,052 B for all 227 modules — so the row above and the page figure are directly
comparable, and the 36 B between 53,897 and 53,933 is what the rows have accumulated since.

**Three rows are measured somewhere else** — `backtrace`, `disassemble` and `modules` — against
`docs/samples/121524-4703-01.dmp` on the ARM64 bench, because each changed after this baseline was
recorded and that machine opens the sample matching its own architecture. A stack's size is the
crash's rather than the tool's and a disassembly's is the code's, so the first two are not
comparable to the digit with the rows they replace (572 B of `k` text; `disassemble` had no row at
all, having had no budget). What is comparable is the shape: the model now reads records and not a
listing. `modules` moved by ~100 B for one module's `pdb` object, which is the whole of what that
field costs a caller — against the 15,610 B it costs the wire in schema, which is finding 1 above.

`registers` was the shape of the problem in miniature — the model read 9,804 bytes of JSON and never
saw the 618-byte `r` output beside it — though not for the reason written here at the time: see
finding 7, where measuring the payload found most of the weight in rows that should not have been in
a default answer at all, and found this sentence's "says the same thing" to be untrue. `modules` **was** the largest single answer this server gives — roughly
13k tokens, a fifth of a whole tool surface, for one question — which is what finding 5 is, and
what it has since done about it.

## What the baseline exposes

None of these is a bug. They are recorded because they were invisible, and
[`FOLLOWUPS.md`](../FOLLOWUPS.md) item 24 tracks them.

1. **`$defs` are inlined per tool** — **fixed** (2026-08-22), though not by removing the
   duplication, which cannot be done. `schemars` emits each output schema self-contained, so
   `ErrorCategory` (2,089 B) shipped **33 times**, `ModuleInfo` (3,524 B) seven and the
   allocator/pool subtree nine: **222,579 bytes, 69% of all `outputSchema`**, duplicated beyond its
   first copy.

   The lever this finding named — hoisting the shared definitions — is not available. MCP gives
   each tool one `outputSchema` and no document above it, and `#/$defs/…` resolves against the
   schema it appears in, so a client has nowhere to look up a definition another tool declared. The
   multiplier is the protocol's, and it stays.

   What is available is **what gets multiplied**. Measuring the payload found that **68% of every
   `outputSchema` byte was a `description`** — 217,423 B of 320,365 B, and 55% of the whole answer.
   `ErrorCategory` is 2,089 B with its doc comment and **324 B** without. So the schemas now carry
   constraints and nothing else (`src/schema.rs`), and the payload is **394,883 → 177,460 B** with
   the model-visible column unmoved.

   That trade is one-sided because `description` had no reader in this position. No model is given
   an output schema — the measurement at the top of this page. No validator reads one either:
   `description` is an annotation keyword, so every instance that validated before validates now.
   And a human has three better copies — the rustdoc these strings are generated from, the
   structured-results table in `README.md`, and the tool's own model-visible `description`.

   The strip is **structural, not textual**, which is the one place it could have gone wrong
   quietly: a field named `description` renders as `properties: { "description": … }`, and dropping
   every `"description"` key would delete the field rather than its documentation. `src/schema.rs`
   descends only where a JSON Schema keyword says a subschema lives, and has a unit test for
   exactly that case — no structured type has such a field today, and the one that does is the one
   this would have broken.

   **And this finding had a price tag before it was fixed.** Adding `PdbInfo` — one optional
   four-field type, on one field of `ModuleInfo` — grew the wire by **15,610 B**, because
   `ModuleInfo` is embedded in the openers' `TargetSummary`, in `modules`, and in the allocator
   shapes, and `schemars` inlines the new type into every one of them. Model-visible cost:
   **zero**, since no model reads an `outputSchema`. That ratio — 15 KB of wire for 0 B of context
   — was the whole of this finding in a single change, and it is why the ceiling moved
   412,000 → 460,000 rather than the type being argued about. The same type costs roughly a seventh
   of that now, and the ceiling has come back down to 205,000: what changed is not how many times a
   type is copied but how much of it there is to copy.

2. **Whole schemas repeat.** The six openers carried a byte-identical 13,386 B output schema; the
   six step tools a byte-identical 4,433 B one — 89,095 B of the above. This is the same protocol
   fact as finding 1 and has the same answer: there is nowhere to say it once. Those schemas are
   3,838 B and 1,185 B each now.
3. **`session_id` was documented in three different wordings** — **fixed**, and the original figure
   here was wrong in an instructive way. It said 9,514 B across 43 sites; the model-visible total was
   **4,695 B across 32**, because the count had included the copies inside `outputSchema`, which the
   table two sections up says no model reads. Unifying the wording — and documenting the five heap
   tools whose `session_id` had *no* description at all — moved the model-visible surface by
   **−537 B**, not the ~9 KB this bullet implied.

   Most of even that is explained by a second correction, from review. All three original wordings
   described only the staleness guard ("pass it to refuse the call if the target has been replaced"),
   which is the *consequence*. The field is a **router**: omitted, the call goes to the current
   session — the newest still open — and a handle sends it to that one. Unifying on the old phrasing
   would have propagated a description implying omission is safe when several sessions are open,
   which is precisely when it is not. A correct description of two behaviours is not shorter than an
   incomplete description of one, so this half is close to byte-neutral by construction. The
   repetition itself stays deliberate (`src/server.rs`: flattening "renders as a schema composition
   that clients handle unevenly").

   The lesson is the one this whole document exists for: a number that has not been measured in the
   channel it is claimed for is not a finding. The weight is elsewhere — see finding 8.
4. **The instructions overran what the client reads** — **fixed**. 3,147 chars were sent and 2,048
   read, so 1,099 were paid for on every connection and discarded, and what fell off the end was the
   `debug_batch` paragraph: the one instruction there that stops a mutation being left half-applied.
   Rewritten with the batch guidance inside the budget, kept ASCII so the character and byte counts
   cannot diverge, and pinned by an assertion in the protocol tier so it cannot grow back unnoticed.

   **And since then, narrowed per client** (`FOLLOWUPS.md` item 40): it was one constant naming
   twenty-one tools sent to everybody, so a `--tools crash` client reading eleven tools was told
   about all twenty-one and would ask for what it could not call. It is now a base plus a fragment
   per group, assembled for the client's own surface — 1,983 characters for the whole surface,
   1,220 for `session,inspect,crash`, **927 for `crash`**. The number in the table above is the
   whole-surface one, which is the only one a golden can pin; the other two are asserted by two
   credentials on one listener.

   **Whether any of it reaches the model is the client's choice**, which the eval bench settled by
   accident (2026-08-24, `docs/local-model-eval.md`): Claude Code injects a server's instructions
   into its own system prompt, while `tools/local_model_drive.py`'s bare `/api/chat` loop keeps the
   negotiated revision out of the `initialize` result and discards the rest. So the *yes, all of it*
   in the table is a ceiling rather than a measurement of any particular caller — a client that
   never injects the string pays nothing for it, and narrowing it saves that client nothing. Two
   consequences: budget this row as a cost you cannot count on paying, and do not read a
   prompt-token measurement taken on such a client as evidence about instructions.
5. **`modules` had neither a `limit` nor a cap**, alone among the high-volume tools — **fixed**.
   53,875 B here; more on a live kernel. It now takes a `limit` (default 64 rows, maximum 2000)
   that bounds the **whole** listing, the loaded and unloaded halves sharing it through the same
   `split_row_budget` the heap diagnostics use so that neither crowds the other out. Measured on
   the sample this page's table is measured on, so the numbers are comparable: **12,268 B model /
   16,871 B wire for the default page, against 53,933 B / 74,052 B for all 227 modules**. The tool
   surface
   grew 383 B for the argument, paid once a conversation against ~41 KB saved on every call.

   Two things this settled that the finding did not anticipate. The counts have to be **values**,
   not prose — `loaded` was already the inventory, and `matched` / `unloaded_matched` are new, so a
   page can never be read as the whole table. And the halves need one budget with a share reserved
   rather than one budget each: two halves that each take `limit` in full quietly double the
   ceiling, which is the rule `the_row_limit_bounds_the_whole_listing` already stated for the
   diagnostics listing one tool over.
6. **Several tools have no bound at all** — `ttd_calls`, `ttd_memory`, `threads`,
   `execute`, `dx`, `ioctl_trace`, `reachable_from_dispatch` — and `read_memory`
   returns up to ~4 MiB of hex by design (`src/worker.rs:117`). Every cap in this codebase at the
   time this was written (`MAX_ROWS`, `MAX_NODES`, `MAX_READ_BYTES`) is justified in its own comment
   as a **worker out-of-memory guard, not a caller-context guard**. That is not wrong; it means
   nothing here had ever had the caller's context window as its constraint. `DEFAULT_MODULE_ROWS`
   (finding 5) is the first one that does, and it says so where it is defined — the rest of this
   list is still bounded by what the target happens to hold.

   **`ttd_calls` and `ttd_memory` since bounded** (`FOLLOWUPS.md` item 141): each returns at most
   `limit` records — 50 unless asked for more, 1000 at most — with `total` beside them counting
   every record the query found, so a cut listing says what it left out.
7. **A typed answer can be much larger than the rendering it replaces.** `registers` was 15.9x its
   own text — **fixed** (2026-08-22), and the fix was not the one this finding named. The
   scaffolding it blamed is real: `"kind":"int"` and `"subregister":false` were 1,599 B and 2,460 B
   of the 9,804, 41% between them. But measuring the payload rather than reasoning about it found
   something larger. **64 of the 123 rows were the vector bank**: DbgEng exposes `xmm0` twice, as
   128 bits of `bytes` *and* as `xmm0/0` … `xmm0/3`, four 32-bit pseudo-registers that carry no
   subregister flag — so they passed a filter meaning "integer registers, not subregisters" and sat
   in an answer whose own argument documents it as excluding the vector registers.

   Excluding them and skipping the empty flag takes the default from **9,804 B to 3,480 B** and the
   ratio from 15.9x to **5.6x**; the result ceiling moved 13,500 → 5,000 with it. `kind` was left
   alone: it earns its place on the `float`, `non_finite` and `unavailable` rows, and dropping it
   only for `int` would be an absent field meaning a default — the trap `docs/coordinates.md`
   records paying for.

   **And the sentence under the table was wrong**, which is the more useful correction: the text was
   never "the same thing better". `r` prints 17 registers; the structured half carried 123. They
   described different sets, so the ratio was never a like-for-like comparison of one answer in two
   renderings. It is much closer to one now, at 59 rows against 17.

   The ARM64 half is **measured and declined** (`FOLLOWUPS.md` item 35): there the same class of row
   is `w0`–`w30`, the 32-bit views DbgEng also declines to flag, worth ~1.8 KB of a ~6.3 KB answer —
   and reading every field of the engine's register description on both architectures found nothing
   that identifies them, while the obvious second name rule needs a table of exceptions before it
   even covers `w29`.
8. **Five tools are a third of the model-visible surface**, and it is their *input* schemas rather
   than their prose — **answered** (2026-08-22) by serving fewer tools rather than smaller ones.
   `debug_batch` alone is 10,021 B — 12% of everything a model is given before it asks anything — of
   which 7,980 B is the `StepAction`/`Check` vocabulary its schema pulls out of `src/batch.rs`.
   Then `walk_memory` 4,080, `crash_triage` 2,936, `reachable_from_dispatch` 2,628, `server_log`
   2,599: **22,264 B**, against a median tool of 1,029 B (measured 2026-09-07). Two things this
   paragraph got wrong, both worth leaving on the record. The **33%** was never a share of *this*
   surface: it is 21,961 B of the 51-tool, 67,076 B surface the finding was first recorded against
   on 2026-08-18, where today the five are 26.3% of 84,506 B. And the total read **21,989** — right
   when it was written and right when four of the five were re-measured on 2026-08-24, then 275 B
   short from 2026-08-30, when `debug_batch`'s own figure above was updated 9,746 → 10,021 and the
   line adding it up was not. The share at least carried a date saying it moved; the total looked
   like arithmetic and so nobody re-added it.

   This is where the weight is, and it is a different kind of problem from findings 1–4. Those were
   duplication and waste — the same string paid for repeatedly, or a tail nobody reads. This is one
   tool honestly describing a rich argument, and the levers were real design choices: a smaller step
   vocabulary, a `$ref` the client resolves, or a tool surface that does not offer every tool to
   every caller.

   **Finding 1's answer does not transfer here, and that is what settled it.** Prose came out of the
   output schemas because nothing read it. Prose in an *input* schema is the opposite: it is most of
   what tells a model how to drive the tool, and `debug_batch` is the tool where getting that wrong
   leaves a patched byte in a running kernel. Measured across all 54 tools of the day, **70% of the
   model-visible surface is prose** — 28,470 B of tool descriptions and 24,911 B in the 155
   `description` strings nested inside the input schemas — so a strip here buys context by making
   the tools harder to drive correctly. (Re-derived 2026-08-30 by walking a `tools/list`; the
   figures it replaces were 74%, 24,902 and 25,333, and were a percentage of **67,873** — a surface
   total two re-derivations out of date, which is how a share can go stale without its own
   arithmetic ever being wrong. Re-derived again the same day against `modules { "refresh": true }`
   and the two commits before it, which is how quickly it goes stale again.)

   The structural remainder does not pay for the risk either. Dropping `"default": null`, which
   schemars emits 118 times and which tells a model nothing an absent field does not, is 1,770 B —
   2.3%. The other candidates are not free: `$schema` is 3,074 B but is how a client picks a
   validator dialect (and `tool_schemas_declare_one_dialect_and_are_self_contained` pins it), and
   `minimum`/`format` are constraints. **Roughly 1.7 KB of 75,547 is the whole honest total** for
   trimming the schemas (of the 2026-08-30 surface; the numerator is structural and did not move
   when the surface did).

   So the third lever is the one taken: `--tools` (`src/toolset.rs`) advertises a named subset. A
   caller that is reading a crash dump stops paying for twelve TTD tools and twelve allocator ones —
   and, since item 41, for the sentences the tools it keeps used to spend on pointing at them.
   Where the bytes sit, and what each profile costs:

   Both tables read [`tests/golden/tool_budget.json`](../tests/golden/tool_budget.json) as updated
   on **2027-01-01** by the executable reporting `initialize.serverInfo.version` as
   `0.25.0+gc4e8f315-dirty.6a01fa04` — what an exception in a recording was; they move with
   any edit to a description. The `managed` and `securekernel`
   rows are extra groups: the absent spec omits them, while `all` includes them.

   | group | tools | bytes | share |
   |---|---:|---:|---:|
   | `allocator` | 12 | 20,012 | 10.6% |
   | `ioctl` | 11 | 16,088 | 8.5% |
   | `managed` | 3 | 4,160 | 2.2% |
   | `securekernel` | 23 | 35,972 | 19.0% |
   | `exec` | 14 | 23,025 | 12.1% |
   | `session` | 11 | 18,290 | 9.6% |
   | `inspect` | 22 | 40,607 | 21.4% |
   | `batch` | 1 | 10,296 | 5.4% |
   | `crash` | 3 | 7,730 | 4.1% |
   | `ttd` | 12 | 13,382 | 7.1% |

   | `--tools` | tools | model |
   |---|---:|---:|
   | *(absent)* | 86 | 149,430 |
   | `all` | 112 | 189,562 |
   | `session,inspect,exec,crash` | 50 | 88,656 |
   | `session,inspect,crash` | 36 | 65,478 |
   | `crash` | 14 | 24,779 |

   M2's direct `sk_live_break` addition moves the complete surface from 79 tools and 125,448 B to
   **80 tools and 125,938 B**. On the wire it moves 354,262 -> **359,927 B**: 5,242 B for the new
   tool, 211 B in each of the two existing stop-record outputs for the typed `break_request`
   reason, and one array comma. The existing 129,000 B model ceiling still has 3,062 B available;
   the 360,000 B wire ceiling has only 73 B, so another schema-bearing tool needs a surface
   reduction or an explicit ceiling decision.

   M3's bounded `sk_live_write_memory` addition moves the complete surface to **81 tools and
   127,299 B**. The new tool accounts for all 1,361 model-visible bytes. On the wire it adds a
   3,025 B row plus the array comma, reaching **362,953 B**. The model ceiling remains 129,000 B;
   the wire ceiling deliberately moves to 370,000 B, leaving 7,047 B (1.9%).

   M3's one-shot `sk_live_continue_to_software_breakpoints` transition moves the complete surface
   to **82 tools and 128,786 B**. It accounts for the 1,487 model-visible bytes. The vector-3 reason
   also expands three existing stop-record output schemas, taking the wire payload to **366,944 B**.
   Both existing ceilings remain fixed, leaving 214 model-visible bytes and 3,056 wire bytes.

   M4's ordinary-kernel Secure Kernel call trace adds `sk_call_trace` and
   `sk_call_trace_read`, moving the complete surface to **84 tools and 131,413 B**. Their 2,627
   model-visible bytes describe the exact-symbol/image guard, bounded x64 entry convention and
   callback-trace ownership. The wire payload reaches **377,120 B**; its result schema retains
   exact image/RVA provenance, a host-wide monotonic timestamp, raw argument bytes and named read
   failures. The ceilings deliberately move to 135,000 B and 385,000 B, leaving 3,587 B (2.7%)
   and 7,880 B (2.1%) respectively.

   M5's distinct hypervisor-worker transition trace adds `hv_transition_trace` and
   `hv_transition_trace_read`, moving the complete surface to **86 tools and 133,682 B**. Their
   2,269 model-visible bytes describe the exact-build image and instruction guards, the two owned
   software-breakpoint sites and typed saved-state/VMCS coordinates. The wire payload reaches
   **387,637 B**. The model ceiling stays at 135,000 B, leaving 1,318 B (1.0%); the wire ceiling
   deliberately moves to 395,000 B, leaving 7,363 B (1.9%).

   M6.1 drafted `sk_service_trace` and `sk_service_trace_read` before registering either tool. Its
   conservative standalone schema estimate is 2,937 model-visible and 15,124 wire bytes. M6.2's
   registered `tools/list` measurement is **2,441 model-visible bytes** and **15,052 payload
   bytes**: the complete surface is now **88 tools and 136,123 B**, and the payload is **402,689
   B**. The worker-owned arm milestone, engine-free prefix read and trace-id-bound stop now make
   the lifecycle callable. The model ceiling therefore moves once from 135,000 to **138,000 B**,
   leaving 1,877 B (1.4%), and the wire ceiling moves from 395,000 to **410,000 B**, leaving 7,311
   B (1.8%). No description or result field was removed to fit the previous ceilings.

   M7.0 adds optional high-resolution QPC samples to the existing M4, M5 and M6 arm/read envelopes
   and events, plus typed guest-state availability on M5's VMCS coordinates. It adds **0
   model-visible bytes** because no tool description or input changed, and **2,729 payload bytes**
   across the six existing output schemas: the surface remains **88 tools and 136,123 B** to the
   model while the payload moves **402,689 → 405,418 B**. The existing 138,000 and 410,000
   ceilings therefore remain fixed, with 1,877 B (1.4%) and 4,582 B (1.1%) headroom respectively.

   M8's `open_sk_debugger` adds one composite opener over the existing facade contract. It moves
   the complete surface to **89 tools and 139,414 B** and the payload to **413,570 B**. M8.1's
   typed generated KD connection then adds 40 B to each of the nine ordinary opener schemas,
   moving the payload to **413,930 B** without changing model-visible context. The total
   model-visible increase is **3,291 B**: 2,822 B is the opener's own golden row and 469 B is the
   surrounding instruction/cross-reference update. It buys the one-handle session boundary rather
   than another debugger operation: the hidden facade and public DbgEng worker share capacity,
   status and ordered teardown. The later correction to `allow_transition_cr3`'s input description
   adds 146 B to both current totals, bringing the surface to **139,560 B** and the payload to
   **414,076 B**. Deleting `sk_live_continue_to_breakpoints`'s sentence saying the facade did not
   route `g` through it, which M8.0 made untrue, then takes 85 B from both, to **139,475 B** and
   **413,991 B**. Item 125 (2026-11-06) adds 172 B to `interrupt`'s description — the sentence
   saying a run on a TTD replay is put back where it started — and 249 B to each of the eight output
   schemas that carry a stop (`StopReport::replay`, and `RunToReport::replay` on `run_to_address`),
   which no model sees: **139,647 B** and **416,155 B**. rmcp 3.9.0 (#533, 2026-11-09) then
   generates output schemas for what `Serialize` writes rather than what `Deserialize` accepts, so
   an always-written `Option` or `#[serde(default)]` field is listed as `required`: 450 B across
   sixteen tools' output schemas and nothing model-visible, to **139,647 B** and **416,605 B**. The
   model and wire ceilings remain **142,000 B** and **420,000 B**, leaving 2,353 B (1.7%) and
   3,395 B (0.8%) respectively.

   W1's first process-context slice adds `processes` on 2026-11-29: **1,032 B** model-visible and
   **2,870 B** as one complete tool definition. The full surface is therefore **90 tools and
   140,679 B** to the model; the serialized `tools/list` payload is **419,476 B**. The ceilings
   remain fixed, with 1,321 B (0.9%) and 524 B (0.1%) of headroom. The narrow wire margin is
   intentional evidence for the next gate: another schema-bearing tool requires a surface
   reduction or an explicit ceiling decision.

   Full W1 converts the existing `threads` tool to typed rows and adds explicit scoped selectors,
   context identity and restoration evidence to `threads`, `backtrace`, `current_location` and
   `processes`. It adds no tool name. The model-visible surface moves **140,679 -> 143,550 B**;
   the wire payload moves **419,476 -> 429,923 B**. The ceilings deliberately move to **146,000
   B** and **440,000 B**, leaving 2,450 B (1.7%) and 10,077 B (2.3%). The larger wire delta is the
   same process/thread/context contract independently inlined into four output closures, plus 280 B
   for `exception_triage`'s selected/event-thread comparison. Neither is a model-visible cost or an
   opener-family multiplication.

   W2 adds five typed inspection tools and optional source attribution on stacks and disassembly.
   These W2 acceptance and surface measurements came from the executable reporting
   `initialize.serverInfo.version` as `0.24.0+g8ca540a2`.
   The model-visible surface moves **143,550 -> 153,239 B** across **90 -> 95 tools**; the wire
   payload moves **429,923 -> 462,097 B**. The ceilings deliberately move to **158,000 B** and
   **475,000 B**, leaving 4,761 B (3.1%) and 12,903 B (2.7%). Source attribution is independently
   inlined into `current_location`, `backtrace` and `disassemble`, because each address must say
   resolved, unavailable or stopped without depending on another tool's answer.

   W3 adds `hang_triage`, moving the complete surface to **96 tools and 155,755 B**. Its 2,516 B
   model-visible contract buys bounded process/thread/frame inputs and explains that CPU time is
   cumulative rather than sampled. The wire payload moves **462,097 -> 474,003 B**: an 11,905 B
   tool row plus one array comma, of which 9,234 B is the independent process, thread, stack, CPU
   and wait output schema. The existing 158,000 B and 475,000 B ceilings remain fixed, leaving
   2,245 B (1.4%) and 997 B (0.2%).

   W4 adds `virtual_memory`, `search_memory` and `handles`, moving the complete surface to **99
   tools and 163,500 B**. Their model-visible contracts add 7,745 B: bounded region inventory,
   explicit pattern encodings with hole-preserving coverage, and the live-local versus recorded
   handle boundary. The wire payload moves **474,003 -> 494,875 B**; each tool owns its output
   closure, and no existing tool row moves. The ceilings deliberately move to **167,000 B** and
   **505,000 B**, leaving 3,500 B (2.1%) and 10,125 B (2.0%). These W4 measurements came from the
   executable reporting `initialize.serverInfo.version` as `0.24.0+gcf8fa07f`.

   W5 adds `write_memory`, `write_register`, `set_breakpoint_enabled`, `event_filters` and
   `set_event_filter`, moving the complete surface to **104 tools and 171,832 B**. Their 8,332 B
   model-visible contracts buy compare-before-write, explicit before/requested/observed evidence,
   architecture-safe full-register names, confirmed breakpoint state, and separate read-only and
   mutating filter operations. The wire payload moves **494,875 -> 519,428 B**; each result owns
   its verification/readback closure, and no existing output closure grows. The ceilings
   deliberately move to **176,000 B** and **530,000 B**, leaving 4,168 B (2.4%) and 10,572 B
   (2.0%). These W5 measurements came from the `0.24.0+g3e9a3b19` executable.

   W6 adds `create_dump` and extends `attach_process` and `launch`, moving the complete surface to
   **105 tools and 175,742 B**. The new tool accounts for 2,687 model-visible bytes, exact-name
   attach adds 487 B, and direct working-directory, replacement-environment and child-policy
   launch options add 736 B: **3,910 B** in total. The wire payload moves **519,428 -> 527,673
   B**. `attach_process` alone owns the ambiguous-name candidate schema, so unrelated opener rows
   do not inherit it. The existing ceilings remain fixed, leaving 258 B (0.1%) and 2,327 B (0.4%).
   These W6 measurements came from the `0.24.0+g959b8b30` executable.

   W7 adds the opt-in `managed` group: `managed_triage`, `managed_heap` and `managed_object` move
   the complete surface to **108 tools and 179,902 B**. Their 4,160 model-visible bytes split into
   1,684 B, 1,194 B and 1,282 B respectively. The wire payload moves **527,673 -> 545,038 B**:
   the three rows are 7,609 B, 4,580 B and 5,173 B, plus three array commas. Each row owns its
   parsed-provider output closure so runtime/provider provenance and independent section status do
   not leak into unrelated tools. The ceilings deliberately move to **184,000 B** and **556,000
   B**, leaving 4,098 B (2.3%) and 10,962 B (2.0%). These W7 measurements came from the
   pre-lineage `0.24.0+g3cf5991b` executable.

   W8 adds no tool and no model-visible text. Its exact-build KMDF `runtime` and `callbacks`
   result extend only `driver_surface`'s output schema, **11,952 -> 14,490 B**. The complete wire
   payload moves **545,038 -> 547,576 B**, while the model-visible surface remains **108 tools and
   179,902 B**. The existing 184,000 B and 556,000 B ceilings remain fixed, leaving 4,098 B (2.3%)
   and 8,424 B (1.5%). The native Windows golden records the full output-schema total as 352,278 B
   and the sum of serialized tool definitions as 547,457 B; the payload figure includes the
   `tools/list` result's surrounding fields. No recognition-only framework tool inherits the
   larger closure.

   Stack-lineage M3 adds the 90th tool and its frozen policy, unwind, call-site and shadow-stack
   result contract. Its golden row is **824 model-visible bytes** and **8,524 wire bytes** (7,595
   B is output schema), moving the complete surface to **140,471 B** and the payload to **424,680
   B**. The model ceiling stays at **142,000 B**; the wire ceiling moves deliberately to **425,000
   B**, leaving 1,529 B (1.1%) and 320 B (0.08%) respectively. The tool already uses
   `constraints_of`; this is one new output closure rather than an existing shared type expanding.

   M4 adds current/named-thread origin evidence and guarded OS-TID selection. The start address,
   symbol, function range and matching-frame indices add 301 B of output schema; the optional
   selector and the description of its state-neutral contract bring the `stack_lineage` row to
   **1,147 model-visible bytes** and **9,148 wire bytes** (7,896 B of output schema). The complete
   totals are **140,794 B** model-visible and **425,304 B** on the wire. The wire ceiling moves
   deliberately to **427,000 B**, leaving 1,696 B (0.40%); the model ceiling leaves 1,206 B
   (0.86%).

   M5's dump profile adds the explicit `current`/`stored_exception` selector and documents its
   state-neutral typed event guard. The `stack_lineage` row becomes **1,773 model-visible bytes**
   and **9,774 wire bytes**; its output schema is unchanged. Complete totals are **141,420 B**
   model-visible and **425,930 B** on the wire, leaving 580 B (0.41%) under the model ceiling and
   1,070 B (0.25%) under the wire ceiling.

   Rebasing the final lineage surface onto W8 leaves the model arithmetic unchanged: one
   1,773 B definition moves W8's **108 tools and 179,902 B** to **109 tools and 181,675 B**. The
   current schema generator makes the lineage row **10,425 wire bytes**, of which 8,547 B is its
   output schema; with its array comma, the complete payload moves **547,576 -> 558,002 B**. The
   model ceiling stays **184,000 B**. The wire ceiling deliberately moves **556,000 -> 570,000
   B**, leaving 11,998 B (2.1%); the golden records 360,825 B of output schemas and 557,882 B in
   the serialized tool rows.

   Typed TTD analysis (items 141, 142 and 145) adds `ttd_console` and `ttd_origin` and gives
   the three TTD listings a `limit`, a count and an output schema. The surface moves **109 tools
   and 181,675 B -> 111 tools and 185,304 B**: `ttd_origin` is 1,699 B, `ttd_console` 1,137 B,
   and the other 793 B are the listings' new arguments. The model ceiling deliberately moves
   **184,000 -> 189,000 B**, leaving 3,696 B (2.0%). On the wire the five rows move the payload
   **558,002 -> 574,563 B**, 12,421 B of it output schema; the wire ceiling moves **570,000 ->
   586,000 B**, leaving 11,437 B (2.0%). The server's instructions name both new tools in their
   TTD sentence and come to **2,044 B** of the 2,048 a client reads.

   Decoded call arguments (item 143) add no tool: `ttd_calls` gains a `decode` argument and a
   sentence saying which calls it decodes, **225 B** of description and **162 B** of input schema,
   so the surface moves **185,304 -> 185,691 B**. Neither ceiling moves — 3,309 B (1.8%) are left
   under the model ceiling — and on the wire the row's decoded fields add 957 B of output schema
   to those 387 B, moving the payload **574,563 -> 575,907 B** (1,344 B) and leaving 10,093 B
   (1.7%). These figures are `tests/golden/tool_budget.json` as re-recorded on **2026-12-14** by
   the executable reporting `initialize.serverInfo.version` as `0.25.0+g48d38d5a-dirty.ea6438e8`
   — item 143's second review round before it was committed.

   Splitting a list of functions on `ttd_calls` costs **111 B** of `function`'s description,
   saying a comma-separated list is listed together and that a name matching no symbol fails the
   whole query: the surface moves **185,691 -> 185,802 B** and the payload
   **575,907 -> 576,018 B**, leaving 3,198 B and 9,982 B (1.7% each). These are
   `tests/golden/tool_budget.json` as re-recorded on **2026-12-14** by the executable reporting
   `initialize.serverInfo.version` as `0.25.0+g8ce882e5-dirty.7a3ba0c1`.

   Listing the masks `ttd_memory` takes costs **29 B** of `mode`'s description, where it had said
   any combination of four letters: the surface moves **185,802 -> 185,831 B** and the payload
   **576,055 -> 576,084 B**, leaving 3,169 B and 9,916 B (1.7% each). These are
   `tests/golden/tool_budget.json` as re-recorded on **2026-12-15** by the executable reporting
   `initialize.serverInfo.version` as `0.25.0+geb44f4fc-dirty.6bfa8e2f`.

   A trace's handles and memory map (item 144) add no tool either: `handles` and `virtual_memory`
   gain **392 B** and **374 B** of description saying what they answer on a trace and what they
   cannot see there, so the surface moves **185,831 -> 186,597 B** with 2,403 B (1.3%) left under
   the model ceiling. On the wire the rows' new fields — the calls each row names, and the
   `recorded` block — add 2,593 B of output schema to those 766 B, moving the payload
   **576,084 -> 579,443 B** and leaving 6,557 B (1.1%). These are `tests/golden/tool_budget.json`
   as re-recorded on **2026-12-15** by the executable reporting `initialize.serverInfo.version` as
   `0.25.0+g4437239e-dirty.1f9e9164` — item 144's branch after its first review round.

   Code a recorded program wrote and then ran (item 146) adds `ttd_written_code`, **1,723 B**: 786
   of description — 131 of them the note pointing at `goto_position` and `virtual_memory`, served
   where both are — and 880 of input schema. The surface moves **111 tools and 186,597 B -> 112
   tools and 188,320 B**, leaving 680 B (0.4%) under the model ceiling, so the next tool needs a
   raise. The server's instructions do not name it: their TTD sentence would have taken them from
   2,044 B to 2,063, past the 2,048 a client reads. On the wire the row is 4,877 B, 2,984 of it
   output schema, moving the payload **579,443 -> 584,321 B** and leaving 1,679 B (0.3%). These
   are `tests/golden/tool_budget.json` as re-recorded on **2026-12-15** by the executable reporting
   `initialize.serverInfo.version` as `0.25.0+g00f1e8fd-dirty.b1cfed65`.

   Saying that a chunk which reads as allocated may already be freed (item 97) costs **205 B**: 96 in
   `pool_find_tag`, which had said it never reports freed memory, and 109 in `pool_chunk`. The
   surface moves **188,320 -> 188,525 B**, leaving 475 B (0.3%) under the model ceiling, and the
   payload **584,321 -> 584,526 B**, leaving 1,474 B (0.3%). These are
   `tests/golden/tool_budget.json` as re-recorded on **2026-12-29** by the executable reporting
   `initialize.serverInfo.version` as `0.25.0+g286ee724-dirty.d134d6bd`.

   What x64 and x86 showed of `ttd_origin` (item 142) costs **2 B**: its description now has a branch
   end at bytes the kernel or another process wrote, and its `register` takes a vector one on any
   architecture. The surface moves **188,525 -> 188,527 B**, leaving 473 B (0.3%) under the model
   ceiling, and with one more value of `how` in the output schema the payload moves
   **584,526 -> 584,573 B**, leaving 1,427 B (0.2%). These are `tests/golden/tool_budget.json` as
   re-recorded on **2026-12-30** by the executable reporting `initialize.serverInfo.version` as
   `0.25.0+g24b06a56-dirty.3318e7d6`.

   Saying where the other symbols of a breakpoint's name are (item 149) costs **109 B**, all of it in
   the description of `set_breakpoint`. The surface moves **188,527 -> 188,636 B**, leaving 364 B (0.2%)
   under the model ceiling. The output schemas of `set_breakpoint` and `ioctl_trace` grow by 245 B each,
   so the payload moves **584,573 -> 585,172 B**, leaving 828 B (0.1%). These are
   `tests/golden/tool_budget.json` as re-recorded on **2026-12-31** by the executable reporting
   `initialize.serverInfo.version` as `0.25.0+ge3317293`.

   Saying which arguments `ttd_calls` does not give, and what a call with no `end` is (item 154), costs
   **198 B** of its description. The surface moves **188,636 -> 188,834 B**, leaving 166 B (0.1%) under
   the model ceiling. Its output schema grows by 47 B, so the payload moves **585,172 -> 585,417 B**,
   leaving 583 B (0.1%). These are `tests/golden/tool_budget.json` as re-recorded on **2026-12-31** by
   the executable reporting `initialize.serverInfo.version` as `0.25.0+g8a049fcf`.

   Saying where the other symbols of a name are in `run_to_address`, `disassemble` and `evaluate`, and
   that `symbols` lists them all (item 157), costs **258 B** of description: 72, 67, 68 and 51 B. The
   surface moves **188,834 -> 189,092 B**, 92 B past the model ceiling, which goes up
   **189,000 -> 190,000 B** and leaves 908 B (0.5%). The output schemas of the first three grow by 245 B
   each, so the payload moves **585,417 -> 586,410 B**, and its ceiling goes up **586,000 -> 589,000 B**,
   leaving 2,590 B (0.4%). Each raise is smaller than an average tool, which is 1,688 B to the model and
   5,235 B on the wire, so a new tool still needs a raise of its own. These are
   `tests/golden/tool_budget.json` as re-recorded on **2027-01-01** by the executable reporting
   `initialize.serverInfo.version` as `0.25.0+g36f0e4eb-dirty.16944543`.

   Saying what `exception_triage` describes in a TTD trace, and what `ttd_events` gives of an exception
   (item 166), costs **470 B** of description: 257 and 213 B. The surface moves **189,092 -> 189,562 B**,
   leaving 438 B (0.2%) under the model ceiling. Their output schemas grow by 359 and 290 B, so the
   payload moves **586,410 -> 587,529 B**, leaving 1,471 B (0.2%). These are
   `tests/golden/tool_budget.json` as re-recorded on **2027-01-01** by the executable reporting
   `initialize.serverInfo.version` as `0.25.0+gc4e8f315-dirty.6a01fa04`.

   **The two tables do not reconcile, and that is the point of item 41.** The first is each group's
   share of the whole surface; the second is what a spec actually serves, which is less — `crash`
   is 24,779 rather than the 26,020 its two rows sum to, because the cross-references leave with
   the tools they name — 1,241 B of them, pointing at `modules`, `debug_batch`, `backtrace`,
   `continue_async`, `break_in`, `ttd_events` and `goto_position`.

   `session` is in every surface because every other tool routes by a `session_id` this server is
   the only issuer of — 18,290 B is the floor, and `crash` is fourteen tools rather than three. The
   flag is a **run's** choice, and on a listener it is the *default*: a named client may be
   configured with a spec of its own (`WINDBG_MCP_TOOLS_<NAME>`), so the figures above are per
   client rather than per server — which is what lets a local model and a hosted client share one
   listener. Item 36.

One interaction worth flagging before acting on any of it: `FOLLOWUPS.md` item 11 proposes *adding*
`structuredContent` to `ttd_calls`, `ttd_memory` and `driver_object` — three of the highest-volume
text-only tools. Under the rule measured above that replaces their text rather than supplementing
it, which may well be an improvement, but it is a size decision and should be taken as one.

It was taken for the first two in item 141, as one: a structured client now reads records in place
of the `dx` text, and each listing is cut at its `limit` rather than at whatever the trace held.
`driver_object` is still text.

## Running it

The surface budget needs no debugger and rides the ordinary test run:

```pwsh
cargo test --test mcp_smoke -- --nocapture tool_surface_stays_within_its_token_budget
```

Two more ride it, both needing no debugger. `every_tool_belongs_to_exactly_one_group` joins
`src/toolset.rs`'s table to the live `tools/list`, because a tool added to `src/server.rs` and not
put in a group would vanish from the default and every named-group surface without a word — only
explicit `all` would still carry it. And
`a_narrowed_tool_surface_serves_only_what_it_was_asked_for` starts a server with `--tools crash` and
checks the three things that makes true: fourteen tools, a refusal by name for a tool that exists
and is not served, and a figure under half the whole surface (currently 24,779 B).

Beside them, `output_schemas_carry_constraints_not_prose` is the
assertion that finding 1 stays fixed. It reads `tools/list` off the wire, so it catches the way that
change comes undone — one tool declaring its schema with rmcp's `schema_for_output` instead of
`schema::constraints_of` — which is an import line nothing else would report.

The result budget needs the debugger tier:

```pwsh
$env:WINDBG_MCP_SMOKE_DUMP = "1"
cargo test --test mcp_smoke -- --nocapture tool_results_stay_within_their_budget
```

**`--nocapture` is not optional if you want to read the numbers.** libtest captures a passing
test's output and prints it only on failure, so without the flag both tests pass in silence — which
is the opposite of the point. It is in both commands above for that reason, and it is why the
debugger tier's CI job passes it (`ci.yml`) while the `build` job, which runs the whole suite, does
not: the surface figures are not in CI's log, they are in `tests/golden/tool_budget.json`.

Which is the more useful record anyway. The printed line tells you where you are; the golden tells
you what changed, and it is the one a reviewer sees.

## Changing the numbers

Two mechanisms guard the surface, because they fail on different things.

The **golden** shows where the bytes are. Any change to any tool's size lands as a readable diff,
so the price of a reworded description is visible in review. Re-record it — along with the shape
golden beside it — with:

```pwsh
$env:UPDATE_GOLDEN = "1"; cargo test --test mcp_smoke
```

Then read the diff before committing it. It is compared **as values, matched by tool name**, not as
lines, so it reports what actually moved:

```text
  + server_log is new: 2599 B to the model, 8858 B on the wire
  ~ modules: modelVisible 2112 -> 4200 (+2088), description 681 -> 2769 (+2088)

totals:
  modelVisible 66078 -> 68166 (+2088)
```

A line diff was tried first and is wrong for this file. Each tool is seven lines, so adding or
removing one shifts every line below it, and a positional differ blames the first tool whose *line
numbers* moved rather than the one that changed — dropping one tool from a 51-tool report made the
failure open with `crash_triage`, which had not changed at all, then truncate before reaching
anything that had. Keying the JSON by name would not have helped: the rows would still be lines,
and an insertion would still shift them.

The **ceilings** (`MODEL_VISIBLE_CEILING`, `WIRE_CEILING`, `WORST_TOOL_CEILING` in
`tests/mcp_smoke.rs`) stop what the golden cannot: a golden re-recorded on every diff is a rubber
stamp, and thirty accepted 2% growths are a doubling nobody voted for. Raising one is a normal thing
to do — a new tool has to fit somewhere — but do it in its own commit, with the reason, and update
the tables here. **Lowering one is the same act**, and `WIRE_CEILING` has been both: 412,000 →
460,000 for `PdbInfo`, then → 205,000 when finding 1 landed, and 225,000 today. A ceiling left where
a fix found it is a ceiling that would have absorbed the next regression in silence.

**How much room is left is a measurement, not a policy**, and it is not the "~15% over" this
paragraph used to claim for all three. Measured 2026-09-10, after `reachable_from_dispatch` grew an
`outputSchema`, a scoped-start location and a per-segment completeness flag: the wire is 221,376 B against 225,000 (**1.7%**), the
model-visible surface 84,506 against 88,000 (4.1%), and the worst single tool 10,021 against 11,200
(11.8%). Those are the figures the test **prints**, not ones derived from the golden: its "wire" is
the golden's `payload`, and reading the neighbouring `wire` key instead is how the first draft of
this paragraph came to be 162 bytes wrong. The wire is the one
to watch, and it is deliberately not being raised ahead of the tools that will need it — a ceiling
raised for work not yet done is the silence this whole section is against. The next tool to add an
output schema raises it, with its own arithmetic.

Result budgets are **not** goldened. Their sizes move with what the runner can resolve: a symbol
server that answers turns `deferred` into paths and grows `lm` a column, and the debugger tier runs
on two architectures. Per-tool ceilings with ~35–45% headroom catch a tool that starts returning an
order of magnitude more, without pinning a number the environment owns. `crash_triage` and
`backtrace` are looser still, deliberately: both change *shape* when symbols resolve rather than
merely growing — `!analyze -v` prints a different report, and a stack whose frames resolve carries a
`symbol` on every one where an offline walk carries none — and a ceiling tight enough to be
interesting offline would make the tier flaky about its environment instead of watchful about the
code.

One rule is asserted rather than a number: a tool's `structuredContent` may not exceed its own text
rendering by more than 20x. A typed answer is meant to be the facts behind a rendering, so a large
multiple means it is carrying scaffolding instead. `registers` was at 15.9x — the case the rule was
written around — and is 5.6x since finding 7 was fixed; the rule is there to catch the next one. Being a ratio, it is only safe to read
alongside the byte ceilings below — the `wire` one, and the model one now that a rendering is
charged against it too: on its own, a rendering that grows satisfies it *more*.

### Why each call has two ceilings

`model` alone would leave the other channel unwatched. It is `structuredContent` when a tool has
one, and that is a *forwarding policy* rather than protocol — MCP does not require a client to drop
the text block, and this server is advertised for several — so budgeting only the forwarded half
means that for the 31 typed tools the rendering could grow with nothing to notice.

And it would have looked like an improvement. Text is the **denominator** of the ratio rule above,
so a rendering that doubles *lowers* the ratio while `model` does not move at all: the one
assertion that mentioned text was the one that would have waved it through. Measured, not argued —
adding a line of prose per module to `modules` took its text from 19,732 B to 30,385 B, and the
ratio *fell* from 2.7x to 1.8x while `model` stayed at 53,875 B.

So each call also has a **`wire`** ceiling: the whole result as it crosses the pipe, which no
client's policy affects. It is measured rather than derived from `text + structured`, because the
result object also carries content-block scaffolding and JSON escaping — a rendered table's
newlines cost two bytes there and one in `text`.

### And why the model ceiling is charged per channel

`wire` closes the hole; it does not say which half opened it. A result that grows fails one
assertion whether the rendering doubled or the typed answer did, and the two want opposite fixes.

The per-channel rule ([#150](https://github.com/glslang/windbg-mcp/issues/150)) is that a tool's
**model ceiling applies to every channel its result carries**, not only to the half this client
forwards. A typed tool is asserted twice — once on `text`, once on `structuredContent` — and a
text-only one once, and the failure names the channel.

That is also the decision the second half of #150 was waiting on, and the wait had the wrong
shape. It was framed as needing measurements from a second client, to settle which forwarding
policies this server intends to be good under. But a second client would say what one more
implementation happens to do, which is a sample and not a rule — and reasoning from what a client
does to what the server budgets is the same inference that left the rendering unwatched in the
first place. What a server can budget is what it *emits*, and it emits both channels.

**And the text-forwarding client is not hypothetical: it is in this repo's own compatibility
matrix.** `structuredContent` arrived with the `2025-06-18` revision, and this server serves
`2025-03-26` and `2024-11-05` as well — both promised in
[`docs/architecture.md`](./architecture.md), both asserted in the protocol tier
(`SUPPORTED_REVISIONS`). The channel is not gated on the negotiated revision (`structured_result` is one function and
does not ask), so a client on either of those is sent a field its revision does not define, must
ignore it, and reads the rendering. For those two the rendering is not the half a client *happens*
to forward; it is the only half it can read. So the answer is every policy, and settling it needed
a look at the revision list rather than a second client.

The table under `--nocapture` carries a **`worst`** column beside `ceiling` for the same reason:
`model` is what this client is charged and `worst` is what the most expensive one would be. They
differ only where a rendering is the bigger half.

Which today is one row: `session_status`, the only *typed* tool here whose rendering is larger
than its typed answer — 423 B against 301 B, the 0.7x in the table above. On every other typed row
`worst` is the typed half, and on a text-only one like `execute` there is only the one channel, so
everywhere else the new assertion restates the one that was already there and the column reads the
same as `model`.

What it does **not** say is which ceiling a growing rendering trips first. That depends on the room
each row has left in each, and the two orders interleave. Growing text alone, measured on the run
that landed this:

| tool | its model ceiling, relative to `wire` |
|---|---|
| `crash_triage` | reached 1,034 B **before** |
| `session_status` | reached 192 B **before** |
| `backtrace` | reached 56 B after |
| `disassemble` | reached 138 B after |
| `open_dump` | reached 315 B after |
| `registers` | reached 2,592 B after |
| `modules` | reached 4,442 B after |

So the rule is a floor under a channel, not a prediction about which assertion speaks first — and
`backtrace`'s 56 B is close enough to a tie that the order there is not worth relying on either.

Those margins are stable rather than noisy, which is worth knowing before anyone re-derives them.
`target_tier()` hands every row the **x64** sample whatever the host is, so this table is the same
dump on both CI runners — and both printed it byte for byte identically, ARM64 included. That is
not true of the baseline table further up, three of whose rows were re-measured on the ARM64 bench
against the ARM64 dump; the two tables are read differently for that reason.

## Refusing an unknown argument (2026-10-02)

Item 107's class fix is the first change here whose whole cost is a **keyword**. The model-visible
surface goes 103,321 -> **105,276 B** across the same 67 tools, and the payload 290,241 ->
**292,196**: the same +1,955 on both, because `,"additionalProperties":false` is 29 B wherever it
appears and nothing else moved.

Where the copies are: 64 of the 67 tools gain one at the root of their input schema (the three that
already denied unknown fields — `set_breakpoint`, `clear_breakpoints`, `debug_batch` — did not, and
the last two moved **0 B**); two gain a second for a nested request type, `walk_memory`'s `FieldArg`
and `set_breakpoint`'s `WatchRequest`, which is the only reason `set_breakpoint` moves; and
`attach_kernel_local` costs **70** rather than 29, because it was declared with no parameters at all
and so had no schema of its own — 33 B -> 103 B is the keyword plus the 57 B `2020-12` declaration an
empty args struct brings, less 16 B of the empty `properties` rmcp served for it. 64 x 29 + 58 + 41
= 1,955, which is arithmetic rather than a reading.

The model ceiling moves **105,000 -> 108,000 B**, leaving 2,724 B (2.6%). The wire ceiling is
unchanged at 295,000 with 2,804 B left, and the per-tool ceiling is unchanged: `debug_batch` is
still the worst single tool at 10,842 B and did not grow, because `BatchStep` flattens its action —
serde makes `deny_unknown_fields` and `flatten` mutually exclusive — so the step vocabulary keeps
the hand-rolled leftover check `src/batch.rs` already had.

**No `outputSchema` moved**, which is the question this file exists to ask of any schema change:
the keyword is on the input half only, so there is no shared type inlined into thirty-three `$defs`
closures here. The per-tool golden records it tool by tool.

## Experimental attach input (2026-09-19)

The experimental attach option added on 2026-09-19 costs 329 model-visible bytes, including its
text-dependency and lab-only cautions. The measured surface is 92,321 B model-visible and
252,226 B on the wire. The model ceiling moves from 92,000 to 93,000 B; the wire and per-tool
ceilings are unchanged. This is one optional input field, not a new tool.

## Unresolved kernel recovery (2026-09-20)

Measured after the preservation changes: 92,665 B model-visible, 254,925 B serialized payload,
and 2,003 B of instructions. The model/per-tool ceilings remain unchanged. The wire ceiling rises
from 254,000 to 256,000 B for the new recovery error variant repeated in each tool's existing
output closure, unresolved-state schema, and explicit handoff input/result. These schemas still
use `constraints_of`; no output descriptions were added. The reviewed per-tool golden records
the cost, including 47 B per affected error-schema closure.

## Breakpoint inventory (2026-09-20)

`breakpoints` and `clear_breakpoints` take the surface from 61 tools and 92,665 B model-visible to
63 and **94,879 B**, a difference of 2,214: 857 B for the listing, 1,186 for the removal, and 171
on `set_breakpoint`, which was not touched and grew by a `TOOL_NOTES` cross-reference to both of
them. The model ceiling moves from 93,000 to 96,500 B -- 3,500 rather than the 2,214 spent, because
the headroom left at the previous raise was 335 B and a ceiling with no room in it fails the next
reworded description rather than the next tool. A review round then spent 106 B of that headroom on
`clear_breakpoints`' description, which had to stop saying that a failed removal leaves a
breakpoint armed -- so the ceiling absorbed a correction rather than a tool, which is the case it
was sized for.

The payload goes from 255,243 to **262,917 B** (`breakpoints` 3,399 B of wire, `clear_breakpoints`
4,102, `set_breakpoint` +171, and two bytes of the array's own commas), moving the wire ceiling from
256,000 to 268,000 B. Of that, 5,164 B is `outputSchema`: `BreakpointInfo` is inlined in three
closures rather than one, which is a copy each and not a product. Both schemas use
`constraints_of`, so no output descriptions were added, and the per-tool golden records the cost --
diffed by tool **name**, since a positional diff of a surface that just grew by two entries blames
whichever tools sit where they were inserted.

Both tools are in the `exec` group, which goes from 8 tools and 12,662 B to 10 and 14,876 -- 15.7%
of the surface, up from 13.7%. A client served `session,exec` is what they exist for: `execute` is
in `inspect`, so that surface could arm a breakpoint and had no typed way to list or remove one.

## Binary Ninja bridge surface (2026-09-05)

After rebasing onto `2f9cce0`, the Windows ARM64 protocol run measures the 57-tool
surface at **84,506 B model-visible** and **216,895 B serialized payload**. Upstream's
56 tools cost 80,877 B and 209,557 B respectively. Only these four definitions change:

| Tool | Added model-visible bytes | Added per-tool wire bytes |
|---|---:|---:|
| `current_location` (new) | 460 | 2,843 |
| `read_memory` | 1,066 | 2,391 |
| `run_to_address` | 1,053 | 1,053 |
| `set_breakpoint` | 1,050 | 1,050 |

The model-visible increase is 3,629 B. Per-tool wire growth is 7,337 B; the new array
separator brings payload growth to 7,338 B. The model-visible ceiling moves from
83,000 to 88,000 B and the payload ceiling from 215,000 to 225,000 B, covering the
coordinate input alternatives and two structured outputs with modest headroom.
Output schemas still use `constraints_of`; coordinate PDB input contains only GUID,
age, and the unmatched flag, so it does not repeat the descriptive module-list PDB
schema in model context.

Both surface goldens record the actual definitions. Result costs are separate:
`current_location` has a 900 B model-channel / 1,200 B wire ceiling in the debugger-tier
budget table, and the bridge smoke asserts a 32-byte structured memory read stays below
400 B. The one-MiB memory allocation cap is unchanged; structured memory adds two hex
characters per actual byte read.
