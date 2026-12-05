//! Engine-free evidence rules for stack lineage.
//!
//! The debugger-facing collector is intentionally absent from this module. Inputs are captured
//! ordinary and shadow return sequences plus explicit coverage facts; outputs cannot turn a read
//! gap, truncation, or ambiguous alignment into a passing signal.

use iced_x86::{Decoder, DecoderOptions, FlowControl, OpKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::structured::FrameInfo;

/// The result of one independent lineage signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SignalStatus {
    Pass,
    Anomaly,
    Unavailable,
    NotApplicable,
    Error,
}

/// What the complete set of signals permits the caller to say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Assessment {
    Anomalous,
    NoAnomalyObserved,
    Inconclusive,
}

/// Signals named independently so a support profile can say which ones it requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SignalKind {
    CetPolicy,
    Shadow,
    Unwind,
    CallSites,
    Origin,
}

/// V1's required evidence. Origin is best-effort and therefore deliberately absent.
pub const LIVE_X64_THREAD_REQUIRED: &[SignalKind] = &[
    SignalKind::CetPolicy,
    SignalKind::Shadow,
    SignalKind::Unwind,
    SignalKind::CallSites,
];

/// The facts describing how much of a signal was actually checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Coverage {
    pub walked: u32,
    pub eligible: u32,
    pub compared: u32,
    pub matched: u32,
    pub mismatched: u32,
    pub unresolved: u32,
    pub read_gaps: u32,
    pub truncated: bool,
}

/// One signal and the evidence that led to its status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Signal<T> {
    pub status: SignalStatus,
    pub reason: String,
    pub evidence: T,
}

/// One eligible return from the ordinary DbgEng stack walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrdinaryReturn {
    pub frame_index: u32,
    pub address: u64,
}

/// One readable return from the active shadow stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShadowReturn {
    pub shadow_index: u32,
    pub address: u64,
}

/// Plain observations consumed by the shadow analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowInput {
    pub walked: u32,
    pub ssp: Option<u64>,
    pub ordinary: Vec<OrdinaryReturn>,
    pub shadow: Vec<ShadowReturn>,
    /// True only when collection proved that the readable/classified interval covers every
    /// eligible ordinary return. A gap after the terminal eligible entry does not clear it.
    pub relevant_interval_complete: bool,
    pub read_gaps: Vec<ShadowReadFailure>,
    pub ordinary_truncated: bool,
    pub shadow_truncated: bool,
}

/// One shadow slot whose value could not be collected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowReadFailure {
    pub shadow_index: u32,
    pub address: u64,
    pub reason: String,
}

/// Acquisition outcome before the captured sequences reach the alignment rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShadowObservation {
    Captured(ShadowInput),
    CetDisabled,
    SspUnavailable { reason: String },
    MalformedSsp { value: Option<u64>, reason: String },
}

/// Whether exact equality admitted one ordered mapping or several.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Alignment {
    Unambiguous,
    Ambiguous,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ShadowMatch {
    pub frame_index: u32,
    pub shadow_index: u32,
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnmatchedOrdinary {
    pub frame_index: u32,
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnmatchedShadow {
    pub shadow_index: u32,
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ShadowReadGap {
    pub shadow_index: u32,
    pub address: String,
    pub reason: String,
}

/// Reproducible result of aligning the two ordered return sequences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ShadowEvidence {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssp: Option<String>,
    pub alignment: Alignment,
    pub coverage: Coverage,
    pub matches: Vec<ShadowMatch>,
    pub ordinary_only: Vec<UnmatchedOrdinary>,
    pub shadow_only: Vec<UnmatchedShadow>,
    pub read_gaps: Vec<ShadowReadGap>,
}

/// Which register context the result describes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContextSource {
    #[default]
    Current,
    StoredException,
}

/// Both thread namespaces are explicit; neither may be inferred from the other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ThreadIdentity {
    pub system_id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine_id: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CetPolicyEvidence {
    pub raw_flags: Option<u32>,
    pub user_shadow_stack_enabled: Option<bool>,
    pub audit_enabled: Option<bool>,
    pub strict_mode: Option<bool>,
}

/// Plain process-mitigation observation used to classify CET applicability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CetPolicyObservation {
    Observed {
        raw_flags: u32,
        user_shadow_stack_enabled: bool,
        audit_enabled: bool,
        strict_mode: bool,
    },
    Unavailable {
        reason: String,
    },
    Failed {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnwindEvidence {
    pub coverage: Coverage,
}

/// Typed result of asking for the unwind entry covering one instruction address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnwindLookup {
    Region { begin: u64, end: u64 },
    NoEntry,
    Unsupported,
    Failed { reason: String },
}

/// Plain input for one frame's unwind qualification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwindInput {
    pub frame_index: u32,
    pub instruction_address: u64,
    pub lookup: UnwindLookup,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzedUnwind {
    pub frame_index: u32,
    pub evidence: FrameUnwindEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwindAnalysis {
    pub signal: Signal<UnwindEvidence>,
    pub frames: Vec<AnalyzedUnwind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CallSiteEvidence {
    pub coverage: Coverage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OriginEvidence {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub displacement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_start: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_end: Option<String>,
    pub matching_frame_indices: Vec<u32>,
}

/// Typed result of resolving the thread start address to a function range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginFunction {
    Region(FunctionRange),
    NoEntry,
    Unsupported,
    Failed { reason: String },
}

/// Plain facts used to compare a thread's start function with its current stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginInput {
    pub start_address: u64,
    pub symbol: Option<(String, u64)>,
    pub function: OriginFunction,
    pub frames: Vec<(u32, u64)>,
}

/// Acquisition outcome before origin evidence reaches the engine-free rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginObservation {
    Observed(OriginInput),
    Unavailable { reason: String },
    Failed { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FrameUnwindEvidence {
    pub status: SignalStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_start: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_end: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CallSiteKind {
    Direct,
    Indirect,
    Unresolved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FrameCallSiteEvidence {
    pub status: SignalStatus,
    pub kind: CallSiteKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instruction_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub reason: String,
}

/// Half-open code range measured for the next inner frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FunctionRange {
    pub start: u64,
    pub end: u64,
}

/// Plain bytes and metadata needed to classify one return address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSiteInput {
    pub frame_index: u32,
    pub return_address: u64,
    pub window_start: u64,
    pub bytes: Vec<u8>,
    /// True only when the final 15 bytes before the return address were all readable.
    pub window_complete: bool,
    pub expected_callee: Option<FunctionRange>,
    /// True only when separate evidence excludes a legitimate tail/thunk transfer from the
    /// direct target to the visible inner frame. A range mismatch alone is not a contradiction.
    pub direct_target_required: bool,
}

/// Per-frame evidence paired with the frame that supplied the return address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzedCallSite {
    pub frame_index: u32,
    pub evidence: FrameCallSiteEvidence,
}

/// Aggregate call-site signal plus the evidence for each eligible return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSiteAnalysis {
    pub signal: Signal<CallSiteEvidence>,
    pub frames: Vec<AnalyzedCallSite>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FrameShadowEvidence {
    pub status: SignalStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadow_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadow_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub reason: String,
}

/// One raw frame plus each independent statement made about it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LineageFrame {
    pub frame: FrameInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame_address: Option<String>,
    pub unwind: FrameUnwindEvidence,
    pub call_site: FrameCallSiteEvidence,
    pub shadow: FrameShadowEvidence,
}

/// Frozen M1 wire contract. Collection and MCP exposure arrive in later milestones.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StackLineage {
    pub assessment: Assessment,
    pub architecture: String,
    pub context_source: ContextSource,
    pub thread: ThreadIdentity,
    pub frames_truncated: bool,
    pub cet_policy: Signal<CetPolicyEvidence>,
    pub shadow: Signal<ShadowEvidence>,
    pub unwind: Signal<UnwindEvidence>,
    pub call_sites: Signal<CallSiteEvidence>,
    pub origin: Signal<OriginEvidence>,
    pub frames: Vec<LineageFrame>,
    pub limitations: Vec<String>,
}

/// Aggregates signals without allowing unavailable evidence to become a pass.
pub fn assess(required: &[SignalKind], signals: &[(SignalKind, SignalStatus)]) -> Assessment {
    if signals
        .iter()
        .any(|(_, status)| *status == SignalStatus::Anomaly)
    {
        return Assessment::Anomalous;
    }
    if required.iter().all(|required| {
        signals
            .iter()
            .find(|(kind, _)| kind == required)
            .is_some_and(|(_, status)| *status == SignalStatus::Pass)
    }) {
        Assessment::NoAnomalyObserved
    } else {
        Assessment::Inconclusive
    }
}

/// Classifies whether user-mode CET shadow-stack evidence applies to this process.
pub fn analyze_cet_policy(observation: &CetPolicyObservation) -> Signal<CetPolicyEvidence> {
    match observation {
        CetPolicyObservation::Observed {
            raw_flags,
            user_shadow_stack_enabled,
            audit_enabled,
            strict_mode,
        } => Signal {
            status: if *user_shadow_stack_enabled {
                SignalStatus::Pass
            } else {
                SignalStatus::NotApplicable
            },
            reason: if *user_shadow_stack_enabled {
                "user-mode hardware shadow stacks are enabled for the process".to_string()
            } else {
                "user-mode hardware shadow stacks are disabled for the process".to_string()
            },
            evidence: CetPolicyEvidence {
                raw_flags: Some(*raw_flags),
                user_shadow_stack_enabled: Some(*user_shadow_stack_enabled),
                audit_enabled: Some(*audit_enabled),
                strict_mode: Some(*strict_mode),
            },
        },
        CetPolicyObservation::Unavailable { reason } => Signal {
            status: SignalStatus::Unavailable,
            reason: reason.clone(),
            evidence: empty_cet_policy_evidence(),
        },
        CetPolicyObservation::Failed { reason } => Signal {
            status: SignalStatus::Error,
            reason: reason.clone(),
            evidence: empty_cet_policy_evidence(),
        },
    }
}

/// Preserves acquisition failures as distinct outcomes before sequence alignment.
pub fn analyze_shadow_observation(observation: &ShadowObservation) -> Signal<ShadowEvidence> {
    match observation {
        ShadowObservation::Captured(input) => analyze_shadow(input),
        ShadowObservation::CetDisabled => Signal {
            status: SignalStatus::NotApplicable,
            reason: "CET user-mode shadow stacks are disabled for the process".to_string(),
            evidence: empty_shadow_evidence(),
        },
        ShadowObservation::SspUnavailable { reason } => Signal {
            status: SignalStatus::Unavailable,
            reason: reason.clone(),
            evidence: empty_shadow_evidence(),
        },
        ShadowObservation::MalformedSsp { value, reason } => {
            let mut evidence = empty_shadow_evidence();
            evidence.ssp = value.map(address);
            Signal {
                status: SignalStatus::Error,
                reason: match value {
                    Some(value) => format!("malformed SSP {}: {reason}", address(*value)),
                    None => format!("malformed SSP: {reason}"),
                },
                evidence,
            }
        }
    }
}

/// Aligns ordinary and shadow returns by exact value, preserving every omission explicitly.
pub fn analyze_shadow(input: &ShadowInput) -> Signal<ShadowEvidence> {
    if input.ordinary.is_empty() {
        let mut evidence = empty_shadow_evidence();
        evidence.ssp = input.ssp.map(address);
        evidence.coverage.walked = input.walked;
        evidence.coverage.read_gaps = input.read_gaps.len() as u32;
        evidence.coverage.truncated = input.ordinary_truncated || input.shadow_truncated;
        evidence.read_gaps = input
            .read_gaps
            .iter()
            .map(|gap| ShadowReadGap {
                shadow_index: gap.shadow_index,
                address: address(gap.address),
                reason: gap.reason.clone(),
            })
            .collect();
        return Signal {
            status: SignalStatus::NotApplicable,
            reason: "the stack has no eligible ordinary return addresses".to_string(),
            evidence,
        };
    }
    let ordinary_values = input
        .ordinary
        .iter()
        .map(|entry| entry.address)
        .collect::<Vec<_>>();
    let shadow_values = input
        .shadow
        .iter()
        .map(|entry| entry.address)
        .collect::<Vec<_>>();
    let alignment = optimal_alignment(&ordinary_values, &shadow_values);
    let ambiguous = alignment.ambiguous;
    let pairs = alignment.pairs;
    let mut ordinary_matched = vec![false; input.ordinary.len()];
    let mut shadow_matched = vec![false; input.shadow.len()];
    let matches = pairs
        .iter()
        .map(|&(ordinary, shadow)| {
            ordinary_matched[ordinary] = true;
            shadow_matched[shadow] = true;
            ShadowMatch {
                frame_index: input.ordinary[ordinary].frame_index,
                shadow_index: input.shadow[shadow].shadow_index,
                address: address(input.ordinary[ordinary].address),
            }
        })
        .collect::<Vec<_>>();
    let ordinary_only = input
        .ordinary
        .iter()
        .zip(&ordinary_matched)
        .filter(|(_, matched)| !**matched)
        .map(|(entry, _)| UnmatchedOrdinary {
            frame_index: entry.frame_index,
            address: address(entry.address),
        })
        .collect::<Vec<_>>();
    let shadow_only = input
        .shadow
        .iter()
        .zip(&shadow_matched)
        .filter(|(_, matched)| !**matched)
        .map(|(entry, _)| UnmatchedShadow {
            shadow_index: entry.shadow_index,
            address: address(entry.address),
        })
        .collect::<Vec<_>>();

    let has_two_sided_contradiction = !ordinary_only.is_empty() && !shadow_only.is_empty();
    let has_difference = !ordinary_only.is_empty() || !shadow_only.is_empty();
    let proven_difference = !ambiguous
        && has_difference
        && (input.relevant_interval_complete || has_two_sided_contradiction);
    let truncated = input.ordinary_truncated || input.shadow_truncated;
    let complete_match =
        !ambiguous && !has_difference && input.relevant_interval_complete && !truncated;
    let status = if proven_difference {
        SignalStatus::Anomaly
    } else if complete_match {
        SignalStatus::Pass
    } else {
        SignalStatus::Unavailable
    };
    let reason = match status {
        SignalStatus::Anomaly => {
            "ordinary and shadow returns contradict within measured coverage".to_string()
        }
        SignalStatus::Pass => {
            "every eligible ordinary return matched one ordered shadow return".to_string()
        }
        SignalStatus::Unavailable if ambiguous => {
            "repeated return addresses admit more than one optimal alignment".to_string()
        }
        SignalStatus::Unavailable if input.ordinary_truncated && input.shadow_truncated => {
            "the ordinary and shadow sequences were truncated".to_string()
        }
        SignalStatus::Unavailable if input.ordinary_truncated => {
            "the ordinary return sequence was truncated".to_string()
        }
        SignalStatus::Unavailable if input.shadow_truncated => {
            "the shadow return sequence was truncated".to_string()
        }
        SignalStatus::Unavailable => {
            "the readable shadow interval does not cover every eligible return".to_string()
        }
        SignalStatus::NotApplicable | SignalStatus::Error => unreachable!(),
    };
    let mismatched = if status == SignalStatus::Anomaly {
        ordinary_only.len().max(shadow_only.len()) as u32
    } else {
        0
    };
    let unresolved = if status == SignalStatus::Unavailable {
        input.ordinary.len().saturating_sub(matches.len()) as u32
    } else {
        0
    };
    let compared = matches.len() as u32 + mismatched;
    Signal {
        status,
        reason,
        evidence: ShadowEvidence {
            ssp: input.ssp.map(address),
            alignment: if ambiguous {
                Alignment::Ambiguous
            } else {
                Alignment::Unambiguous
            },
            coverage: Coverage {
                walked: input.walked,
                eligible: input.ordinary.len() as u32,
                compared,
                matched: matches.len() as u32,
                mismatched,
                unresolved,
                read_gaps: input.read_gaps.len() as u32,
                truncated,
            },
            matches,
            ordinary_only,
            shadow_only,
            read_gaps: input
                .read_gaps
                .iter()
                .map(|gap| ShadowReadGap {
                    shadow_index: gap.shadow_index,
                    address: address(gap.address),
                    reason: gap.reason.clone(),
                })
                .collect(),
        },
    }
}

fn empty_cet_policy_evidence() -> CetPolicyEvidence {
    CetPolicyEvidence {
        raw_flags: None,
        user_shadow_stack_enabled: None,
        audit_enabled: None,
        strict_mode: None,
    }
}

fn empty_shadow_evidence() -> ShadowEvidence {
    ShadowEvidence {
        ssp: None,
        alignment: Alignment::Unambiguous,
        coverage: Coverage {
            walked: 0,
            eligible: 0,
            compared: 0,
            matched: 0,
            mismatched: 0,
            unresolved: 0,
            read_gaps: 0,
            truncated: false,
        },
        matches: Vec::new(),
        ordinary_only: Vec::new(),
        shadow_only: Vec::new(),
        read_gaps: Vec::new(),
    }
}

fn empty_origin_evidence() -> OriginEvidence {
    OriginEvidence {
        start_address: None,
        symbol: None,
        displacement: None,
        function_start: None,
        function_end: None,
        matching_frame_indices: Vec::new(),
    }
}

/// Compares a typed thread start function with the current stack.
///
/// Presence is only weak corroboration, while absence is never contradictory: a legitimate start
/// routine may already have returned or tail-transferred before this snapshot was taken.
pub fn analyze_origin(observation: &OriginObservation) -> Signal<OriginEvidence> {
    let OriginObservation::Observed(input) = observation else {
        return match observation {
            OriginObservation::Unavailable { reason } => Signal {
                status: SignalStatus::Unavailable,
                reason: reason.clone(),
                evidence: empty_origin_evidence(),
            },
            OriginObservation::Failed { reason } => Signal {
                status: SignalStatus::Error,
                reason: reason.clone(),
                evidence: empty_origin_evidence(),
            },
            OriginObservation::Observed(_) => unreachable!(),
        };
    };

    let (function_start, function_end, matching_frame_indices) = match &input.function {
        OriginFunction::Region(range) => (
            Some(address(range.start)),
            Some(address(range.end)),
            input
                .frames
                .iter()
                .filter_map(|(index, instruction)| {
                    (range.start..range.end)
                        .contains(instruction)
                        .then_some(*index)
                })
                .collect(),
        ),
        OriginFunction::NoEntry | OriginFunction::Unsupported | OriginFunction::Failed { .. } => {
            (None, None, Vec::new())
        }
    };
    let evidence = OriginEvidence {
        start_address: Some(address(input.start_address)),
        symbol: input.symbol.as_ref().map(|(name, _)| name.clone()),
        displacement: input
            .symbol
            .as_ref()
            .map(|(_, displacement)| format!("{displacement:#x}")),
        function_start,
        function_end,
        matching_frame_indices,
    };

    match &input.function {
        OriginFunction::Region(range) if range.start >= range.end => Signal {
            status: SignalStatus::Error,
            reason: "the thread start address resolved to an empty or reversed function range"
                .to_string(),
            evidence,
        },
        OriginFunction::Region(_) if !evidence.matching_frame_indices.is_empty() => Signal {
            status: SignalStatus::Pass,
            reason: "the current stack contains a frame in the measured thread start function; this is weak origin corroboration"
                .to_string(),
            evidence,
        },
        OriginFunction::Region(_) => Signal {
            status: SignalStatus::Unavailable,
            reason: "the current stack does not contain the thread start function; it may already have returned or tail-transferred"
                .to_string(),
            evidence,
        },
        OriginFunction::NoEntry => Signal {
            status: SignalStatus::Unavailable,
            reason: "no typed function range covers the thread start address".to_string(),
            evidence,
        },
        OriginFunction::Unsupported => Signal {
            status: SignalStatus::Unavailable,
            reason: "the target unwind layout cannot resolve the thread start function"
                .to_string(),
            evidence,
        },
        OriginFunction::Failed { reason } => Signal {
            status: SignalStatus::Error,
            reason: format!("resolving the thread start function failed: {reason}"),
            evidence,
        },
    }
}

/// Qualifies one frame against a typed unwind lookup without treating no-entry as an anomaly.
pub fn analyze_unwind(input: &UnwindInput) -> FrameUnwindEvidence {
    match &input.lookup {
        UnwindLookup::Region { begin, end }
            if begin < end && (*begin..*end).contains(&input.instruction_address) =>
        {
            FrameUnwindEvidence {
                status: SignalStatus::Pass,
                function_start: Some(address(*begin)),
                function_end: Some(address(*end)),
                reason: "instruction is covered by a typed unwind region".to_string(),
            }
        }
        UnwindLookup::Region { begin, end } => FrameUnwindEvidence {
            status: SignalStatus::Error,
            function_start: Some(address(*begin)),
            function_end: Some(address(*end)),
            reason: "returned unwind region is invalid or does not cover the instruction"
                .to_string(),
        },
        UnwindLookup::NoEntry => FrameUnwindEvidence {
            status: SignalStatus::Unavailable,
            function_start: None,
            function_end: None,
            reason: "no unwind entry covers the instruction; this may be legitimate leaf or dynamic code"
                .to_string(),
        },
        UnwindLookup::Unsupported => FrameUnwindEvidence {
            status: SignalStatus::Unavailable,
            function_start: None,
            function_end: None,
            reason: "the target unwind layout is unsupported".to_string(),
        },
        UnwindLookup::Failed { reason } => FrameUnwindEvidence {
            status: SignalStatus::Error,
            function_start: None,
            function_end: None,
            reason: format!("unwind lookup failed: {reason}"),
        },
    }
}

/// Aggregates unwind qualification while preserving no-entry and query failures as non-passing.
pub fn analyze_unwinds(walked: u32, inputs: &[UnwindInput], truncated: bool) -> UnwindAnalysis {
    let frames = inputs
        .iter()
        .map(|input| AnalyzedUnwind {
            frame_index: input.frame_index,
            evidence: analyze_unwind(input),
        })
        .collect::<Vec<_>>();
    let matched = frames
        .iter()
        .filter(|frame| frame.evidence.status == SignalStatus::Pass)
        .count() as u32;
    let errors = frames
        .iter()
        .filter(|frame| frame.evidence.status == SignalStatus::Error)
        .count() as u32;
    let unresolved = inputs.len() as u32 - matched;
    let status = if errors > 0 {
        SignalStatus::Error
    } else if inputs.is_empty() {
        SignalStatus::NotApplicable
    } else if unresolved > 0 || truncated {
        SignalStatus::Unavailable
    } else {
        SignalStatus::Pass
    };
    let reason = match status {
        SignalStatus::Pass => "every eligible instruction has a covering unwind region",
        SignalStatus::Unavailable => "one or more unwind regions could not be established",
        SignalStatus::NotApplicable => "the stack has no eligible instruction addresses",
        SignalStatus::Error => "one or more unwind lookups failed or returned an invalid region",
        SignalStatus::Anomaly => unreachable!(),
    };
    UnwindAnalysis {
        signal: Signal {
            status,
            reason: reason.to_string(),
            evidence: UnwindEvidence {
                coverage: Coverage {
                    walked,
                    eligible: inputs.len() as u32,
                    compared: matched,
                    matched,
                    mismatched: 0,
                    unresolved,
                    read_gaps: 0,
                    truncated,
                },
            },
        },
        frames,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CallCandidate {
    address: u64,
    kind: CallSiteKind,
    target: Option<u64>,
}

/// Classifies one x64 return address using every possible instruction start in its final 15 bytes.
pub fn analyze_call_site(input: &CallSiteInput) -> FrameCallSiteEvidence {
    let Some(window_end) = input.window_start.checked_add(input.bytes.len() as u64) else {
        return call_site_error("call-site byte window overflows the address space");
    };
    if window_end != input.return_address {
        return call_site_error("call-site byte window does not end at the return address");
    }
    if input
        .expected_callee
        .is_some_and(|range| range.start >= range.end)
    {
        return call_site_error("expected callee range is empty or reversed");
    }

    let first_offset = input.bytes.len().saturating_sub(15);
    let mut candidates = Vec::new();
    for offset in first_offset..input.bytes.len() {
        let address = input.window_start + offset as u64;
        let mut decoder =
            Decoder::with_ip(64, &input.bytes[offset..], address, DecoderOptions::NONE);
        let instruction = decoder.decode();
        if instruction.is_invalid() || instruction.next_ip() != input.return_address {
            continue;
        }
        let (kind, target) = match instruction.flow_control() {
            FlowControl::Call => {
                let target = match instruction.op0_kind() {
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                        Some(instruction.near_branch_target())
                    }
                    _ => None,
                };
                (
                    if target.is_some() {
                        CallSiteKind::Direct
                    } else {
                        CallSiteKind::Unresolved
                    },
                    target,
                )
            }
            FlowControl::IndirectCall => (CallSiteKind::Indirect, None),
            _ => continue,
        };
        candidates.push(CallCandidate {
            address,
            kind,
            target,
        });
    }

    if candidates.len() != 1 {
        let reason = if candidates.is_empty() {
            "no call instruction uniquely ends at the return address".to_string()
        } else {
            format!(
                "{} overlapping call decodings end at the return address",
                candidates.len()
            )
        };
        return FrameCallSiteEvidence {
            status: SignalStatus::Unavailable,
            kind: CallSiteKind::Unresolved,
            instruction_address: None,
            target: None,
            reason,
        };
    }

    let candidate = candidates[0];
    let instruction_address = Some(address(candidate.address));
    let target = candidate.target.map(address);
    if !input.window_complete {
        return FrameCallSiteEvidence {
            status: SignalStatus::Unavailable,
            kind: candidate.kind,
            instruction_address,
            target,
            reason: "the full backward-decode window was not readable".to_string(),
        };
    }
    match (candidate.kind, candidate.target, input.expected_callee) {
        (CallSiteKind::Direct, Some(target_address), Some(expected))
            if (expected.start..expected.end).contains(&target_address) =>
        {
            FrameCallSiteEvidence {
                status: SignalStatus::Pass,
                kind: CallSiteKind::Direct,
                instruction_address,
                target,
                reason: "unique direct call targets the measured callee range".to_string(),
            }
        }
        (CallSiteKind::Direct, Some(_), Some(_)) if input.direct_target_required => {
            FrameCallSiteEvidence {
                status: SignalStatus::Anomaly,
                kind: CallSiteKind::Direct,
                instruction_address,
                target,
                reason: "unique direct call contradicts the required callee range".to_string(),
            }
        }
        (CallSiteKind::Direct, Some(_), Some(_)) => FrameCallSiteEvidence {
            status: SignalStatus::Unavailable,
            kind: CallSiteKind::Direct,
            instruction_address,
            target,
            reason: "direct target differs from the visible callee, but a tail or thunk transfer has not been excluded"
                .to_string(),
        },
        (CallSiteKind::Direct, Some(_), None) => FrameCallSiteEvidence {
            status: SignalStatus::Unavailable,
            kind: CallSiteKind::Direct,
            instruction_address,
            target,
            reason: "the next inner frame has no measured callee range".to_string(),
        },
        (CallSiteKind::Indirect, _, _) => FrameCallSiteEvidence {
            status: SignalStatus::Unavailable,
            kind: CallSiteKind::Indirect,
            instruction_address,
            target: None,
            reason: "an indirect call does not reveal its dynamic target".to_string(),
        },
        _ => FrameCallSiteEvidence {
            status: SignalStatus::Unavailable,
            kind: CallSiteKind::Unresolved,
            instruction_address,
            target,
            reason: "the call target could not be classified".to_string(),
        },
    }
}

/// Aggregates frame-local call-site evidence without upgrading unresolved frames to a pass.
pub fn analyze_call_sites(
    walked: u32,
    inputs: &[CallSiteInput],
    truncated: bool,
) -> CallSiteAnalysis {
    let frames = inputs
        .iter()
        .map(|input| AnalyzedCallSite {
            frame_index: input.frame_index,
            evidence: analyze_call_site(input),
        })
        .collect::<Vec<_>>();
    let matched = frames
        .iter()
        .filter(|frame| frame.evidence.status == SignalStatus::Pass)
        .count() as u32;
    let mismatched = frames
        .iter()
        .filter(|frame| frame.evidence.status == SignalStatus::Anomaly)
        .count() as u32;
    let errors = frames
        .iter()
        .filter(|frame| frame.evidence.status == SignalStatus::Error)
        .count() as u32;
    let unresolved = inputs.len() as u32 - matched - mismatched;
    let read_gaps = inputs.iter().filter(|input| !input.window_complete).count() as u32;
    let status = if mismatched > 0 {
        SignalStatus::Anomaly
    } else if errors > 0 {
        SignalStatus::Error
    } else if inputs.is_empty() {
        SignalStatus::NotApplicable
    } else if unresolved > 0 || truncated {
        SignalStatus::Unavailable
    } else {
        SignalStatus::Pass
    };
    let reason = match status {
        SignalStatus::Pass => "every eligible return has a coherent direct call site",
        SignalStatus::Anomaly => "at least one direct call contradicts its measured callee range",
        SignalStatus::Unavailable => "one or more eligible call sites are unresolved",
        SignalStatus::NotApplicable => "the stack has no eligible return addresses",
        SignalStatus::Error => "one or more call-site observations are malformed",
    };
    CallSiteAnalysis {
        signal: Signal {
            status,
            reason: reason.to_string(),
            evidence: CallSiteEvidence {
                coverage: Coverage {
                    walked,
                    eligible: inputs.len() as u32,
                    compared: matched + mismatched,
                    matched,
                    mismatched,
                    unresolved,
                    read_gaps,
                    truncated,
                },
            },
        },
        frames,
    }
}

fn call_site_error(reason: &str) -> FrameCallSiteEvidence {
    FrameCallSiteEvidence {
        status: SignalStatus::Error,
        kind: CallSiteKind::Unresolved,
        instruction_address: None,
        target: None,
        reason: reason.to_string(),
    }
}

fn address(value: u64) -> String {
    format!("{value:#018x}")
}

#[derive(Debug, Clone, Copy, Default)]
struct AlignmentSummary {
    sequence: usize,
    ambiguous: bool,
}

#[derive(Debug, Clone, Copy)]
struct AlignmentNode {
    ordinary: usize,
    shadow: usize,
    tail: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OptimalAlignment {
    pairs: Vec<(usize, usize)>,
    ambiguous: bool,
}

/// Returns one optimal exact-value alignment and whether another distinct alignment exists.
///
/// Each suffix state is reduced once to an interned canonical pair sequence plus one ambiguity
/// bit. Skip paths that reach the same sequence therefore compare as the same answer instead of
/// recursively enumerating the same leaf. Work and state stay bounded by the ordinary/shadow grid.
fn optimal_alignment(ordinary: &[u64], shadow: &[u64]) -> OptimalAlignment {
    let mut score = vec![vec![0usize; shadow.len() + 1]; ordinary.len() + 1];
    for ordinary_at in (0..ordinary.len()).rev() {
        for shadow_at in (0..shadow.len()).rev() {
            let matched = if ordinary[ordinary_at] == shadow[shadow_at] {
                1 + score[ordinary_at + 1][shadow_at + 1]
            } else {
                0
            };
            score[ordinary_at][shadow_at] = matched
                .max(score[ordinary_at + 1][shadow_at])
                .max(score[ordinary_at][shadow_at + 1]);
        }
    }

    // Sequence id zero is empty. Every other id indexes `nodes` one-based. A matched pair belongs
    // to one grid state, which creates at most one node; skip states reuse a child's id. Equal ids
    // are therefore exact equality of complete pair sequences, with no hash or deep comparison.
    let mut summaries =
        vec![vec![AlignmentSummary::default(); shadow.len() + 1]; ordinary.len() + 1];
    let mut nodes = Vec::<AlignmentNode>::new();
    for ordinary_at in (0..ordinary.len()).rev() {
        for shadow_at in (0..shadow.len()).rev() {
            let wanted = score[ordinary_at][shadow_at];
            if wanted == 0 {
                continue;
            }
            let mut summary = None;
            if ordinary[ordinary_at] == shadow[shadow_at]
                && 1 + score[ordinary_at + 1][shadow_at + 1] == wanted
            {
                let child = summaries[ordinary_at + 1][shadow_at + 1];
                nodes.push(AlignmentNode {
                    ordinary: ordinary_at,
                    shadow: shadow_at,
                    tail: child.sequence,
                });
                let sequence = nodes.len();
                merge_alignment_summary(
                    &mut summary,
                    AlignmentSummary {
                        sequence,
                        ambiguous: child.ambiguous,
                    },
                );
            }
            if score[ordinary_at + 1][shadow_at] == wanted {
                merge_alignment_summary(&mut summary, summaries[ordinary_at + 1][shadow_at]);
            }
            if score[ordinary_at][shadow_at + 1] == wanted {
                merge_alignment_summary(&mut summary, summaries[ordinary_at][shadow_at + 1]);
            }
            summaries[ordinary_at][shadow_at] =
                summary.expect("a positive LCS score has an optimal successor");
        }
    }

    let summary = summaries[0][0];
    let mut pairs = Vec::with_capacity(score[0][0]);
    let mut sequence = summary.sequence;
    while sequence != 0 {
        let node = nodes[sequence - 1];
        pairs.push((node.ordinary, node.shadow));
        sequence = node.tail;
    }
    OptimalAlignment {
        pairs,
        ambiguous: summary.ambiguous,
    }
}

fn merge_alignment_summary(summary: &mut Option<AlignmentSummary>, candidate: AlignmentSummary) {
    match summary {
        Some(current) => {
            current.ambiguous |= candidate.ambiguous || current.sequence != candidate.sequence;
        }
        None => *summary = Some(candidate),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(ordinary: &[u64], shadow: &[u64]) -> ShadowInput {
        ShadowInput {
            walked: ordinary.len() as u32 + 1,
            ssp: Some(0x7000),
            ordinary: ordinary
                .iter()
                .enumerate()
                .map(|(index, &address)| OrdinaryReturn {
                    frame_index: index as u32,
                    address,
                })
                .collect(),
            shadow: shadow
                .iter()
                .enumerate()
                .map(|(index, &address)| ShadowReturn {
                    shadow_index: index as u32,
                    address,
                })
                .collect(),
            relevant_interval_complete: true,
            read_gaps: Vec::new(),
            ordinary_truncated: false,
            shadow_truncated: false,
        }
    }

    fn direct_call_input(expected_callee: Option<FunctionRange>) -> CallSiteInput {
        let instruction_address = 0x1000_u64;
        let return_address = instruction_address + 5;
        let target = 0x2000_u64;
        let displacement = (target as i64 - return_address as i64) as i32;
        let mut bytes = vec![0xe8];
        bytes.extend_from_slice(&displacement.to_le_bytes());
        CallSiteInput {
            frame_index: 1,
            return_address,
            window_start: instruction_address,
            bytes,
            window_complete: true,
            expected_callee,
            direct_target_required: true,
        }
    }

    #[test]
    fn every_measured_control_is_a_complete_match() {
        for returns in [
            vec![0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
            vec![0x10, 0x40, 0x50],
            vec![0x10, 0x30, 0x50, 0x60],
            vec![0x10, 0x20, 0x30, 0x40, 0x50],
            vec![0x10, 0x20, 0x30],
        ] {
            let result = analyze_shadow(&input(&returns, &returns));
            assert_eq!(result.status, SignalStatus::Pass);
            assert_eq!(result.evidence.coverage.matched, returns.len() as u32);
            assert_eq!(result.evidence.coverage.mismatched, 0);
        }
    }

    #[test]
    fn ordinary_only_return_is_anomaly_only_with_complete_coverage() {
        let result = analyze_shadow(&input(&[0x10, 0x20, 0x30], &[0x10, 0x30]));
        assert_eq!(result.status, SignalStatus::Anomaly);
        assert_eq!(result.evidence.ordinary_only[0].frame_index, 1);

        let mut incomplete = input(&[0x10, 0x20, 0x30], &[0x10, 0x30]);
        incomplete.relevant_interval_complete = false;
        assert_eq!(
            analyze_shadow(&incomplete).status,
            SignalStatus::Unavailable
        );
    }

    #[test]
    fn shadow_only_return_is_anomaly_with_complete_coverage() {
        let result = analyze_shadow(&input(&[0x10, 0x30], &[0x10, 0x20, 0x30]));
        assert_eq!(result.status, SignalStatus::Anomaly);
        assert_eq!(result.evidence.shadow_only[0].shadow_index, 1);
    }

    #[test]
    fn repeated_addresses_make_the_alignment_unavailable() {
        let result = analyze_shadow(&input(&[0x10], &[0x10, 0x10]));
        assert_eq!(result.status, SignalStatus::Unavailable);
        assert_eq!(result.evidence.alignment, Alignment::Ambiguous);
    }

    #[test]
    fn divergent_prefixes_reaching_one_match_have_bounded_unambiguous_alignment() {
        let mut ordinary = vec![0x10; 255];
        let mut shadow = vec![0x20; 255];
        ordinary.push(0x30);
        shadow.push(0x30);

        let result = optimal_alignment(&ordinary, &shadow);
        assert_eq!(result.pairs, vec![(255, 255)]);
        assert!(!result.ambiguous);
    }

    #[test]
    fn a_read_gap_does_not_erase_a_two_sided_contradiction() {
        let mut observations = input(&[0x10, 0x20, 0x30], &[0x10, 0x99, 0x30]);
        observations.relevant_interval_complete = false;
        observations.read_gaps.push(ShadowReadFailure {
            shadow_index: 3,
            address: 0x7018,
            reason: "unreadable page".to_string(),
        });
        let result = analyze_shadow(&observations);
        assert_eq!(result.status, SignalStatus::Anomaly);
        assert_eq!(result.evidence.coverage.read_gaps, 1);
    }

    #[test]
    fn ordinary_and_shadow_truncation_cannot_produce_a_pass() {
        let mut ordinary = input(&[0x10, 0x20], &[0x10, 0x20]);
        ordinary.ordinary_truncated = true;
        assert_eq!(analyze_shadow(&ordinary).status, SignalStatus::Unavailable);

        let mut shadow = input(&[0x10, 0x20], &[0x10, 0x20]);
        shadow.shadow_truncated = true;
        assert_eq!(analyze_shadow(&shadow).status, SignalStatus::Unavailable);
    }

    #[test]
    fn cet_disabled_ssp_unavailable_and_malformed_ssp_are_distinct() {
        let policy = analyze_cet_policy(&CetPolicyObservation::Observed {
            raw_flags: 0,
            user_shadow_stack_enabled: false,
            audit_enabled: false,
            strict_mode: false,
        });
        assert_eq!(policy.status, SignalStatus::NotApplicable);
        assert_eq!(
            analyze_shadow_observation(&ShadowObservation::CetDisabled).status,
            SignalStatus::NotApplicable
        );
        assert_eq!(
            analyze_shadow_observation(&ShadowObservation::SspUnavailable {
                reason: "register absent".to_string(),
            })
            .status,
            SignalStatus::Unavailable
        );
        let malformed = analyze_shadow_observation(&ShadowObservation::MalformedSsp {
            value: Some(0x123),
            reason: "not eight-byte aligned".to_string(),
        });
        assert_eq!(malformed.status, SignalStatus::Error);
        assert!(malformed.reason.contains("0x0000000000000123"));
    }

    #[test]
    fn thread_start_function_on_stack_is_weak_origin_corroboration() {
        let result = analyze_origin(&OriginObservation::Observed(OriginInput {
            start_address: 0x2050,
            symbol: Some(("app!worker".to_string(), 0x50)),
            function: OriginFunction::Region(FunctionRange {
                start: 0x2000,
                end: 0x2100,
            }),
            frames: vec![(0, 0x4000), (3, 0x2070)],
        }));
        assert_eq!(result.status, SignalStatus::Pass);
        assert_eq!(result.evidence.symbol.as_deref(), Some("app!worker"));
        assert_eq!(result.evidence.displacement.as_deref(), Some("0x50"));
        assert_eq!(result.evidence.matching_frame_indices, vec![3]);
    }

    #[test]
    fn absent_thread_start_function_is_not_an_anomaly() {
        let result = analyze_origin(&OriginObservation::Observed(OriginInput {
            start_address: 0x2050,
            symbol: None,
            function: OriginFunction::Region(FunctionRange {
                start: 0x2000,
                end: 0x2100,
            }),
            frames: vec![(0, 0x4000)],
        }));
        assert_eq!(result.status, SignalStatus::Unavailable);
        assert!(result.evidence.matching_frame_indices.is_empty());
    }

    #[test]
    fn invalid_thread_start_range_is_an_observation_error() {
        let result = analyze_origin(&OriginObservation::Observed(OriginInput {
            start_address: 0x2050,
            symbol: None,
            function: OriginFunction::Region(FunctionRange {
                start: 0x2100,
                end: 0x2000,
            }),
            frames: Vec::new(),
        }));
        assert_eq!(result.status, SignalStatus::Error);
    }

    #[test]
    fn thread_start_query_failure_is_an_error_without_invented_evidence() {
        let result = analyze_origin(&OriginObservation::Failed {
            reason: "access denied".to_string(),
        });
        assert_eq!(result.status, SignalStatus::Error);
        assert_eq!(result.evidence.start_address, None);
    }

    #[test]
    fn covering_unwind_region_is_a_pass() {
        let result = analyze_unwind(&UnwindInput {
            frame_index: 0,
            instruction_address: 0x2050,
            lookup: UnwindLookup::Region {
                begin: 0x2000,
                end: 0x2100,
            },
        });
        assert_eq!(result.status, SignalStatus::Pass);
        assert_eq!(result.function_start.as_deref(), Some("0x0000000000002000"));
        assert_eq!(result.function_end.as_deref(), Some("0x0000000000002100"));
    }

    #[test]
    fn missing_unwind_entry_is_qualification_not_anomaly() {
        let result = analyze_unwind(&UnwindInput {
            frame_index: 0,
            instruction_address: 0x2050,
            lookup: UnwindLookup::NoEntry,
        });
        assert_eq!(result.status, SignalStatus::Unavailable);
    }

    #[test]
    fn invalid_unwind_region_is_an_observation_error() {
        let result = analyze_unwind(&UnwindInput {
            frame_index: 0,
            instruction_address: 0x2050,
            lookup: UnwindLookup::Region {
                begin: 0x3000,
                end: 0x3100,
            },
        });
        assert_eq!(result.status, SignalStatus::Error);
    }

    #[test]
    fn unwind_aggregate_distinguishes_unsupported_and_failed_queries() {
        let unsupported = analyze_unwinds(
            1,
            &[UnwindInput {
                frame_index: 0,
                instruction_address: 0x2050,
                lookup: UnwindLookup::Unsupported,
            }],
            false,
        );
        assert_eq!(unsupported.signal.status, SignalStatus::Unavailable);
        assert_eq!(unsupported.signal.evidence.coverage.unresolved, 1);

        let failed = analyze_unwinds(
            1,
            &[UnwindInput {
                frame_index: 0,
                instruction_address: 0x2050,
                lookup: UnwindLookup::Failed {
                    reason: "symbol query rejected".to_string(),
                },
            }],
            false,
        );
        assert_eq!(failed.signal.status, SignalStatus::Error);
    }

    #[test]
    fn direct_call_inside_measured_callee_is_a_pass() {
        let result = analyze_call_site(&direct_call_input(Some(FunctionRange {
            start: 0x1ff0,
            end: 0x2010,
        })));
        assert_eq!(result.status, SignalStatus::Pass);
        assert_eq!(result.kind, CallSiteKind::Direct);
        assert_eq!(
            result.instruction_address.as_deref(),
            Some("0x0000000000001000")
        );
        assert_eq!(result.target.as_deref(), Some("0x0000000000002000"));
    }

    #[test]
    fn direct_call_outside_measured_callee_is_anomaly() {
        let result = analyze_call_site(&direct_call_input(Some(FunctionRange {
            start: 0x3000,
            end: 0x3100,
        })));
        assert_eq!(result.status, SignalStatus::Anomaly);
        assert_eq!(result.kind, CallSiteKind::Direct);
    }

    #[test]
    fn direct_target_mismatch_is_unresolved_when_a_tail_transfer_is_possible() {
        let mut observation = direct_call_input(Some(FunctionRange {
            start: 0x3000,
            end: 0x3100,
        }));
        observation.direct_target_required = false;
        let result = analyze_call_site(&observation);
        assert_eq!(result.status, SignalStatus::Unavailable);
        assert!(result.reason.contains("tail or thunk"));
    }

    #[test]
    fn indirect_call_is_unresolved() {
        let result = analyze_call_site(&CallSiteInput {
            frame_index: 1,
            return_address: 0x1002,
            window_start: 0x1000,
            bytes: vec![0xff, 0xd0],
            window_complete: true,
            expected_callee: Some(FunctionRange {
                start: 0x2000,
                end: 0x2100,
            }),
            direct_target_required: false,
        });
        assert_eq!(result.status, SignalStatus::Unavailable);
        assert_eq!(result.kind, CallSiteKind::Indirect);
        assert_eq!(result.target, None);
    }

    #[test]
    fn overlapping_backward_decodes_are_unresolved() {
        let result = analyze_call_site(&CallSiteInput {
            frame_index: 1,
            return_address: 0x1006,
            window_start: 0x1000,
            // E8 FF FF FF D0 and FF D0 both decode as calls ending at 0x1006.
            bytes: vec![0x90, 0xe8, 0xff, 0xff, 0xff, 0xd0],
            window_complete: true,
            expected_callee: Some(FunctionRange {
                start: 0x2000,
                end: 0x2100,
            }),
            direct_target_required: false,
        });
        assert_eq!(result.status, SignalStatus::Unavailable);
        assert_eq!(result.kind, CallSiteKind::Unresolved);
        assert!(result.reason.contains("2 overlapping"));
    }

    #[test]
    fn incomplete_backward_window_cannot_produce_a_contradiction() {
        let mut observation = direct_call_input(Some(FunctionRange {
            start: 0x3000,
            end: 0x3100,
        }));
        observation.window_complete = false;
        assert_eq!(
            analyze_call_site(&observation).status,
            SignalStatus::Unavailable
        );
    }

    #[test]
    fn aggregate_call_site_anomaly_survives_unresolved_frames() {
        let mismatch = direct_call_input(Some(FunctionRange {
            start: 0x3000,
            end: 0x3100,
        }));
        let indirect = CallSiteInput {
            frame_index: 2,
            return_address: 0x4002,
            window_start: 0x4000,
            bytes: vec![0xff, 0xd0],
            window_complete: true,
            expected_callee: None,
            direct_target_required: false,
        };
        let result = analyze_call_sites(3, &[mismatch, indirect], false);
        assert_eq!(result.signal.status, SignalStatus::Anomaly);
        assert_eq!(result.signal.evidence.coverage.mismatched, 1);
        assert_eq!(result.signal.evidence.coverage.unresolved, 1);
    }

    #[test]
    fn anomaly_outranks_unavailable_secondary_signals() {
        let signals = [
            (SignalKind::Shadow, SignalStatus::Anomaly),
            (SignalKind::CallSites, SignalStatus::Unavailable),
        ];
        assert_eq!(
            assess(LIVE_X64_THREAD_REQUIRED, &signals),
            Assessment::Anomalous
        );
    }

    #[test]
    fn every_required_pass_is_no_anomaly_observed() {
        let signals = [
            (SignalKind::CetPolicy, SignalStatus::Pass),
            (SignalKind::Shadow, SignalStatus::Pass),
            (SignalKind::Unwind, SignalStatus::Pass),
            (SignalKind::CallSites, SignalStatus::Pass),
            (SignalKind::Origin, SignalStatus::Unavailable),
        ];
        assert_eq!(
            assess(LIVE_X64_THREAD_REQUIRED, &signals),
            Assessment::NoAnomalyObserved
        );
    }

    #[test]
    fn unavailable_required_signal_is_inconclusive() {
        let signals = [
            (SignalKind::CetPolicy, SignalStatus::Pass),
            (SignalKind::Shadow, SignalStatus::Unavailable),
            (SignalKind::Unwind, SignalStatus::Pass),
            (SignalKind::CallSites, SignalStatus::Pass),
        ];
        assert_eq!(
            assess(LIVE_X64_THREAD_REQUIRED, &signals),
            Assessment::Inconclusive
        );
    }

    #[test]
    fn wire_names_are_the_frozen_contract() {
        assert_eq!(
            serde_json::to_string(&SignalStatus::NotApplicable).unwrap(),
            "\"not_applicable\""
        );
        assert_eq!(
            serde_json::to_string(&Assessment::NoAnomalyObserved).unwrap(),
            "\"no_anomaly_observed\""
        );
        let schema = schemars::schema_for!(StackLineage);
        assert_eq!(
            schema.get("type").and_then(|value| value.as_str()),
            Some("object")
        );
        let required = schema
            .get("required")
            .and_then(|value| value.as_array())
            .unwrap();
        for field in [
            "assessment",
            "cet_policy",
            "shadow",
            "unwind",
            "call_sites",
            "origin",
            "frames",
        ] {
            assert!(required.iter().any(|value| value == field), "{field}");
        }
        let origin = schema
            .pointer("/$defs/OriginEvidence/properties")
            .and_then(|value| value.as_object())
            .unwrap();
        for field in [
            "start_address",
            "symbol",
            "displacement",
            "function_start",
            "function_end",
            "matching_frame_indices",
        ] {
            assert!(origin.contains_key(field), "{field}");
        }
    }
}
