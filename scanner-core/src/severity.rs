//! Transparent 3-factor Severity Engine + Authenticode Signature Modifier.
//! Derives severity (Low / Medium / High / Critical) from:
//!   1. Signature confidence (weight 45%)
//!   2. Behavior risk (weight 35%)
//!   3. File location risk (weight 20%)
//!   + Authenticode modifier (-15 for valid trusted signature, +10 for invalid/tampered, 0 otherwise)

use crate::models::{
    AuthenticodeInfo, ClassificationKind, SeverityFactor, SeverityLevel, SeverityReasoning,
    ThreatVerdict,
};
use crate::rules::BehaviorTag;
use std::path::Path;

const WEIGHT_SIGNATURE: u16 = 45;
const WEIGHT_BEHAVIOR: u16 = 35;
const WEIGHT_LOCATION: u16 = 20;

fn assess_location(path: &Path) -> (u8, String) {
    let raw = path.to_string_lossy().to_ascii_lowercase();
    if raw.starts_with("memory://") {
        return (
            92,
            "Detected inside live process virtual memory (unbacked/injected or hollowed region)"
                .to_string(),
        );
    }
    let norm = raw.replace('/', "\\");

    if norm.contains("\\windows\\system32\\")
        || norm.contains("\\windows\\syswow64\\")
        || norm.contains("\\windows\\drivers\\")
    {
        return (
            95,
            "Located inside protected Windows system directory (System32/SysWOW64/Drivers)".to_string(),
        );
    }
    if norm.contains("\\start menu\\programs\\startup\\")
        || norm.contains("\\startup\\")
    {
        return (
            90,
            "Located in a Windows Startup autorun folder (executes automatically at sign-in)".to_string(),
        );
    }
    if norm.contains("\\windows\\temp\\")
        || norm.contains("\\appdata\\local\\temp\\")
        || norm.contains("\\tmp\\")
    {
        return (
            75,
            "Located in a temporary staging directory commonly used by droppers and loaders".to_string(),
        );
    }
    if norm.contains("\\appdata\\roaming\\")
        || norm.contains("\\appdata\\local\\")
        || norm.contains("\\programdata\\")
    {
        return (
            70,
            "Located in AppData / ProgramData, a common persistence location outside Program Files".to_string(),
        );
    }
    if norm.contains("\\downloads\\") || norm.contains("\\desktop\\") {
        return (
            55,
            "Located in user Downloads or Desktop directory (untrusted internet-origin zone)".to_string(),
        );
    }
    (
        30,
        "Located in a standard user/custom directory with no elevated system path exposure".to_string(),
    )
}

fn assess_behavior(kind: ClassificationKind, tags: &[BehaviorTag]) -> (u8, String) {
    if tags.is_empty() {
        let base = match kind {
            ClassificationKind::Malicious => 60,
            ClassificationKind::CheatLoader => 55,
            ClassificationKind::ObfuscatedPacked => 40,
        };
        return (
            base,
            format!(
                "Baseline behavioral risk for {} classification with no additional runtime-API tags",
                kind.display_label()
            ),
        );
    }

    let max_pts = tags.iter().map(|t| t.risk_points).max().unwrap_or(0) as u16;
    let bonus = ((tags.len().saturating_sub(1)) as u16 * 8).min(20);
    let score = (max_pts + bonus).min(100) as u8;
    let details: Vec<String> = tags.iter().map(|t| t.detail.clone()).collect();
    (score, details.join("; "))
}

pub fn compute_severity(
    kind: ClassificationKind,
    signature_confidence: u8,
    behavior_tags: &[BehaviorTag],
    file_path: &Path,
) -> (SeverityLevel, SeverityReasoning) {
    compute_severity_with_signature(
        kind,
        signature_confidence,
        behavior_tags,
        file_path,
        &AuthenticodeInfo::default(),
    )
}

pub fn compute_severity_with_signature(
    kind: ClassificationKind,
    signature_confidence: u8,
    behavior_tags: &[BehaviorTag],
    file_path: &Path,
    auth: &AuthenticodeInfo,
) -> (SeverityLevel, SeverityReasoning) {
    let inferred = match kind {
        ClassificationKind::Malicious => ThreatVerdict::Harmful,
        ClassificationKind::ObfuscatedPacked => {
            let has_harmful_tag = behavior_tags
                .iter()
                .any(|t| t.tag != "packing_obfuscation" && t.risk_points >= 65);
            if has_harmful_tag {
                ThreatVerdict::Harmful
            } else {
                ThreatVerdict::Informational
            }
        }
        ClassificationKind::CheatLoader => {
            let has_harmful_tag = behavior_tags
                .iter()
                .any(|t| t.tag == "cheat_harm_trait" || t.tag == "yara_rule_match");
            if has_harmful_tag {
                ThreatVerdict::Harmful
            } else {
                ThreatVerdict::CleanCheat
            }
        }
    };
    compute_severity_for_verdict(
        kind,
        inferred,
        signature_confidence,
        behavior_tags,
        file_path,
        auth,
    )
}

pub fn compute_severity_for_verdict(
    kind: ClassificationKind,
    verdict: ThreatVerdict,
    signature_confidence: u8,
    behavior_tags: &[BehaviorTag],
    file_path: &Path,
    auth: &AuthenticodeInfo,
) -> (SeverityLevel, SeverityReasoning) {
    let (behavior_score, behavior_exp) = assess_behavior(kind, behavior_tags);
    let (location_score, location_exp) = assess_location(file_path);

    let sig_exp = format!(
        "{}% {} signature/heuristic match confidence",
        signature_confidence,
        kind.display_label()
    );

    let base_composite = (signature_confidence as i32 * WEIGHT_SIGNATURE as i32
        + behavior_score as i32 * WEIGHT_BEHAVIOR as i32
        + location_score as i32 * WEIGHT_LOCATION as i32)
        / 100;

    let mut capped_base = base_composite;
    let mut verdict_note = String::new();
    match verdict {
        ThreatVerdict::CleanCheat => {
            if capped_base > 28 {
                capped_base = 28;
            }
            verdict_note = " Capped at Low: plain cheat/loader with no harmful traits detected.".to_string();
        }
        ThreatVerdict::Informational => {
            if capped_base > 32 {
                capped_base = 32;
            }
            verdict_note = " Capped at Low (Informational): packing/obfuscation alone is not malicious.".to_string();
        }
        ThreatVerdict::Suspicious => {
            capped_base = capped_base.clamp(45, 61);
        }
        ThreatVerdict::Harmful => {
            if behavior_tags.iter().any(|t| t.tag == "cheat_harm_trait") && capped_base < 72 {
                capped_base = 72;
            }
        }
    }

    let mut adjusted = (capped_base + auth.severity_modifier as i32).clamp(0, 100) as u8;
    // Keep packer-only and clean-cheat within Low (<= 38) even if signature is invalid
    if matches!(verdict, ThreatVerdict::CleanCheat | ThreatVerdict::Informational) && adjusted > 38 {
        adjusted = 38;
    }

    let level = match adjusted {
        80..=100 => SeverityLevel::Critical,
        62..=79 => SeverityLevel::High,
        42..=61 => SeverityLevel::Medium,
        _ => SeverityLevel::Low,
    };

    let auth_clause = if auth.severity_modifier != 0 {
        format!(
            " Adjusted {:+} pts by Authenticode ({}).",
            auth.severity_modifier, auth.detail
        )
    } else if !auth.detail.is_empty() {
        format!(" Authenticode: {}.", auth.detail)
    } else {
        String::new()
    };

    let summary = format!(
        "{} ({}/100) — derived from {}% signature confidence (45% wt), {}/100 behavior risk (35% wt), and {}/100 file location risk (20% wt).{}",
        level.display_label(),
        adjusted,
        signature_confidence,
        behavior_score,
        location_score,
        format!("{}{}", auth_clause, verdict_note)
    );

    let reasoning = SeverityReasoning {
        composite_score: adjusted,
        signature_confidence: SeverityFactor {
            factor: "Signature Confidence".to_string(),
            score: signature_confidence,
            weight_pct: WEIGHT_SIGNATURE as u8,
            explanation: sig_exp,
        },
        behavior_risk: SeverityFactor {
            factor: "Behavior Risk".to_string(),
            score: behavior_score,
            weight_pct: WEIGHT_BEHAVIOR as u8,
            explanation: behavior_exp,
        },
        file_location_risk: SeverityFactor {
            factor: "File Location Risk".to_string(),
            score: location_score,
            weight_pct: WEIGHT_LOCATION as u8,
            explanation: location_exp,
        },
        authenticode_modifier: auth.severity_modifier,
        authenticode_note: auth.detail.clone(),
        summary,
    };

    (level, reasoning)
}
