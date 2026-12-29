//! Self-contained HTML and pure-Rust PDF 1.4 scan report generator.
//! Includes detections, classification, 3-factor severity reasoning, Authenticode signature status,
//! archive notices, and startup/persistence audit findings.

use crate::models::{ScanRecord, SignatureStatus};

fn esc_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn sig_label(status: SignatureStatus, signer: Option<&str>) -> String {
    match status {
        SignatureStatus::Trusted => format!("Trusted ({})", signer.unwrap_or("Verified")),
        SignatureStatus::SignedUnverified => {
            format!("Signed / Unverified ({})", signer.unwrap_or("Embedded Cert"))
        }
        SignatureStatus::Unsigned => "Unsigned".to_string(),
        SignatureStatus::Invalid => "Invalid / Tampered".to_string(),
        SignatureStatus::NotApplicable => "N/A".to_string(),
    }
}

pub fn generate_html_report(record: &ScanRecord) -> String {
    let mut det_rows = String::new();
    for d in &record.detections {
        let family = d
            .classification
            .family
            .as_deref()
            .map(|f| format!(" ({})", f))
            .unwrap_or_default();
        let yara = if d.classification.yara_rules.is_empty() {
            String::new()
        } else {
            format!(
                "<div class='meta'><strong>YARA:</strong> {}</div>",
                esc_html(&d.classification.yara_rules.join(", "))
            )
        };
        let sig = sig_label(d.signature.status, d.signature.signer.as_deref());
        det_rows.push_str(&format!(
            "<div class='card'>
              <div class='row'>
                <span class='badge sev-{sev}'>{sev_up} ({score}/100)</span>
                <span class='badge cls'>{cls}{fam} · {conf}%</span>
                <span class='badge sig'>Signature: {sig}</span>
              </div>
              <p class='desc'>{desc}</p>
              <div class='mono'>{path}</div>
              <div class='meta'>SHA-256: <span class='mono'>{sha}</span></div>
              {yara}
              <div class='reason'><strong>Severity Reasoning:</strong> {reason}</div>
            </div>",
            sev = d.severity.display_label().to_ascii_lowercase(),
            sev_up = d.severity.display_label().to_ascii_uppercase(),
            score = d.severity_reasoning.composite_score,
            cls = esc_html(d.classification.kind.display_label()),
            fam = esc_html(&family),
            conf = d.classification.confidence,
            sig = esc_html(&sig),
            desc = esc_html(&describe(d)),
            path = esc_html(&d.file_path),
            sha = esc_html(&d.sha256),
            yara = yara,
            reason = esc_html(&d.severity_reasoning.summary),
        ));
    }
    if det_rows.is_empty() {
        det_rows = "<div class='card'>No threats were detected during this scan.</div>".to_string();
    }

    let mut startup_rows = String::new();
    for s in &record.startup_audit {
        startup_rows.push_str(&format!(
            "<tr>
              <td>{name}</td>
              <td>{source}</td>
              <td class='mono'>{cmd}</td>
              <td>{status}</td>
            </tr>",
            name = esc_html(&s.name),
            source = esc_html(&s.source),
            cmd = esc_html(&s.command),
            status = if s.suspicious {
                format!("Suspicious: {}", esc_html(&s.flags.join("; ")))
            } else {
                "Normal".to_string()
            }
        ));
    }

    format!(
        "<!doctype html>
<html lang='en'>
<head>
<meta charset='utf-8'/>
<title>Vigil Scan Report — {id}</title>
<style>
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.5; }}
  .wrap {{ max-width: 980px; margin: 0 auto; }}
  h1 {{ margin: 0 0 4px; color: #38bdf8; font-size: 26px; }}
  h2 {{ margin: 28px 0 12px; font-size: 18px; border-bottom: 1px solid #1e293b; padding-bottom: 6px; }}
  .sub {{ color: #94a3b8; font-size: 13px; margin-bottom: 20px; }}
  .stats {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }}
  .stat {{ background: #111829; border: 1px solid #1e293b; border-radius: 10px; padding: 14px; }}
  .stat .k {{ font-size: 11px; color: #94a3b8; text-transform: uppercase; }}
  .stat .v {{ font-size: 20px; font-weight: 700; margin-top: 4px; }}
  .card {{ background: #111829; border: 1px solid #1e293b; border-radius: 10px; padding: 16px; margin-bottom: 12px; }}
  .row {{ display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }}
  .badge {{ font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 6px; background: #1e293b; }}
  .sev-critical {{ background: #4c0519; color: #fda4af; }}
  .sev-high {{ background: #431407; color: #fdba74; }}
  .sev-medium {{ background: #451a03; color: #fcd34d; }}
  .sev-low {{ background: #083344; color: #67e8f9; }}
  .cls {{ background: #1e1b4b; color: #c7d2fe; }}
  .sig {{ background: #0f172a; color: #94a3b8; }}
  .mono {{ font-family: Consolas, monospace; font-size: 12px; color: #cbd5e1; word-break: break-all; }}
  .meta, .reason {{ font-size: 12.5px; color: #94a3b8; margin-top: 6px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; background: #111829; border: 1px solid #1e293b; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid #1e293b; }}
  th {{ color: #94a3b8; text-transform: uppercase; font-size: 11px; }}
  @media print {{ body {{ background: #ffffff; color: #0f172a; }} .card, .stat, table {{ background: #f8fafc; border-color: #cbd5e1; }} .mono, .meta, .reason {{ color: #334155; }} }}
</style>
</head>
<body>
<div class='wrap'>
  <h1>Vigil Scan Report</h1>
  <div class='sub'>Scan-Only Static Analysis · Mode: {mode} · Completed: {done} · Target: {target}{scope}</div>
  <div class='stats'>
    <div class='stat'><div class='k'>Files Scanned</div><div class='v'>{files}</div></div>
    <div class='stat'><div class='k'>Threats Found</div><div class='v'>{threats}</div></div>
    <div class='stat'><div class='k'>Allowlisted</div><div class='v'>{suppressed}</div></div>
    <div class='stat'><div class='k'>Duration</div><div class='v'>{dur} ms</div></div>
  </div>
  <h2>Detections ({threats})</h2>
  {det_rows}
  <h2>Startup / Persistence Audit ({startup_count})</h2>
  {startup_section}
</div>
</body>
</html>",
        id = esc_html(&record.id),
        mode = esc_html(&record.scan_mode),
        done = esc_html(&record.completed_at),
        target = esc_html(&record.target_path),
        scope = if record.scan_mode == "full" { format!("<br>Scope: {}", esc_html(crate::scanner::FULL_SCAN_SCOPE_NOTE)) } else { String::new() },
        files = record.files_scanned,
        threats = record.threats_found,
        suppressed = record.suppressed_count,
        dur = record.duration_ms,
        det_rows = det_rows,
        startup_count = record.startup_audit.len(),
        startup_section = if startup_rows.is_empty() {
            "<div class='card'>No startup audit entries recorded for this scan.</div>".to_string()
        } else {
            format!(
                "<table><thead><tr><th>Name</th><th>Source</th><th>Command</th><th>Audit Status</th></tr></thead><tbody>{}</tbody></table>",
                startup_rows
            )
        }
    )
}

pub fn generate_pdf_report(record: &ScanRecord) -> Vec<u8> {
    let mut lines: Vec<(String, bool)> = Vec::new();
    lines.push(("VIGIL — SCAN-ONLY SECURITY REPORT".to_string(), true));
    lines.push((
        format!(
            "Scan ID: {}  |  Mode: {}  |  Completed: {}",
            record.id, record.scan_mode, record.completed_at
        ),
        false,
    ));
    lines.push((format!("Target: {}", record.target_path), false));
    if record.scan_mode == "full" {
        lines.push((format!("Scope: {}", crate::scanner::FULL_SCAN_SCOPE_NOTE), false));
    }
    lines.push((
        format!(
            "Files Scanned: {}  |  Threats Found: {}  |  Allowlisted: {}  |  Duration: {} ms",
            record.files_scanned, record.threats_found, record.suppressed_count, record.duration_ms
        ),
        false,
    ));
    lines.push((String::new(), false));
    lines.push((format!("DETECTIONS ({})", record.detections.len()), true));

    if record.detections.is_empty() {
        lines.push(("No threats detected during this scan.".to_string(), false));
    } else {
        for (idx, d) in record.detections.iter().enumerate() {
            let fam = d
                .classification
                .family
                .as_deref()
                .map(|f| format!(" ({})", f))
                .unwrap_or_default();
            let sig = sig_label(d.signature.status, d.signature.signer.as_deref());
            lines.push((
                format!(
                    "{}. [{}] {}{} ({}%) — {}",
                    idx + 1,
                    d.severity.display_label().to_ascii_uppercase(),
                    d.classification.kind.display_label(),
                    fam,
                    d.classification.confidence,
                    d.file_name
                ),
                true,
            ));
            for w in wrap_text(&format!("Path: {}", d.file_path), 92) {
                lines.push((w, false));
            }
            lines.push((format!("SHA-256: {}  |  Signature: {}", d.sha256, sig), false));
            if !d.classification.yara_rules.is_empty() {
                lines.push((
                    format!("YARA Rules: {}", d.classification.yara_rules.join(", ")),
                    false,
                ));
            }
            for w in wrap_text(&format!("Description: {}", describe(d)), 92) {
                lines.push((w, false));
            }
            for w in wrap_text(&format!("Reasoning: {}", d.severity_reasoning.summary), 92) {
                lines.push((w, false));
            }
            lines.push((String::new(), false));
        }
    }

    lines.push((
        format!("STARTUP / PERSISTENCE AUDIT ({})", record.startup_audit.len()),
        true,
    ));
    if record.startup_audit.is_empty() {
        lines.push(("No startup items audited in this scan.".to_string(), false));
    } else {
        for s in &record.startup_audit {
            let status = if s.suspicious {
                format!("SUSPICIOUS: {}", s.flags.join("; "))
            } else {
                "Normal".to_string()
            };
            for w in wrap_text(&format!("- {} [{}]: {}", s.name, s.source, status), 92) {
                lines.push((w, false));
            }
        }
    }

    build_pdf_document(&lines)
}

fn wrap_text(text: &str, max_chars: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if current.len() + word.len() + 1 > max_chars && !current.is_empty() {
            out.push(current);
            current = word.to_string();
        } else {
            if !current.is_empty() {
                current.push(' ');
            }
            current.push_str(word);
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

fn pdf_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let c = if ch.is_ascii() { ch } else { '?' };
        match c {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            _ if c.is_ascii_control() => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

fn build_pdf_document(lines: &[(String, bool)]) -> Vec<u8> {
    const LINES_PER_PAGE: usize = 48;
    let chunks: Vec<&[(String, bool)]> = if lines.is_empty() {
        vec![&[]]
    } else {
        lines.chunks(LINES_PER_PAGE).collect()
    };

    let mut objects: Vec<String> = Vec::new();
    let page_ids: Vec<usize> = (0..chunks.len()).map(|i| 5 + i * 2).collect();

    objects.push("<< /Type /Catalog /Pages 2 0 R >>".to_string());
    let kids = page_ids
        .iter()
        .map(|id| format!("{} 0 R", id))
        .collect::<Vec<_>>()
        .join(" ");
    objects.push(format!(
        "<< /Type /Pages /Kids [{}] /Count {} >>",
        kids,
        page_ids.len()
    ));
    objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string());
    objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>".to_string());

    for (idx, chunk) in chunks.iter().enumerate() {
        let content_id = 6 + idx * 2;
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {} 0 R >>",
            content_id
        ));

        let mut stream = String::from("BT\n");
        let mut y = 750i32;
        for (line, bold) in *chunk {
            let font = if *bold { "/F2 10.5 Tf" } else { "/F1 9 Tf" };
            stream.push_str(&format!(
                "{} 1 0 0 1 42 {} Tm ({}) Tj\n",
                font,
                y,
                pdf_escape(line)
            ));
            y -= 14;
        }
        stream.push_str(&format!(
            "/F1 8 Tf 1 0 0 1 42 28 Tm (Vigil Scan-Only Report — Page {} of {}) Tj\nET\n",
            idx + 1,
            chunks.len()
        ));
        objects.push(format!(
            "<< /Length {} >>\nstream\n{}endstream",
            stream.len(),
            stream
        ));
    }

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets = vec![0usize];
    for (i, obj) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n{}\nendobj\n", i + 1, obj).as_bytes());
    }

    let xref_offset = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for off in offsets.iter().skip(1) {
        pdf.extend_from_slice(format!("{:010} 00000 n \n", off).as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
            objects.len() + 1,
            xref_offset
        )
        .as_bytes(),
    );
    pdf
}

fn describe(d: &crate::models::Detection) -> String {
    match &d.deletion {
        Some(x) => format!("[{} at {}] {}", x.status, x.at, d.description),
        None => d.description.clone(),
    }
}
