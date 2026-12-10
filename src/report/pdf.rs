use std::fs::File;
use std::io::BufWriter;
use std::path::Path;

use anyhow::{Context, Result};
use printpdf::path::{PaintMode, WindingOrder};
use printpdf::{
    BuiltinFont, Color, Mm, PdfDocument, PdfDocumentReference, PdfLayerIndex, PdfPageIndex, Point,
    Polygon, Rgb,
};

use crate::model::{format_bytes, ScanReport};

const PAGE_WIDTH: Mm = Mm(210.0);
const PAGE_HEIGHT: Mm = Mm(297.0);
const MARGIN_X: f32 = 15.0;
const MARGIN_Y: f32 = 15.0;
const LINE_HEIGHT: f32 = 5.0;
const TABLE_WIDTH: f32 = 180.0;
const ROW_HEIGHT: f32 = 6.5;
const CELL_PAD_X: f32 = 1.5;
const CELL_PAD_Y: f32 = 1.8;

struct PdfWriter {
    doc: PdfDocumentReference,
    pages: Vec<(PdfPageIndex, PdfLayerIndex)>,
    font: printpdf::IndirectFontRef,
    font_bold: printpdf::IndirectFontRef,
    y: f32,
}

impl PdfWriter {
    fn new(title: &str) -> Result<Self> {
        let (doc, page, layer) = PdfDocument::new(title, PAGE_WIDTH, PAGE_HEIGHT, "Layer");
        let font = doc.add_builtin_font(BuiltinFont::Helvetica)?;
        let font_bold = doc.add_builtin_font(BuiltinFont::HelveticaBold)?;
        Ok(Self {
            doc,
            pages: vec![(page, layer)],
            font,
            font_bold,
            y: PAGE_HEIGHT.0 - MARGIN_Y,
        })
    }

    fn new_page(&mut self) {
        let (page, layer) = self.doc.add_page(PAGE_WIDTH, PAGE_HEIGHT, "Layer");
        self.pages.push((page, layer));
        self.y = PAGE_HEIGHT.0 - MARGIN_Y;
    }

    fn ensure(&mut self, needed: f32) {
        if self.y - needed < MARGIN_Y {
            self.new_page();
        }
    }

    fn current_layer(&self) -> printpdf::PdfLayerReference {
        let (page, layer) = *self.pages.last().unwrap();
        self.doc.get_page(page).get_layer(layer)
    }

    fn heading(&mut self, text: &str) {
        self.ensure(8.0);
        self.current_layer()
            .use_text(text, 13.0, Mm(MARGIN_X), Mm(self.y), &self.font_bold);
        self.y -= 7.0;
    }

    fn line(&mut self, text: &str, size: f32, bold: bool) {
        for chunk in wrap_text(text, 96) {
            self.ensure(LINE_HEIGHT);
            let font = if bold { &self.font_bold } else { &self.font };
            self.current_layer()
                .use_text(&chunk, size, Mm(MARGIN_X), Mm(self.y), font);
            self.y -= LINE_HEIGHT;
        }
    }

    fn spacer(&mut self) {
        self.y -= 2.5;
    }

    fn fill_rect(&self, x: f32, y_bottom: f32, w: f32, h: f32, color: Color) {
        let layer = self.current_layer();
        layer.set_fill_color(color);
        layer.set_outline_color(Color::Rgb(Rgb::new(0.55, 0.58, 0.62, None)));
        layer.set_outline_thickness(0.3);
        let points = vec![
            (Point::new(Mm(x), Mm(y_bottom)), false),
            (Point::new(Mm(x), Mm(y_bottom + h)), false),
            (Point::new(Mm(x + w), Mm(y_bottom + h)), false),
            (Point::new(Mm(x + w), Mm(y_bottom)), false),
        ];
        layer.add_polygon(Polygon {
            rings: vec![points],
            mode: PaintMode::FillStroke,
            winding_order: WindingOrder::NonZero,
        });
    }

    /// Draw a table with distinct header background and spaced columns.
    fn table(&mut self, headers: &[&str], col_widths: &[f32], rows: &[Vec<String>], font_size: f32) {
        debug_assert_eq!(headers.len(), col_widths.len());
        let total: f32 = col_widths.iter().sum();
        let scale = if (total - TABLE_WIDTH).abs() > 0.01 {
            TABLE_WIDTH / total
        } else {
            1.0
        };
        let widths: Vec<f32> = col_widths.iter().map(|w| w * scale).collect();

        // Header
        self.ensure(ROW_HEIGHT + 1.0);
        let header_bottom = self.y - ROW_HEIGHT;
        self.fill_rect(
            MARGIN_X,
            header_bottom,
            TABLE_WIDTH,
            ROW_HEIGHT,
            Color::Rgb(Rgb::new(0.22, 0.28, 0.35, None)),
        );
        self.draw_row_text(headers, &widths, header_bottom, font_size, true, true);
        self.y = header_bottom;

        // Body rows (alternating fill so they don't blend with header)
        for (i, row) in rows.iter().enumerate() {
            self.ensure(ROW_HEIGHT);
            let bottom = self.y - ROW_HEIGHT;
            let fill = if i % 2 == 0 {
                Color::Rgb(Rgb::new(0.96, 0.97, 0.98, None))
            } else {
                Color::Rgb(Rgb::new(1.0, 1.0, 1.0, None))
            };
            self.fill_rect(MARGIN_X, bottom, TABLE_WIDTH, ROW_HEIGHT, fill);
            let cells: Vec<&str> = row.iter().map(|s| s.as_str()).collect();
            self.draw_row_text(&cells, &widths, bottom, font_size, false, false);
            self.y = bottom;
        }
        self.y -= 2.0;
    }

    fn draw_row_text(
        &self,
        cells: &[&str],
        widths: &[f32],
        row_bottom: f32,
        font_size: f32,
        bold: bool,
        header: bool,
    ) {
        let layer = self.current_layer();
        if header {
            layer.set_fill_color(Color::Rgb(Rgb::new(1.0, 1.0, 1.0, None)));
        } else {
            layer.set_fill_color(Color::Rgb(Rgb::new(0.1, 0.1, 0.1, None)));
        }
        let font = if bold { &self.font_bold } else { &self.font };
        let text_y = row_bottom + CELL_PAD_Y;
        let mut x = MARGIN_X + CELL_PAD_X;
        for (cell, w) in cells.iter().zip(widths.iter()) {
            let max_chars = chars_for_width(*w - CELL_PAD_X * 2.0, font_size);
            let text = truncate_cell(cell, max_chars);
            layer.use_text(&text, font_size, Mm(x), Mm(text_y), font);
            x += w;
        }
    }

    fn save(self, path: &Path) -> Result<()> {
        let file = File::create(path).with_context(|| format!("create {}", path.display()))?;
        self.doc
            .save(&mut BufWriter::new(file))
            .context("failed to save PDF")?;
        crate::io_protect::protect_report_file(path)?;
        Ok(())
    }
}

pub fn write_pdf(report: &ScanReport, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create output dir {}", parent.display()))?;
        }
    }

    let mut pdf = PdfWriter::new("Local Host Security Audit")?;

    pdf.heading("Local Host Security Audit Report");
    pdf.line(
        &format!(
            "Host: {} | OS: {} | Mode: {} | ASVS {} L{} (host-mapped)",
            report.hostname, report.os, report.mode, report.asvs_version, report.asvs_level
        ),
        10.0,
        false,
    );
    pdf.line(
        &format!(
            "Scanned at (UTC): {}",
            report.scanned_at.format("%Y-%m-%d %H:%M:%S")
        ),
        10.0,
        false,
    );
    pdf.line(
        &format!("Plan SHA-256: {}", report.plan_sha256),
        8.0,
        false,
    );
    if !report.disabled_checks.is_empty() {
        pdf.line(
            &format!(
                "WARNING: disabled checks: {}",
                report.disabled_checks.join(", ")
            ),
            9.0,
            true,
        );
    }
    pdf.line(
        "Scope: ASVS-mapped HOST controls (partial V1/V7/V9/V10/V14). Not a full app ASVS L1-L2 certification.",
        9.0,
        false,
    );
    pdf.line(
        "Protect this PDF (owner-restricted). Treat as sensitive security evidence (V7.3.3).",
        8.0,
        false,
    );
    pdf.spacer();

    pdf.heading("1. Summary");
    {
        let rows: Vec<Vec<String>> = report
            .severity_counts()
            .into_iter()
            .map(|(sev, count)| vec![sev.as_str().to_string(), count.to_string()])
            .collect();
        if rows.is_empty() {
            pdf.line("No findings counted.", 9.0, false);
        } else {
            pdf.table(&["Severity", "Count"], &[40.0, 40.0], &rows, 9.0);
        }
    }

    pdf.spacer();
    pdf.line("Host resources:", 10.0, true);
    match &report.memory {
        Some(mem) => {
            pdf.line(
                &format!(
                    "RAM: total {} | used {} ({:.1}%) | available {}",
                    format_bytes(mem.total_bytes),
                    format_bytes(mem.used_bytes),
                    mem.usage_percent(),
                    format_bytes(mem.available_bytes),
                ),
                9.0,
                false,
            );
        }
        None => pdf.line("RAM: (not collected)", 9.0, false),
    }
    if report.disks.is_empty() {
        pdf.line("Hard disk: (none / not collected)", 9.0, false);
    } else {
        let disk_rows: Vec<Vec<String>> = report
            .disks
            .iter()
            .map(|d| {
                vec![
                    d.mount_point.clone(),
                    d.name.clone(),
                    d.kind.clone(),
                    d.file_system.clone(),
                    format_bytes(d.total_bytes),
                    format_bytes(d.used_bytes()),
                    format_bytes(d.available_bytes),
                    format!("{:.1}%", d.usage_percent()),
                ]
            })
            .collect();
        pdf.line("Hard disk usage:", 9.0, true);
        pdf.table(
            &[
                "Mount",
                "Name",
                "Kind",
                "FS",
                "Total",
                "Used",
                "Free",
                "Usage",
            ],
            &[28.0, 28.0, 18.0, 16.0, 22.0, 22.0, 22.0, 16.0],
            &disk_rows,
            7.5,
        );
    }

    if !report.warnings.is_empty() {
        pdf.spacer();
        pdf.line("Warnings:", 10.0, true);
        for w in &report.warnings {
            pdf.line(&format!("- {w}"), 9.0, false);
        }
    }
    pdf.spacer();

    pdf.heading("2. Listening Ports Inventory");
    if report.listening_ports.is_empty() {
        pdf.line(
            "(No listening ports collected — check disabled or none found)",
            9.0,
            false,
        );
    } else {
        let port_row = |p: &crate::model::ListeningPort| -> Vec<String> {
            let pid = p
                .pid
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string());
            vec![
                p.local_address.clone(),
                p.port.to_string(),
                pid,
                p.program_name.clone(),
            ]
        };
        let headers = ["Local address", "Port", "PID", "Program"];
        let widths = [70.0, 25.0, 30.0, 55.0];

        let tcp_rows: Vec<Vec<String>> = report
            .listening_ports
            .iter()
            .filter(|p| p.protocol.eq_ignore_ascii_case("TCP"))
            .map(port_row)
            .collect();
        pdf.line(&format!("TCP ({})", tcp_rows.len()), 10.0, true);
        if tcp_rows.is_empty() {
            pdf.line("(none)", 8.0, false);
        } else {
            pdf.table(&headers, &widths, &tcp_rows, 8.0);
        }
        pdf.spacer();

        let udp_rows: Vec<Vec<String>> = report
            .listening_ports
            .iter()
            .filter(|p| p.protocol.eq_ignore_ascii_case("UDP"))
            .map(port_row)
            .collect();
        pdf.line(&format!("UDP ({})", udp_rows.len()), 10.0, true);
        if udp_rows.is_empty() {
            pdf.line("(none)", 8.0, false);
        } else {
            pdf.table(&headers, &widths, &udp_rows, 8.0);
        }
    }
    pdf.spacer();

    pdf.heading("3. Findings");
    if report.findings.is_empty() {
        pdf.line("No findings.", 9.0, false);
    } else {
        let rows: Vec<Vec<String>> = report
            .findings
            .iter()
            .map(|f| {
                vec![
                    f.severity.as_str().to_string(),
                    f.check.to_string(),
                    f.title.clone(),
                    if f.asvs_refs.is_empty() {
                        "-".to_string()
                    } else {
                        f.asvs_refs.join(", ")
                    },
                ]
            })
            .collect();
        pdf.table(
            &["Severity", "Check", "Title", "ASVS"],
            &[28.0, 40.0, 72.0, 40.0],
            &rows,
            8.0,
        );
        pdf.spacer();
        pdf.line("Finding details:", 9.0, true);
        for f in &report.findings {
            pdf.line(
                &format!("[{}] {} — {}", f.severity.as_str(), f.check, f.title),
                9.0,
                true,
            );
            pdf.line(&f.detail, 8.0, false);
            pdf.y -= 1.0;
        }
    }
    pdf.spacer();

    pdf.heading("4. Active Services");
    if report.services.is_empty() {
        pdf.line("(none / not collected)", 9.0, false);
    } else {
        let rows: Vec<Vec<String>> = report
            .services
            .iter()
            .take(200)
            .map(|s| vec![s.name.clone(), s.status.clone()])
            .collect();
        pdf.table(&["Service", "Status"], &[130.0, 50.0], &rows, 8.0);
        if report.services.len() > 200 {
            pdf.line(
                &format!("... and {} more", report.services.len() - 200),
                8.0,
                false,
            );
        }
    }
    pdf.spacer();

    pdf.heading("5. Startup Services");
    if report.startup.is_empty() {
        pdf.line("(none / not collected)", 9.0, false);
    } else {
        for (i, s) in report.startup.iter().take(200).enumerate() {
            pdf.line(&format!("{}. {}", i + 1, s.name), 9.0, true);
            pdf.line(&format!("   Source: {}", s.source), 8.0, false);
            pdf.y -= 1.0;
        }
        if report.startup.len() > 200 {
            pdf.line(
                &format!("... and {} more", report.startup.len() - 200),
                8.0,
                false,
            );
        }
    }
    pdf.spacer();

    pdf.heading("6. Running Applications (vendor signatures)");
    if report.processes.is_empty() {
        pdf.line("(none / not collected)", 9.0, false);
    } else {
        let rows: Vec<Vec<String>> = report
            .processes
            .iter()
            .take(300)
            .map(|p| {
                vec![
                    p.pid.to_string(),
                    truncate_cell(&p.name, 28),
                    truncate_cell(&p.signature_status, 12),
                    truncate_cell(
                        if p.publisher.is_empty() {
                            "-"
                        } else {
                            &p.publisher
                        },
                        36,
                    ),
                ]
            })
            .collect();
        pdf.table(
            &["PID", "Name", "Signature", "Publisher"],
            &[22.0, 48.0, 28.0, 82.0],
            &rows,
            7.5,
        );
        if report.processes.len() > 300 {
            pdf.line(
                &format!("... and {} more", report.processes.len() - 300),
                8.0,
                false,
            );
        }
    }
    pdf.spacer();

    pdf.heading("7. Firewall");
    match &report.firewall {
        Some(fw) => {
            pdf.line(&format!("Enabled: {:?}", fw.enabled), 9.0, false);
            pdf.line(
                &format!("Rule lines captured: {}", fw.rules.len()),
                9.0,
                false,
            );
            for l in fw.summary.lines().take(40) {
                pdf.line(l, 8.0, false);
            }
            for r in fw.rules.iter().take(40) {
                pdf.line(r, 8.0, false);
            }
        }
        None => pdf.line("(not collected)", 9.0, false),
    }
    pdf.save(path)
}

fn chars_for_width(width_mm: f32, font_size: f32) -> usize {
    // Helvetica ~0.5em average char width; convert pt to mm (~0.3528 mm/pt)
    let char_w = font_size * 0.3528 * 0.50;
    ((width_mm / char_w).floor() as usize).max(1)
}

fn truncate_cell(text: &str, max_chars: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_chars {
        return text.to_string();
    }
    if max_chars <= 1 {
        return "…".to_string();
    }
    chars
        .into_iter()
        .take(max_chars.saturating_sub(1))
        .collect::<String>()
        + "…"
}

fn wrap_text(text: &str, width: usize) -> Vec<String> {
    if text.is_empty() {
        return vec![String::new()];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if current.is_empty() {
            current.push_str(word);
        } else if current.len() + 1 + word.len() <= width {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(std::mem::take(&mut current));
            current = word.to_string();
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
        .into_iter()
        .flat_map(|l| {
            if l.chars().count() <= width {
                vec![l]
            } else {
                let chars: Vec<char> = l.chars().collect();
                chars
                    .chunks(width)
                    .map(|c| c.iter().collect::<String>())
                    .collect::<Vec<_>>()
            }
        })
        .collect()
}
