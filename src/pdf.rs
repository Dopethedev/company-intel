use crate::model::{DeferredDiagnostics, IdentityState, IntelRecord};
use crate::render::val_to_plain;
use crate::report::{
    FinancialSupplementData, GroupSupplementData, ReportRunContext, ReportSupplementsData,
};
use std::collections::BTreeMap;

// US Letter in PDF points (72 pt = 1 inch)
const PAGE_W: f32 = 612.0;
const PAGE_H: f32 = 792.0;
const MARGIN_X: f32 = 34.0;
const MARGIN_TOP: f32 = 32.0;
const MARGIN_BOTTOM: f32 = 46.0;
const CONTENT_W: f32 = PAGE_W - 2.0 * MARGIN_X;

#[derive(Debug, Clone, Copy)]
enum Font {
    Regular, // F1: Helvetica
    Bold,    // F2: Helvetica-Bold
    Mono,    // F3: Courier
    Italic,  // F4: Helvetica-Oblique
}

impl Font {
    fn pdf_name(self) -> &'static str {
        match self {
            Font::Regular => "/F1",
            Font::Bold => "/F2",
            Font::Mono => "/F3",
            Font::Italic => "/F4",
        }
    }

    fn avg_char_width(self, ch: char, size: f32) -> f32 {
        match self {
            Font::Mono => size * 0.60,
            Font::Regular | Font::Italic => {
                let factor = match ch {
                    'i' | 'l' | '!' | '|' | '.' | ',' | ':' | ';' | '\'' | '`' => 0.28,
                    'I' | 'j' | 'f' | 't' | 'r' | '(' | ')' | '[' | ']' | '/' | '-' => 0.34,
                    ' ' => 0.28,
                    'm' | 'w' | 'M' | 'W' | '@' | '%' | '&' => 0.80,
                    'A'..='Z' => 0.66,
                    '0'..='9' => 0.56,
                    _ => 0.53,
                };
                size * factor
            }
            Font::Bold => {
                let factor = match ch {
                    'i' | 'l' | '!' | '|' | '.' | ',' | ':' | ';' | '\'' | '`' => 0.30,
                    'I' | 'j' | 'f' | 't' | 'r' | '(' | ')' | '[' | ']' | '/' | '-' => 0.37,
                    ' ' => 0.29,
                    'm' | 'w' | 'M' | 'W' | '@' | '%' | '&' => 0.85,
                    'A'..='Z' => 0.70,
                    '0'..='9' => 0.58,
                    _ => 0.56,
                };
                size * factor
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Rgb(f32, f32, f32);

const COLOR_NAVY: Rgb = Rgb(0.078, 0.145, 0.239); // #14253D
const COLOR_INK: Rgb = Rgb(0.09, 0.11, 0.15); // #171C26
const COLOR_MUTED: Rgb = Rgb(0.34, 0.40, 0.48); // #57667A
const COLOR_LINE: Rgb = Rgb(0.84, 0.87, 0.91); // #D6DEE8
const COLOR_LIGHT_BG: Rgb = Rgb(0.965, 0.973, 0.984); // #F6F8FB
const COLOR_WHITE: Rgb = Rgb(1.0, 1.0, 1.0);

const COLOR_OK_FG: Rgb = Rgb(0.082, 0.435, 0.239); // #156F3D
const COLOR_OK_BG: Rgb = Rgb(0.906, 0.965, 0.929); // #E7F6ED
const COLOR_WARN_FG: Rgb = Rgb(0.541, 0.310, 0.0); // #8A4F00
const COLOR_WARN_BG: Rgb = Rgb(1.0, 0.957, 0.886); // #FFF4E2
const COLOR_ERR_FG: Rgb = Rgb(0.620, 0.110, 0.141); // #9E1C24
const COLOR_ERR_BG: Rgb = Rgb(0.992, 0.922, 0.925); // #FDEBEC
const COLOR_INFO_FG: Rgb = Rgb(0.078, 0.243, 0.518); // #143E84
const COLOR_INFO_BG: Rgb = Rgb(0.933, 0.957, 1.0); // #EEF4FF
const COLOR_MUTED_BG: Rgb = Rgb(0.929, 0.945, 0.961); // #EDF1F5

/// Convert UTF-8 text into WinAnsi (Windows-1252) safe bytes for PDF Base-14 Type1 strings.
fn to_winansi_escaped(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        let byte_opt: Option<u8> = match ch {
            '\r' | '\n' | '\t' => Some(b' '),
            c if (c as u32) < 0x20 || (c as u32) == 0x7F => None,
            c if (c as u32) <= 0x7E => Some(c as u8),
            // Common typography & currency mapped to WinAnsi (Windows-1252) bytes
            '\u{20AC}' => Some(0x80), // €
            '\u{201A}' => Some(0x82), // ‚
            '\u{0192}' => Some(0x83), // ƒ
            '\u{201E}' => Some(0x84), // „
            '\u{2026}' => Some(0x85), // …
            '\u{2020}' => Some(0x86), // †
            '\u{2021}' => Some(0x87), // ‡
            '\u{02C6}' => Some(0x88), // ˆ
            '\u{2030}' => Some(0x89), // ‰
            '\u{0160}' => Some(0x8A), // Š
            '\u{2039}' => Some(0x8B), // ‹
            '\u{0152}' => Some(0x8C), // Œ
            '\u{017D}' => Some(0x8E), // Ž
            '\u{2018}' => Some(0x91), // ‘
            '\u{2019}' => Some(0x92), // ’
            '\u{201C}' => Some(0x93), // “
            '\u{201D}' => Some(0x94), // ”
            '\u{2022}' => Some(0x95), // •
            '\u{2013}' => Some(0x96), // –
            '\u{2014}' => Some(0x97), // —
            '\u{02DC}' => Some(0x98), // ˜
            '\u{2122}' => Some(0x99), // ™
            '\u{0161}' => Some(0x9A), // š
            '\u{203A}' => Some(0x9B), // ›
            '\u{0153}' => Some(0x9C), // œ
            '\u{017E}' => Some(0x9E), // ž
            '\u{0178}' => Some(0x9F), // Ÿ
            '\u{00A0}' => Some(0x20), // NBSP -> space
            '\u{00A3}' => Some(0xA3), // £
            '\u{00A5}' => Some(0xA5), // ¥
            '\u{00A7}' => Some(0xA7), // §
            '\u{00A9}' => Some(0xA9), // ©
            '\u{00AE}' => Some(0xAE), // ®
            '\u{00B0}' => Some(0xB0), // °
            '\u{00B7}' => Some(0xB7), // ·
            '\u{2192}' => {
                out.push_str("->");
                continue;
            }
            '\u{2265}' => {
                out.push_str(">=");
                continue;
            }
            '\u{2264}' => {
                out.push_str("<=");
                continue;
            }
            c if (0xA1..=0xFF).contains(&(c as u32)) => Some(c as u8),
            _ => Some(b'?'),
        };
        if let Some(b) = byte_opt {
            match b {
                b'(' => out.push_str("\\("),
                b')' => out.push_str("\\)"),
                b'\\' => out.push_str("\\\\"),
                0x20..=0x7E => out.push(b as char),
                other => out.push_str(&format!("\\{:03o}", other)),
            }
        }
    }
    out
}

fn measure_text(text: &str, font: Font, size: f32) -> f32 {
    text.chars().map(|c| font.avg_char_width(c, size)).sum()
}

fn wrap_text(text: &str, font: Font, size: f32, max_width: f32) -> Vec<String> {
    let cleaned = text.replace(['\r', '\n', '\t'], " ");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return vec![String::new()];
    }
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut current_w = 0.0f32;
    let space_w = font.avg_char_width(' ', size);

    for word in trimmed.split_whitespace() {
        let word_w = measure_text(word, font, size);
        if current.is_empty() {
            if word_w <= max_width {
                current.push_str(word);
                current_w = word_w;
            } else {
                // Hard-break a single long token (e.g. URL, SHA-256, accession).
                let mut chunk = String::new();
                let mut chunk_w = 0.0f32;
                for ch in word.chars() {
                    let cw = font.avg_char_width(ch, size);
                    if !chunk.is_empty() && chunk_w + cw > max_width {
                        lines.push(chunk);
                        chunk = String::new();
                        chunk_w = 0.0;
                    }
                    chunk.push(ch);
                    chunk_w += cw;
                }
                current = chunk;
                current_w = chunk_w;
            }
        } else if current_w + space_w + word_w <= max_width {
            current.push(' ');
            current.push_str(word);
            current_w += space_w + word_w;
        } else {
            lines.push(current);
            if word_w <= max_width {
                current = word.to_string();
                current_w = word_w;
            } else {
                let mut chunk = String::new();
                let mut chunk_w = 0.0f32;
                for ch in word.chars() {
                    let cw = font.avg_char_width(ch, size);
                    if !chunk.is_empty() && chunk_w + cw > max_width {
                        lines.push(chunk);
                        chunk = String::new();
                        chunk_w = 0.0;
                    }
                    chunk.push(ch);
                    chunk_w += cw;
                }
                current = chunk;
                current_w = chunk_w;
            }
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn truncate_to_width(text: &str, font: Font, size: f32, max_width: f32) -> String {
    let cleaned = text.replace(['\r', '\n', '\t'], " ");
    let trimmed = cleaned.trim();
    if measure_text(trimmed, font, size) <= max_width {
        return trimmed.to_string();
    }
    let ell_w = measure_text("...", font, size);
    let mut out = String::new();
    let mut w = 0.0f32;
    for ch in trimmed.chars() {
        let cw = font.avg_char_width(ch, size);
        if w + cw + ell_w > max_width {
            break;
        }
        out.push(ch);
        w += cw;
    }
    out.push_str("...");
    out
}

struct PdfBuilder {
    pages: Vec<String>,
    cur: String,
    y: f32, // current cursor from bottom (starts near top)
    row_key_footer: String,
    doc_title: String,
}

impl PdfBuilder {
    fn new(doc_title: String, row_key_footer: String) -> Self {
        Self {
            pages: Vec::new(),
            cur: String::with_capacity(8192),
            y: PAGE_H - MARGIN_TOP,
            row_key_footer,
            doc_title,
        }
    }

    fn new_page(&mut self) {
        let finished = std::mem::take(&mut self.cur);
        self.pages.push(finished);
        self.y = PAGE_H - MARGIN_TOP;
    }

    fn ensure_space(&mut self, needed: f32) {
        if self.y - needed < MARGIN_BOTTOM {
            self.new_page();
        }
    }

    fn draw_rect_fill(&mut self, x: f32, y_bottom: f32, w: f32, h: f32, color: Rgb) {
        self.cur.push_str(&format!(
            "q {:.3} {:.3} {:.3} rg {:.2} {:.2} {:.2} {:.2} re f Q\n",
            color.0, color.1, color.2, x, y_bottom, w, h
        ));
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_rect_stroke_fill(
        &mut self,
        x: f32,
        y_bottom: f32,
        w: f32,
        h: f32,
        fill: Rgb,
        stroke: Rgb,
        line_w: f32,
    ) {
        self.cur.push_str(&format!(
            "q {:.3} {:.3} {:.3} rg {:.3} {:.3} {:.3} RG {:.2} w {:.2} {:.2} {:.2} {:.2} re B Q\n",
            fill.0, fill.1, fill.2, stroke.0, stroke.1, stroke.2, line_w, x, y_bottom, w, h
        ));
    }

    fn draw_line(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, color: Rgb, width: f32) {
        self.cur.push_str(&format!(
            "q {:.3} {:.3} {:.3} RG {:.2} w {:.2} {:.2} m {:.2} {:.2} l S Q\n",
            color.0, color.1, color.2, width, x1, y1, x2, y2
        ));
    }

    fn draw_text(&mut self, x: f32, y: f32, font: Font, size: f32, color: Rgb, text: &str) {
        let escaped = to_winansi_escaped(text);
        self.cur.push_str(&format!(
            "BT {} {:.2} Tf {:.3} {:.3} {:.3} rg 1 0 0 1 {:.2} {:.2} Tm ({}) Tj ET\n",
            font.pdf_name(),
            size,
            color.0,
            color.1,
            color.2,
            x,
            y,
            escaped
        ));
    }

    fn draw_section_heading(&mut self, title: &str, right_tag: Option<&str>) {
        self.ensure_space(26.0);
        self.y -= 6.0;
        self.draw_text(MARGIN_X, self.y - 10.0, Font::Bold, 9.5, COLOR_NAVY, title);
        if let Some(tag) = right_tag {
            let tw = measure_text(tag, Font::Bold, 7.2);
            self.draw_text(
                MARGIN_X + CONTENT_W - tw,
                self.y - 9.5,
                Font::Bold,
                7.2,
                COLOR_MUTED,
                tag,
            );
        }
        self.y -= 13.5;
        self.draw_line(
            MARGIN_X,
            self.y,
            MARGIN_X + CONTENT_W,
            self.y,
            COLOR_LINE,
            0.75,
        );
        self.y -= 6.0;
    }

    fn draw_callout(&mut self, title: &str, body: &str, bg: Rgb, border: Rgb, fg: Rgb) {
        let inner_w = CONTENT_W - 18.0;
        let full_text = if title.is_empty() {
            body.to_string()
        } else {
            format!("{title}: {body}")
        };
        let wrap_font = if title.is_empty() {
            Font::Regular
        } else {
            Font::Bold
        };
        let lines = wrap_text(&full_text, wrap_font, 8.0, inner_w);
        let box_h = (lines.len() as f32) * 10.5 + 10.0;
        self.ensure_space(box_h + 6.0);
        let y_bot = self.y - box_h;
        self.draw_rect_stroke_fill(MARGIN_X, y_bot, CONTENT_W, box_h, bg, border, 0.6);
        self.draw_rect_fill(MARGIN_X, y_bot, 3.0, box_h, border);
        let mut ty = self.y - 11.5;
        for (i, line) in lines.iter().enumerate() {
            let f = if i == 0 && !title.is_empty() {
                Font::Bold
            } else {
                Font::Regular
            };
            self.draw_text(MARGIN_X + 9.0, ty, f, 8.0, fg, line);
            ty -= 10.5;
        }
        self.y = y_bot - 5.0;
    }

    fn draw_table_header(&mut self, cols: &[(&str, f32)]) {
        let header_h = 16.0;
        self.ensure_space(header_h + 36.0);
        let y_bot = self.y - header_h;
        self.draw_rect_fill(MARGIN_X, y_bot, CONTENT_W, header_h, COLOR_NAVY);
        let mut cx = MARGIN_X + 4.0;
        for (label, w) in cols {
            let txt = truncate_to_width(label, Font::Bold, 7.6, (*w - 7.0).max(16.0));
            self.draw_text(cx, y_bot + 5.0, Font::Bold, 7.6, COLOR_WHITE, &txt);
            cx += *w;
        }
        self.y = y_bot;
    }

    fn draw_table_row(
        &mut self,
        cols: &[(&str, f32)],
        cells: &[(&str, Font, Rgb)],
        shaded: bool,
        max_lines_per_cell: usize,
    ) {
        let font_size = 7.6;
        let line_h = 9.6;
        let mut wrapped_cols: Vec<Vec<String>> = Vec::with_capacity(cells.len());
        let mut max_lines = 1usize;
        for (idx, (txt, font, _)) in cells.iter().enumerate() {
            let col_w = cols.get(idx).map(|c| c.1).unwrap_or(60.0);
            let mut lines = wrap_text(txt, *font, font_size, (col_w - 7.0).max(16.0));
            if lines.len() > max_lines_per_cell {
                lines.truncate(max_lines_per_cell);
                if let Some(last) = lines.last_mut() {
                    *last = truncate_to_width(
                        &format!("{last}..."),
                        *font,
                        font_size,
                        (col_w - 7.0).max(16.0),
                    );
                }
            }
            max_lines = max_lines.max(lines.len());
            wrapped_cols.push(lines);
        }
        let row_h = (max_lines as f32) * line_h + 6.5;
        if self.y - row_h < MARGIN_BOTTOM {
            self.new_page();
            self.draw_table_header(cols);
        }
        let y_bot = self.y - row_h;
        if shaded {
            self.draw_rect_fill(MARGIN_X, y_bot, CONTENT_W, row_h, COLOR_LIGHT_BG);
        }
        let mut cx = MARGIN_X + 4.0;
        for (idx, lines) in wrapped_cols.iter().enumerate() {
            let col_w = cols.get(idx).map(|c| c.1).unwrap_or(60.0);
            let (_, font, color) = cells[idx];
            let mut ty = self.y - 10.0;
            for line in lines {
                self.draw_text(cx, ty, font, font_size, color, line);
                ty -= line_h;
            }
            cx += col_w;
        }
        self.draw_line(
            MARGIN_X,
            y_bot,
            MARGIN_X + CONTENT_W,
            y_bot,
            COLOR_LINE,
            0.4,
        );
        self.y = y_bot;
    }

    fn finish(mut self) -> Vec<u8> {
        let last = std::mem::take(&mut self.cur);
        self.pages.push(last);
        let total_pages = self.pages.len();

        // Stamp provenance footer & page number onto every page.
        let mut final_pages: Vec<String> = Vec::with_capacity(total_pages);
        for (idx, mut stream) in self.pages.into_iter().enumerate() {
            let page_num = idx + 1;
            let footer_y_line = 36.0;
            stream.push_str(&format!(
                "q {:.3} {:.3} {:.3} RG 0.6 w {:.2} {:.2} m {:.2} {:.2} l S Q\n",
                COLOR_LINE.0,
                COLOR_LINE.1,
                COLOR_LINE.2,
                MARGIN_X,
                footer_y_line,
                MARGIN_X + CONTENT_W,
                footer_y_line
            ));
            let left1 = truncate_to_width(
                &format!(
                    "Canonical key: {}  |  Generated locally offline by Company Intel (no vendor list uploaded)",
                    self.row_key_footer
                ),
                Font::Regular,
                6.8,
                CONTENT_W - 60.0,
            );
            let right1 = format!("Page {page_num} of {total_pages}");
            let rw = measure_text(&right1, Font::Bold, 6.8);
            stream.push_str(&format!(
                "BT /F1 6.80 Tf {:.3} {:.3} {:.3} rg 1 0 0 1 {:.2} 26.00 Tm ({}) Tj ET\n",
                COLOR_MUTED.0,
                COLOR_MUTED.1,
                COLOR_MUTED.2,
                MARGIN_X,
                to_winansi_escaped(&left1)
            ));
            stream.push_str(&format!(
                "BT /F2 6.80 Tf {:.3} {:.3} {:.3} rg 1 0 0 1 {:.2} 26.00 Tm ({}) Tj ET\n",
                COLOR_MUTED.0,
                COLOR_MUTED.1,
                COLOR_MUTED.2,
                MARGIN_X + CONTENT_W - rw,
                to_winansi_escaped(&right1)
            ));
            let left2 = "Bundle integrity verifies internal hash consistency only; does not independently authenticate external source truth.";
            stream.push_str(&format!(
                "BT /F4 6.50 Tf {:.3} {:.3} {:.3} rg 1 0 0 1 {:.2} 17.00 Tm ({}) Tj ET\n",
                COLOR_MUTED.0,
                COLOR_MUTED.1,
                COLOR_MUTED.2,
                MARGIN_X,
                to_winansi_escaped(left2)
            ));
            final_pages.push(stream);
        }

        serialize_pdf_1_4(&self.doc_title, &final_pages)
    }
}

fn serialize_pdf_1_4(title: &str, page_streams: &[String]) -> Vec<u8> {
    // Object layout:
    // 1: Catalog
    // 2: Pages
    // 3: Font F1 (Helvetica)
    // 4: Font F2 (Helvetica-Bold)
    // 5: Font F3 (Courier)
    // 6: Font F4 (Helvetica-Oblique)
    // 7: Info dict
    // For each page i in 0..N:
    //   8 + 2*i: Page object
    //   9 + 2*i: Content stream object
    let n = page_streams.len();
    let total_objs = 7 + 2 * n;
    let mut out: Vec<u8> = Vec::with_capacity(16 * 1024);
    out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

    let mut offsets: Vec<usize> = vec![0; total_objs + 1];

    let push_obj = |buf: &mut Vec<u8>, offs: &mut [usize], id: usize, body: &[u8]| {
        offs[id] = buf.len();
        buf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        buf.extend_from_slice(body);
        buf.extend_from_slice(b"\nendobj\n");
    };

    push_obj(
        &mut out,
        &mut offsets,
        1,
        b"<< /Type /Catalog /Pages 2 0 R >>",
    );

    let kids: Vec<String> = (0..n).map(|i| format!("{} 0 R", 8 + 2 * i)).collect();
    let pages_body = format!("<< /Type /Pages /Kids [{}] /Count {} >>", kids.join(" "), n);
    push_obj(&mut out, &mut offsets, 2, pages_body.as_bytes());

    push_obj(
        &mut out,
        &mut offsets,
        3,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
    );
    push_obj(
        &mut out,
        &mut offsets,
        4,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
    );
    push_obj(
        &mut out,
        &mut offsets,
        5,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>",
    );
    push_obj(
        &mut out,
        &mut offsets,
        6,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Oblique /Encoding /WinAnsiEncoding >>",
    );

    let info_body = format!(
        "<< /Title ({}) /Creator (Company Intel Offline Sign-Off Brief) /Producer (Company Intel {}) >>",
        to_winansi_escaped(&title.replace(['\u{2014}', '\u{2013}'], "-")),
        crate::config::APP_VERSION
    );
    push_obj(&mut out, &mut offsets, 7, info_body.as_bytes());

    for (i, stream) in page_streams.iter().enumerate() {
        let page_id = 8 + 2 * i;
        let content_id = 9 + 2 * i;
        let page_body = format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {:.0} {:.0}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >> >> /Contents {} 0 R >>",
            PAGE_W, PAGE_H, content_id
        );
        push_obj(&mut out, &mut offsets, page_id, page_body.as_bytes());

        let bytes = stream.as_bytes();
        let mut content_body = Vec::with_capacity(bytes.len() + 64);
        content_body
            .extend_from_slice(format!("<< /Length {} >>\nstream\n", bytes.len()).as_bytes());
        content_body.extend_from_slice(bytes);
        content_body.extend_from_slice(b"\nendstream");
        push_obj(&mut out, &mut offsets, content_id, &content_body);
    }

    let xref_offset = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", total_objs + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for off in offsets.iter().skip(1) {
        out.extend_from_slice(format!("{:010} 00000 n \n", off).as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info 7 0 R >>\nstartxref\n{}\n%%EOF\n",
            total_objs + 1,
            xref_offset
        )
        .as_bytes(),
    );
    out
}

fn format_run_counts_plain(ctx: &ReportRunContext) -> Option<String> {
    let total = ctx.total_rows?;
    let mut parts = Vec::new();
    if let Some(done) = ctx.completed_rows {
        parts.push(format!("{done}/{total} rows completed"));
    } else {
        parts.push(format!("{total} total rows"));
    }
    if let Some(def) = ctx.deferred_rows {
        parts.push(format!("{def} deferred"));
    }
    if let Some(pend) = ctx.pending_rows {
        parts.push(format!("{pend} pending"));
    }
    Some(parts.join(", "))
}

fn render_financial_supplement_pdf(pdf: &mut PdfBuilder, fin: &FinancialSupplementData) {
    let s = &fin.summary;
    let m = &fin.meta;
    pdf.draw_section_heading(
        "SEC Annual Financials (Separately Supplied Local File)",
        Some(&m.identifier),
    );
    let meta_line = format!(
        "File: {} ({} bytes)  |  SHA-256: {}  |  {}",
        m.filename,
        m.bytes,
        &m.sha256[..m.sha256.len().min(16)],
        m.scope_note
    );
    let meta_lines = wrap_text(&meta_line, Font::Italic, 7.2, CONTENT_W);
    for l in &meta_lines {
        pdf.ensure_space(10.0);
        pdf.draw_text(MARGIN_X, pdf.y - 8.0, Font::Italic, 7.2, COLOR_MUTED, l);
        pdf.y -= 9.5;
    }
    pdf.y -= 3.0;

    if !s.disputed_facts.is_empty() {
        let mut labels = Vec::new();
        for d in &s.disputed_facts {
            labels.push(format!(
                "{} ending {} ({}, filed {}) — DISPUTED / WITHHELD",
                d.metric, d.end_date, d.unit, d.filed_date
            ));
        }
        pdf.draw_callout(
            "Disputed financial period(s) withheld",
            &format!(
                "Equal-rank SEC observations disagreed; conflicting amounts are intentionally omitted. {}",
                labels.join("; ")
            ),
            COLOR_ERR_BG,
            COLOR_ERR_FG,
            COLOR_ERR_FG,
        );
    }

    if !s.facts.is_empty() {
        let mut growth_map: BTreeMap<(&str, &str, &str), String> = BTreeMap::new();
        for g in s.growth.iter().chain(s.snapshot_changes.iter()) {
            let txt = if let Some(ref pct) = g.growth_pct {
                format!("{pct}% vs {}", g.from_end_date)
            } else {
                format!(
                    "withheld ({})",
                    g.withheld_reason.as_deref().unwrap_or("incomparable")
                )
            };
            growth_map.insert((&g.metric, &g.unit, &g.to_end_date), txt);
        }
        let cols = [
            ("Metric", 110.0),
            ("Period", 105.0),
            ("Exact Value", 105.0),
            ("YoY / Change", 115.0),
            ("Form & Filed Date", 105.0),
        ];
        pdf.draw_table_header(&cols);
        for (idx, f) in s.facts.iter().take(12).enumerate() {
            let period = if f.period_type == "instant" {
                format!("As of {}", f.end_date)
            } else if let Some(ref st) = f.start_date {
                format!("{st} -> {}", f.end_date)
            } else {
                format!("Ending {}", f.end_date)
            };
            let val = format!("{} {}", f.value, f.unit);
            let yoy = growth_map
                .get(&(f.metric.as_str(), f.unit.as_str(), f.end_date.as_str()))
                .cloned()
                .unwrap_or_else(|| "-".to_string());
            let filed = format!(
                "{}{} ({})",
                f.form,
                if f.is_amendment { " [AMENDED]" } else { "" },
                f.filed_date
            );
            pdf.draw_table_row(
                &cols,
                &[
                    (&f.metric, Font::Bold, COLOR_INK),
                    (&period, Font::Regular, COLOR_INK),
                    (&val, Font::Mono, COLOR_INK),
                    (&yoy, Font::Regular, COLOR_MUTED),
                    (&filed, Font::Regular, COLOR_INK),
                ],
                idx % 2 == 1,
                2,
            );
        }
        pdf.y -= 4.0;
    }
}

fn render_group_supplement_pdf(pdf: &mut PdfBuilder, grp: &GroupSupplementData) {
    let v = &grp.view;
    pdf.draw_section_heading(
        "Group / Parent Evidence (GLEIF Level 2 Local Attachment)",
        Some(&v.lei),
    );
    let mut rows: Vec<(String, String, String)> = Vec::new();
    let fmt_parents = |parents: &[crate::sources::gleif_l2::GleifRelationship],
                       role_exc_cat: &str|
     -> (String, String) {
        if !parents.is_empty() {
            let vals: Vec<String> = parents
                .iter()
                .take(3)
                .map(|r| format!("{} ({})", r.parent_lei, r.relationship_status))
                .collect();
            let dates = parents
                .first()
                .map(|r| match (r.start_date.as_deref(), r.end_date.as_deref()) {
                    (Some(a), Some(b)) => format!("GLEIF L2 | {a} -> {b}"),
                    (Some(a), None) => format!("GLEIF L2 | from {a}"),
                    (None, Some(b)) => format!("GLEIF L2 | until {b}"),
                    (None, None) => "GLEIF L2 | dates unreported".to_string(),
                })
                .unwrap_or_else(|| "GLEIF L2".to_string());
            (vals.join("; "), dates)
        } else {
            let matching_excs: Vec<&str> = v
                .exceptions
                .iter()
                .filter(|e| e.exception_category == role_exc_cat)
                .map(|e| e.exception_reason.as_str())
                .collect();
            if !matching_excs.is_empty() {
                (
                    format!("Reporting exception: {}", matching_excs.join(", ")),
                    "GLEIF Exceptions".to_string(),
                )
            } else {
                (
                    "Unknown — none confirmed in supplied file".to_string(),
                    "-".to_string(),
                )
            }
        }
    };
    let (dp_val, dp_src) = fmt_parents(&v.direct_parents, "DIRECT_ACCOUNTING_CONSOLIDATION_PARENT");
    let (up_val, up_src) = fmt_parents(
        &v.ultimate_parents,
        "ULTIMATE_ACCOUNTING_CONSOLIDATION_PARENT",
    );
    rows.push(("Direct Accounting Parent".to_string(), dp_val, dp_src));
    rows.push(("Ultimate Accounting Parent".to_string(), up_val, up_src));
    rows.push((
        "Observed Reported Children".to_string(),
        format!(
            "{} child relationship(s) in supplied snapshot",
            v.reported_children.len()
        ),
        "GLEIF L2".to_string(),
    ));
    if let Some(ref cmp) = v.comparison {
        rows.push((
            "Snapshot Comparison".to_string(),
            format!(
                "Direct: {} | Ultimate: {}",
                cmp.direct.state, cmp.ultimate.state
            ),
            "Before -> After local files".to_string(),
        ));
    }
    let cols = [
        ("Relationship Role", 150.0),
        ("Observed Status / LEI", 250.0),
        ("Source & Dates", 140.0),
    ];
    pdf.draw_table_header(&cols);
    for (i, (role, val, src)) in rows.iter().enumerate() {
        pdf.draw_table_row(
            &cols,
            &[
                (role, Font::Bold, COLOR_INK),
                (val, Font::Regular, COLOR_INK),
                (src, Font::Regular, COLOR_MUTED),
            ],
            i % 2 == 1,
            2,
        );
    }
    let note_files: Vec<String> = grp
        .files
        .iter()
        .map(|(k, m)| {
            format!(
                "{k}={} (sha256:{}...)",
                m.filename,
                &m.sha256[..m.sha256.len().min(12)]
            )
        })
        .collect();
    if !note_files.is_empty() {
        let note = format!(
            "Attachments: {} — Accounting-consolidation links only (not beneficial ownership).",
            note_files.join("; ")
        );
        for l in wrap_text(&note, Font::Italic, 7.0, CONTENT_W) {
            pdf.ensure_space(9.5);
            pdf.draw_text(MARGIN_X, pdf.y - 8.5, Font::Italic, 7.0, COLOR_MUTED, &l);
            pdf.y -= 9.5;
        }
    }
    pdf.y -= 4.0;
}

/// Render a clean, standalone 1-page (or cleanly paginated) PDF 1.4 compliance sign-off brief.
/// Zero external libraries or browsers required; strictly preserves accepted/withheld/paused/synthetic rules.
#[allow(clippy::too_many_arguments)]
pub fn render_company_signoff_pdf(
    run_id: &str,
    row_index: u64,
    row_id: &str,
    row_key: &str,
    row_status: &str,
    record: Option<&IntelRecord>,
    deferred: Option<&DeferredDiagnostics>,
    synthetic_or_replay: bool,
    source_label: &str,
    run_ctx: &ReportRunContext,
    supplements: Option<&ReportSupplementsData>,
) -> Vec<u8> {
    let is_done = row_status == "done" && record.is_some();
    let is_synth = synthetic_or_replay
        || record.is_some_and(|r| r.synthetic_demo)
        || deferred.is_some_and(|d| d.synthetic_demo);

    let (title, title_tag, badge_label, badge_fg, badge_bg, retrieval_label) =
        if let Some(rec) = record.filter(|_| is_done) {
            let accepted = rec.identity_state.is_accepted();
            let (display_title, tag) = if accepted {
                if let Some(ln) = rec
                    .fields
                    .get("legal_name")
                    .map(|e| val_to_plain(&e.value))
                    .filter(|s| !s.is_empty())
                {
                    let t = if rec.identity_state == IdentityState::UserSelected {
                        Some("Manually selected")
                    } else {
                        None
                    };
                    (ln, t)
                } else if let Some(fn_name) = rec
                    .fields
                    .get("filer_name")
                    .map(|e| val_to_plain(&e.value))
                    .filter(|s| !s.is_empty())
                {
                    (fn_name, Some("SEC filer name (not registry legal name)"))
                } else {
                    (
                        "Accepted company (legal name unavailable)".to_string(),
                        None,
                    )
                }
            } else {
                let q = rec
                    .input
                    .name
                    .as_deref()
                    .or(rec.input.domain.as_deref())
                    .or(rec.input.lei.as_deref())
                    .or(rec.input.cik.as_deref())
                    .or(rec.input.number.as_deref())
                    .unwrap_or(row_id);
                (format!("Identity withheld — {q}"), None)
            };
            let (lbl, fg, bg) = match rec.identity_state {
                IdentityState::Verified => ("VERIFIED", COLOR_OK_FG, COLOR_OK_BG),
                IdentityState::UserSelected => ("USER SELECTED", COLOR_OK_FG, COLOR_OK_BG),
                IdentityState::Review => ("NEEDS REVIEW", COLOR_WARN_FG, COLOR_WARN_BG),
                IdentityState::Conflict => ("CONFLICT", COLOR_ERR_FG, COLOR_ERR_BG),
                IdentityState::Unresolved => ("UNRESOLVED", COLOR_MUTED, COLOR_MUTED_BG),
            };
            (
                display_title,
                tag,
                lbl,
                fg,
                bg,
                rec.retrieval_state.as_str().to_string(),
            )
        } else if row_status == "deferred" {
            (
                "Paused row — identity not completed".to_string(),
                None,
                "PAUSED / DEFERRED",
                COLOR_WARN_FG,
                COLOR_WARN_BG,
                "deferred".to_string(),
            )
        } else {
            (
                "Pending row — not yet processed".to_string(),
                None,
                "PAUSED / PENDING",
                COLOR_WARN_FG,
                COLOR_WARN_BG,
                "deferred".to_string(),
            )
        };

    let mut pdf = PdfBuilder::new(
        format!("Company Intel Sign-Off Brief — {title}"),
        row_key.to_string(),
    );

    // Top dark header bar
    let bar_h = 34.0;
    let bar_bot = pdf.y - bar_h;
    pdf.draw_rect_fill(MARGIN_X, bar_bot, CONTENT_W, bar_h, COLOR_NAVY);
    pdf.draw_text(
        MARGIN_X + 10.0,
        bar_bot + 19.0,
        Font::Bold,
        10.5,
        COLOR_WHITE,
        "COMPANY DUE-DILIGENCE SIGN-OFF BRIEF",
    );
    pdf.draw_text(
        MARGIN_X + 10.0,
        bar_bot + 7.5,
        Font::Regular,
        7.3,
        Rgb(0.76, 0.83, 0.92),
        "LOCAL / OFFLINE DELIVERABLE  |  SOURCE-BACKED FACTS & DATES",
    );

    // Status pill inside header bar (right-aligned)
    let pill_w = (measure_text(badge_label, Font::Bold, 8.2) + 18.0).max(76.0);
    let pill_x = MARGIN_X + CONTENT_W - pill_w - 8.0;
    let pill_y = bar_bot + 8.0;
    pdf.draw_rect_fill(pill_x, pill_y, pill_w, 18.0, badge_bg);
    let lbl_w = measure_text(badge_label, Font::Bold, 8.2);
    pdf.draw_text(
        pill_x + (pill_w - lbl_w) / 2.0,
        pill_y + 5.8,
        Font::Bold,
        8.2,
        badge_fg,
        badge_label,
    );
    pdf.y = bar_bot - 8.0;

    // Synthetic / Paused banners (mandatory prominence)
    if is_synth {
        pdf.draw_callout(
            "SYNTHETIC / REPLAY / SAMPLE DATA",
            "Generated from local fixture or sample inputs, not live production registry records.",
            COLOR_INFO_BG,
            COLOR_INFO_FG,
            COLOR_INFO_FG,
        );
    }
    let counts_txt = format_run_counts_plain(run_ctx);
    if !is_done {
        let suffix = counts_txt
            .as_deref()
            .map(|c| format!(" ({c})."))
            .unwrap_or_default();
        pdf.draw_callout(
            "PAUSED / INCOMPLETE SNAPSHOT",
            &format!(
                "No legal entity claims or business totals are asserted for this row until the originating run resumes and completes.{suffix}"
            ),
            COLOR_WARN_BG,
            COLOR_WARN_FG,
            COLOR_WARN_FG,
        );
    } else if !run_ctx.run_complete {
        let suffix = counts_txt
            .as_deref()
            .map(|c| format!(" Verified run counts: {c}."))
            .unwrap_or_default();
        pdf.draw_callout(
            "PAUSED RUN — INCOMPLETE SNAPSHOT",
            &format!(
                "This selected row is complete, but other rows in the batch remain unfinished.{suffix}"
            ),
            COLOR_WARN_BG,
            COLOR_WARN_FG,
            COLOR_WARN_FG,
        );
    }

    // Company title & metadata box
    let title_lines = wrap_text(&title, Font::Bold, 14.0, CONTENT_W - 12.0);
    for l in &title_lines {
        pdf.ensure_space(18.0);
        pdf.draw_text(MARGIN_X, pdf.y - 13.0, Font::Bold, 14.0, COLOR_INK, l);
        pdf.y -= 16.5;
    }
    if let Some(tag) = title_tag {
        pdf.draw_text(MARGIN_X, pdf.y - 8.0, Font::Italic, 8.0, COLOR_INFO_FG, tag);
        pdf.y -= 11.0;
    }
    let meta_str = format!(
        "Run: {run_id}  |  Row #{row_index} (ID: {row_id})  |  Retrieval: {retrieval_label}  |  Bundle: {source_label}"
    );
    for l in wrap_text(&meta_str, Font::Regular, 7.6, CONTENT_W) {
        pdf.draw_text(MARGIN_X, pdf.y - 8.5, Font::Regular, 7.6, COLOR_MUTED, &l);
        pdf.y -= 10.5;
    }
    pdf.y -= 4.0;

    if let Some(rec) = record.filter(|_| is_done) {
        let accepted = rec.identity_state.is_accepted();

        // Compact 2-column executive key card for accepted rows
        if accepted {
            let get_val = |k: &str| -> String {
                rec.fields
                    .get(k)
                    .map(|e| val_to_plain(&e.value))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "-".to_string())
            };
            let latest_obs = rec
                .fields
                .values()
                .map(|e| e.observed_at)
                .max()
                .map(|d| d.to_rfc3339().chars().take(10).collect::<String>())
                .unwrap_or_else(|| "-".to_string());
            let mut srcs: Vec<String> =
                rec.fields.values().map(|e| e.source_name.clone()).collect();
            srcs.sort();
            srcs.dedup();
            let sources_str = if srcs.is_empty() {
                "-".to_string()
            } else {
                srcs.join(", ")
            };
            let reg_id = rec
                .fields
                .get("registry_id")
                .or_else(|| rec.fields.get("company_number"))
                .map(|e| val_to_plain(&e.value))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_string());

            let jurisdiction = rec
                .fields
                .get("jurisdiction")
                .or_else(|| rec.fields.get("country"))
                .map(|e| val_to_plain(&e.value))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_string());

            let kv_rows = [
                (
                    "Country / Jurisdiction",
                    jurisdiction,
                    "LEI",
                    get_val("lei"),
                ),
                (
                    "Company Status",
                    get_val("company_status"),
                    "SEC CIK",
                    get_val("cik"),
                ),
                (
                    "Registry Number",
                    reg_id,
                    "Latest Observed Date",
                    latest_obs,
                ),
                (
                    "Supporting Sources",
                    sources_str,
                    "Acceptance Rule",
                    rec.acceptance_rule.clone(),
                ),
            ];
            let card_h = (kv_rows.len() as f32) * 14.5 + 8.0;
            pdf.ensure_space(card_h + 6.0);
            let y_bot = pdf.y - card_h;
            pdf.draw_rect_stroke_fill(
                MARGIN_X,
                y_bot,
                CONTENT_W,
                card_h,
                COLOR_LIGHT_BG,
                COLOR_LINE,
                0.6,
            );
            let half = CONTENT_W / 2.0;
            let mut ry = pdf.y - 13.0;
            for (k1, v1, k2, v2) in &kv_rows {
                pdf.draw_text(MARGIN_X + 7.0, ry, Font::Bold, 7.6, COLOR_MUTED, k1);
                let v1_t = truncate_to_width(v1, Font::Regular, 7.9, half - 108.0);
                pdf.draw_text(MARGIN_X + 102.0, ry, Font::Regular, 7.9, COLOR_INK, &v1_t);

                pdf.draw_text(MARGIN_X + half + 4.0, ry, Font::Bold, 7.6, COLOR_MUTED, k2);
                let v2_t = truncate_to_width(v2, Font::Regular, 7.9, half - 108.0);
                pdf.draw_text(
                    MARGIN_X + half + 98.0,
                    ry,
                    Font::Regular,
                    7.9,
                    COLOR_INK,
                    &v2_t,
                );
                ry -= 14.5;
            }
            pdf.y = y_bot - 5.0;
        }

        // Decision & Summary
        pdf.draw_section_heading("Decision Summary", None);
        for l in wrap_text(&rec.summary, Font::Regular, 8.3, CONTENT_W) {
            pdf.ensure_space(11.0);
            pdf.draw_text(MARGIN_X, pdf.y - 8.5, Font::Regular, 8.3, COLOR_INK, &l);
            pdf.y -= 10.8;
        }
        if let Some(ref note) = rec.review_note {
            pdf.y -= 2.0;
            let rline = format!("Reviewer note: {note}");
            for l in wrap_text(&rline, Font::Bold, 8.0, CONTENT_W) {
                pdf.ensure_space(11.0);
                pdf.draw_text(MARGIN_X, pdf.y - 8.5, Font::Bold, 8.0, COLOR_NAVY, &l);
                pdf.y -= 10.5;
            }
        }
        if let Some(ref miss) = rec.missing_information {
            pdf.y -= 3.0;
            pdf.draw_callout(
                "Missing / Recommended Next Step",
                miss,
                COLOR_WARN_BG,
                COLOR_WARN_FG,
                COLOR_WARN_FG,
            );
        }

        // Accepted Facts, Sources & Dates Table (Core compliance deliverable!)
        let fields_tag = if accepted {
            format!("{} field(s)", rec.fields.len())
        } else {
            "WITHHELD".to_string()
        };
        pdf.draw_section_heading("Verified Facts, Sources & Dates", Some(&fields_tag));
        if accepted && !rec.fields.is_empty() {
            let cols = [
                ("Field", 112.0),
                ("Value", 148.0),
                ("Source", 80.0),
                ("Date (Obs / Eff)", 116.0),
                ("Mode / Freshness", 84.0),
            ];
            pdf.draw_table_header(&cols);
            for (idx, (k, ev)) in rec.fields.iter().enumerate() {
                let val_str = if k == "open_postings" && ev.value.as_u64() == Some(0) {
                    "0 observed (complete owned board)".to_string()
                } else {
                    val_to_plain(&ev.value)
                };
                let obs_iso = ev.observed_at.to_rfc3339();
                let obs_short = obs_iso.get(..10).unwrap_or(&obs_iso);
                let date_cell = if let Some(ref eff) = ev.effective_date {
                    let eff_s = eff.get(..10).unwrap_or(eff);
                    format!("{obs_short} (eff {eff_s})")
                } else {
                    obs_short.to_string()
                };
                let mode_cell = format!("{:?} / {:?}", ev.retrieval_mode, ev.freshness);
                pdf.draw_table_row(
                    &cols,
                    &[
                        (k, Font::Mono, COLOR_NAVY),
                        (&val_str, Font::Regular, COLOR_INK),
                        (&ev.source_name, Font::Regular, COLOR_INK),
                        (&date_cell, Font::Regular, COLOR_MUTED),
                        (&mode_cell, Font::Regular, COLOR_MUTED),
                    ],
                    idx % 2 == 1,
                    3,
                );
            }
            pdf.y -= 4.0;
        } else if !accepted {
            pdf.draw_callout(
                "Legal facts withheld",
                "Identity is not accepted (review, conflict, or unresolved). No legal facts are asserted in this sign-off brief.",
                COLOR_MUTED_BG,
                COLOR_MUTED,
                COLOR_INK,
            );
        } else {
            pdf.draw_text(
                MARGIN_X,
                pdf.y - 9.0,
                Font::Italic,
                8.0,
                COLOR_MUTED,
                "No accepted fields recorded for this row.",
            );
            pdf.y -= 14.0;
        }

        // Optional local supplements (ONLY for completed accepted rows)
        if accepted {
            if let Some(supp) = supplements {
                if let Some(ref fin) = supp.financials {
                    render_financial_supplement_pdf(&mut pdf, fin);
                }
                if let Some(ref grp) = supp.groups {
                    render_group_supplement_pdf(&mut pdf, grp);
                }
            }
        }

        // Conflicts, Withheld Fields, Stale Warnings
        let has_flags = !rec.conflicts.is_empty()
            || !rec.withheld_fields.is_empty()
            || !rec.stale_warnings.is_empty()
            || !rec.competing_fields.is_empty();
        pdf.draw_section_heading(
            "Alerts, Conflicts & Caveats",
            if has_flags {
                Some("ACTION / REVIEW")
            } else {
                Some("CLEAR")
            },
        );
        if !has_flags {
            pdf.draw_callout(
                "No conflicts detected",
                "No field conflicts, withheld fields, or stale-cache warnings were observed for this row.",
                COLOR_OK_BG,
                COLOR_OK_FG,
                COLOR_OK_FG,
            );
        } else {
            if !rec.conflicts.is_empty() {
                let cols = [
                    ("Field", 84.0),
                    ("Left Source & Value", 148.0),
                    ("Right Source & Value", 148.0),
                    ("Reason", 160.0),
                ];
                pdf.draw_table_header(&cols);
                for (i, cf) in rec.conflicts.iter().enumerate() {
                    let left = format!("{}: {}", cf.left_source, cf.left_value);
                    let right = format!("{}: {}", cf.right_source, cf.right_value);
                    pdf.draw_table_row(
                        &cols,
                        &[
                            (&cf.field, Font::Mono, COLOR_ERR_FG),
                            (&left, Font::Regular, COLOR_INK),
                            (&right, Font::Regular, COLOR_INK),
                            (&cf.reason, Font::Regular, COLOR_ERR_FG),
                        ],
                        i % 2 == 1,
                        3,
                    );
                }
                pdf.y -= 4.0;
            }
            if !rec.withheld_fields.is_empty() {
                pdf.draw_callout(
                    "Withheld fields",
                    &rec.withheld_fields.join(", "),
                    COLOR_WARN_BG,
                    COLOR_WARN_FG,
                    COLOR_WARN_FG,
                );
            }
            for sw in &rec.stale_warnings {
                pdf.draw_callout(
                    "Stale notice",
                    sw,
                    COLOR_WARN_BG,
                    COLOR_WARN_FG,
                    COLOR_WARN_FG,
                );
            }
            if !rec.competing_fields.is_empty() {
                let mut parts = Vec::new();
                for (field, evs) in &rec.competing_fields {
                    let vals: Vec<String> = evs
                        .iter()
                        .take(3)
                        .map(|e| format!("{} ({})", val_to_plain(&e.value), e.source_name))
                        .collect();
                    parts.push(format!("{field}: {}", vals.join(" vs ")));
                }
                pdf.draw_callout(
                    "Competing claims",
                    &parts.join("; "),
                    COLOR_WARN_BG,
                    COLOR_WARN_FG,
                    COLOR_WARN_FG,
                );
            }
        }

        // Website observations (compact, strictly separated from legal identity)
        if let Some(ref obs) = rec.website {
            let mut bits = Vec::new();
            if let Some(ref t) = obs.title {
                bits.push(format!("Title: {t}"));
            }
            if let Some(ref u) = obs.final_url {
                bits.push(format!("URL: {u}"));
            }
            if !obs.extracted_legal_ids.is_empty() {
                let ids: Vec<String> = obs
                    .extracted_legal_ids
                    .iter()
                    .take(4)
                    .map(|i| format!("{}:{} ({})", i.registry, i.number, i.relation.as_str()))
                    .collect();
                bits.push(format!("Extracted notice IDs: {}", ids.join(", ")));
            }
            if !bits.is_empty() {
                pdf.draw_section_heading(
                    "Website Observations",
                    Some("WEBSITE ONLY — NOT LEGAL IDENTITY"),
                );
                for l in wrap_text(&bits.join("  |  "), Font::Regular, 7.8, CONTENT_W) {
                    pdf.ensure_space(10.5);
                    pdf.draw_text(MARGIN_X, pdf.y - 8.5, Font::Regular, 7.8, COLOR_MUTED, &l);
                    pdf.y -= 10.2;
                }
                pdf.y -= 3.0;
            }
        }
    } else {
        // Unfinished (deferred / pending) safe section
        let pause_msg = deferred
            .and_then(|d| d.pause_reason.as_deref())
            .unwrap_or("Run paused before this row completed.");
        let next = deferred
            .map(|d| d.next_step.as_str())
            .unwrap_or("Resume the originating SQLite run to process this row.");
        pdf.draw_section_heading("Why This Row Is Incomplete", Some("PAUSED"));
        pdf.draw_callout(
            &format!("Status: {row_status}"),
            &format!(
                "Pause reason: {pause_msg}  |  Next step: {next}  |  Provisional legal names, identifiers, and candidate lists are withheld while paused."
            ),
            COLOR_WARN_BG,
            COLOR_WARN_FG,
            COLOR_WARN_FG,
        );
    }

    // Reviewer Sign-Off Box (compact, always clean on final page)
    let sign_h = 52.0;
    pdf.ensure_space(sign_h + 10.0);
    pdf.y -= 6.0;
    let sign_bot = pdf.y - sign_h;
    pdf.draw_rect_stroke_fill(
        MARGIN_X,
        sign_bot,
        CONTENT_W,
        sign_h,
        COLOR_LIGHT_BG,
        COLOR_NAVY,
        0.75,
    );
    pdf.draw_text(
        MARGIN_X + 8.0,
        sign_bot + 38.0,
        Font::Bold,
        8.2,
        COLOR_NAVY,
        "COMPLIANCE / PROCUREMENT SIGN-OFF",
    );
    pdf.draw_text(
        MARGIN_X + 8.0,
        sign_bot + 23.0,
        Font::Regular,
        7.8,
        COLOR_INK,
        "Reviewed by: __________________________    Decision:  [ ] Approved   [ ] Hold   [ ] Reject    Date: ______________",
    );
    pdf.draw_text(
        MARGIN_X + 8.0,
        sign_bot + 9.0,
        Font::Regular,
        7.8,
        COLOR_INK,
        "Notes: _____________________________________________________________________________________________________",
    );

    pdf.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdf_header_xref_and_winansi_escaping_are_valid() {
        let ctx = ReportRunContext {
            run_complete: true,
            ..Default::default()
        };
        let bytes = render_company_signoff_pdf(
            "run_test_01",
            1,
            "row-1",
            "rk1:726f772d31",
            "deferred",
            None,
            None,
            true,
            "portable_zip",
            &ctx,
            None,
        );
        assert!(bytes.starts_with(b"%PDF-1.4\n"));
        assert!(bytes.ends_with(b"%%EOF\n"));
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("COMPANY DUE-DILIGENCE SIGN-OFF BRIEF"));
        assert!(text.contains("SYNTHETIC / REPLAY / SAMPLE DATA"));
        assert!(text.contains("PAUSED / INCOMPLETE SNAPSHOT"));
        assert!(text.contains("COMPLIANCE / PROCUREMENT SIGN-OFF"));
    }
}
