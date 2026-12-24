use crate::bundle::{effective_archive_limit, open_verified_bundle_with_remaining};
use crate::error::{IntelError, Result};
use crate::model::{BundleEnvelope, DeferredDiagnostics, IdentityState, IntelRecord};
use crate::pdf::render_company_signoff_pdf;
use crate::render::val_to_plain;
use crate::report::ReportRunContext;
use crate::security::encode_row_key;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::{NamedTempFile, TempDir};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

const MAX_EXCEL_CELL_CHARS: usize = 32_000;
const OFFLINE_PROVENANCE_NOTE: &str = "Generated locally offline by Company Intel (no vendor list uploaded). Bundle integrity verifies internal hash consistency only; does not independently authenticate external source truth.";

#[derive(Debug, Clone, Serialize)]
pub struct XlsxExportSummary {
    pub ok: bool,
    pub output_path: String,
    pub source_path: String,
    pub source_kind: &'static str,
    pub run_id: String,
    pub complete: bool,
    pub synthetic_demo: bool,
    pub total_rows: u64,
    pub accepted_rows: u64,
    pub review_or_flagged_rows: u64,
    pub facts_exported: u64,
    pub sheets: Vec<&'static str>,
    pub bytes_written: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PacketPdfEntry {
    pub row_index: u64,
    pub row_id: String,
    pub row_key: String,
    pub row_status: String,
    pub identity_state: String,
    pub relative_path: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PacketExportSummary {
    pub ok: bool,
    pub output_dir: String,
    pub source_path: String,
    pub source_kind: &'static str,
    pub run_id: String,
    pub complete: bool,
    pub synthetic_demo: bool,
    pub total_rows: u64,
    pub accepted_rows: u64,
    pub review_or_flagged_rows: u64,
    pub xlsx_path: String,
    pub xlsx_bytes: u64,
    pub xlsx_sha256: String,
    pub pdf_count: u64,
    pub pdf_total_bytes: u64,
    pub manifest_path: String,
    pub provenance_note: &'static str,
    pub pdfs: Vec<PacketPdfEntry>,
}

pub struct DeliverableRowItem {
    pub row_index: u64,
    pub row_id: String,
    pub row_key: String,
    pub row_status: String,
    pub record: Option<IntelRecord>,
    pub deferred: Option<DeferredDiagnostics>,
}

type BundleRowItem = DeliverableRowItem;

// Style indices matching `XL_STYLES_XML` below:
const ST_DEFAULT: u32 = 0;
const ST_HEADER: u32 = 1;
const ST_TITLE: u32 = 2;
const ST_STATUS_OK: u32 = 3;
const ST_STATUS_WARN: u32 = 4;
const ST_STATUS_ERR: u32 = 5;
const ST_STATUS_MUTED: u32 = 6;
const ST_NOTE: u32 = 7;
const ST_ZEBRA: u32 = 8;
const ST_QUOTE: u32 = 9;
const ST_QUOTE_ZEBRA: u32 = 10;
const ST_BANNER_WARN: u32 = 11;
const ST_NUM: u32 = 12;
const ST_NUM_ZEBRA: u32 = 13;

enum CellValue {
    Text(String),
    Int(u64),
}

struct XlsxCell {
    val: CellValue,
    style: u32,
}

impl XlsxCell {
    fn text(s: impl Into<String>, style: u32) -> Self {
        let mut s = s.into();
        let effective_style = if needs_formula_quote(&s) {
            match style {
                ST_ZEBRA => ST_QUOTE_ZEBRA,
                ST_DEFAULT => ST_QUOTE,
                other => {
                    // Preserve quote protection on non-default styles without changing visual font/fill.
                    s.insert(0, '\'');
                    other
                }
            }
        } else {
            style
        };
        Self {
            val: CellValue::Text(s),
            style: effective_style,
        }
    }

    fn int(n: u64, zebra: bool) -> Self {
        Self {
            val: CellValue::Int(n),
            style: if zebra { ST_NUM_ZEBRA } else { ST_NUM },
        }
    }
}

fn needs_formula_quote(s: &str) -> bool {
    if let Some(first) = s.chars().next() {
        if matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r' | '\n') {
            return true;
        }
    }
    // Check after stripping XML-illegal control chars, BOM, and Unicode whitespace.
    let first_effective = s.chars().find(|&ch| {
        let u = ch as u32;
        let xml_valid =
            ch == '\t' || ch == '\n' || ch == '\r' || (u >= 0x20 && u != 0xFFFE && u != 0xFFFF);
        xml_valid && !ch.is_whitespace() && ch != '\u{FEFF}'
    });
    first_effective.is_some_and(|c| matches!(c, '=' | '+' | '-' | '@'))
}

fn xml_escape_cell(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    let mut utf16_units = 0usize;
    for ch in input.chars() {
        let units = ch.len_utf16();
        if utf16_units + units > MAX_EXCEL_CELL_CHARS {
            out.push_str("...");
            break;
        }
        let u = ch as u32;
        // Filter out XML 1.0 illegal control characters.
        let valid =
            ch == '\t' || ch == '\n' || ch == '\r' || (u >= 0x20 && u != 0xFFFE && u != 0xFFFF);
        if !valid {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
        utf16_units += units;
    }
    out
}

fn col_index_to_letters(mut col_1based: usize) -> String {
    let mut chars = Vec::new();
    while col_1based > 0 {
        let rem = (col_1based - 1) % 26;
        chars.push((b'A' + rem as u8) as char);
        col_1based = (col_1based - 1) / 26;
    }
    chars.into_iter().rev().collect()
}

struct SheetBuilder {
    widths: Vec<f32>,
    rows: Vec<Vec<XlsxCell>>,
    freeze_header: bool,
    auto_filter_cols: Option<usize>,
}

impl SheetBuilder {
    fn new(widths: &[f32], freeze_header: bool, auto_filter_cols: Option<usize>) -> Self {
        Self {
            widths: widths.to_vec(),
            rows: Vec::new(),
            freeze_header,
            auto_filter_cols,
        }
    }

    fn push_row(&mut self, cells: Vec<XlsxCell>) {
        self.rows.push(cells);
    }

    fn to_xml(&self) -> String {
        let mut xml = String::with_capacity(16 * 1024);
        xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
        xml.push_str(
            "<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\n",
        );

        // Sheet view (freeze top header row on data tabs)
        if self.freeze_header {
            xml.push_str(
                "  <sheetViews><sheetView workbookViewId=\"0\"><pane ySplit=\"1\" topLeftCell=\"A2\" activePane=\"bottomLeft\" state=\"frozen\"/></sheetView></sheetViews>\n",
            );
        } else {
            xml.push_str("  <sheetViews><sheetView workbookViewId=\"0\"/></sheetViews>\n");
        }
        xml.push_str("  <sheetFormatPr defaultRowHeight=\"16\"/>\n");

        // Explicit readable column widths
        if !self.widths.is_empty() {
            xml.push_str("  <cols>\n");
            for (i, w) in self.widths.iter().enumerate() {
                let idx = i + 1;
                xml.push_str(&format!(
                    "    <col min=\"{idx}\" max=\"{idx}\" width=\"{w:.1}\" customWidth=\"1\"/>\n"
                ));
            }
            xml.push_str("  </cols>\n");
        }

        xml.push_str("  <sheetData>\n");
        for (r_idx, row) in self.rows.iter().enumerate() {
            let r_num = r_idx + 1;
            if r_idx == 0 && self.freeze_header {
                xml.push_str(&format!(
                    "    <row r=\"{r_num}\" ht=\"22\" customHeight=\"1\">"
                ));
            } else {
                xml.push_str(&format!("    <row r=\"{r_num}\">"));
            }
            for (c_idx, cell) in row.iter().enumerate() {
                let col_ref = format!("{}{}", col_index_to_letters(c_idx + 1), r_num);
                match &cell.val {
                    CellValue::Int(n) => {
                        xml.push_str(&format!(
                            "<c r=\"{col_ref}\" s=\"{}\"><v>{n}</v></c>",
                            cell.style
                        ));
                    }
                    CellValue::Text(s) => {
                        if s.is_empty() {
                            xml.push_str(&format!("<c r=\"{col_ref}\" s=\"{}\"/>", cell.style));
                        } else {
                            let esc = xml_escape_cell(s);
                            xml.push_str(&format!(
                                "<c r=\"{col_ref}\" s=\"{}\" t=\"inlineStr\"><is><t xml:space=\"preserve\">{esc}</t></is></c>",
                                cell.style
                            ));
                        }
                    }
                }
            }
            xml.push_str("</row>\n");
        }
        xml.push_str("  </sheetData>\n");

        if let Some(cols_count) = self.auto_filter_cols {
            if !self.rows.is_empty() && cols_count > 0 {
                let last_col = col_index_to_letters(cols_count);
                let last_row = self.rows.len();
                xml.push_str(&format!(
                    "  <autoFilter ref=\"A1:{last_col}{last_row}\"/>\n"
                ));
            }
        }

        xml.push_str("</worksheet>\n");
        xml
    }
}

const CONTENT_TYPES_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet3.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet4.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
  <Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
</Types>
"#;

const ROOT_RELS_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>
</Relationships>
"#;

const DOCPROPS_APP_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">
  <Application>Company Intel (Offline)</Application>
  <HeadingPairs>
    <vt:vector size="2" baseType="variant">
      <vt:variant><vt:lpstr>Worksheets</vt:lpstr></vt:variant>
      <vt:variant><vt:i4>4</vt:i4></vt:variant>
    </vt:vector>
  </HeadingPairs>
  <TitlesOfParts>
    <vt:vector size="4" baseType="lpstr">
      <vt:lpstr>Overview</vt:lpstr>
      <vt:lpstr>Companies</vt:lpstr>
      <vt:lpstr>Facts and Sources</vt:lpstr>
      <vt:lpstr>Review and Flags</vt:lpstr>
    </vt:vector>
  </TitlesOfParts>
</Properties>
"#;

const XL_WORKBOOK_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Overview" sheetId="1" r:id="rId1"/>
    <sheet name="Companies" sheetId="2" r:id="rId2"/>
    <sheet name="Facts and Sources" sheetId="3" r:id="rId3"/>
    <sheet name="Review and Flags" sheetId="4" r:id="rId4"/>
  </sheets>
</workbook>
"#;

const XL_WORKBOOK_RELS_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet3.xml"/>
  <Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet4.xml"/>
  <Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>
"#;

const XL_STYLES_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <fonts count="8">
    <font><sz val="10"/><color rgb="FF171C26"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>
    <font><b/><sz val="13"/><color rgb="FF14253D"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF156F3D"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF8A4F00"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF9E1C24"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF475569"/><name val="Calibri"/></font>
    <font><i/><sz val="9"/><color rgb="FF526071"/><name val="Calibri"/></font>
  </fonts>
  <fills count="8">
    <fill><patternFill patternType="none"/></fill>
    <fill><patternFill patternType="gray125"/></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF14253D"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFE7F6ED"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFFF4E2"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFDEBEC"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFEEF2F6"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFF8FAFC"/><bgColor indexed="64"/></patternFill></fill>
  </fills>
  <borders count="2">
    <border><left/><right/><top/><bottom/><diagonal/></border>
    <border>
      <left style="thin"><color rgb="FFDCE2EA"/></left>
      <right style="thin"><color rgb="FFDCE2EA"/></right>
      <top style="thin"><color rgb="FFDCE2EA"/></top>
      <bottom style="thin"><color rgb="FFDCE2EA"/></bottom>
      <diagonal/>
    </border>
  </borders>
  <cellStyleXfs count="1">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="0"/>
  </cellStyleXfs>
  <cellXfs count="14">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1" applyAlignment="1"><alignment vertical="center"/></xf>
    <xf numFmtId="0" fontId="3" fillId="3" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="4" fillId="4" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="5" fillId="5" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="6" fillId="6" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="7" fillId="0" borderId="0" xfId="0" applyFont="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="0" fillId="7" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" quotePrefix="1" applyFont="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="0" fillId="7" borderId="1" xfId="0" quotePrefix="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="4" fillId="4" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
    <xf numFmtId="1" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="top"/></xf>
    <xf numFmtId="1" fontId="0" fillId="7" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="top"/></xf>
  </cellXfs>
  <cellStyles count="1">
    <cellStyle name="Normal" xfId="0" builtinId="0"/>
  </cellStyles>
</styleSheet>
"#;

fn docprops_core_xml(run_id: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <dc:title>Company Intel Due-Diligence Sign-Off Workbook ({})</dc:title>
  <dc:creator>Company Intel (Local Offline)</dc:creator>
  <dc:description>{}</dc:description>
</cp:coreProperties>
"#,
        xml_escape_cell(run_id),
        xml_escape_cell(OFFLINE_PROVENANCE_NOTE)
    )
}

fn load_bundle_rows(ev_path: &Path) -> Result<Vec<BundleRowItem>> {
    let reader = BufReader::new(File::open(ev_path)?).lines();
    let mut rows = Vec::new();
    let mut line_no = 0u64;
    for line_res in reader {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        line_no += 1;
        let val: Value = serde_json::from_str(&line)?;
        let row_index = val
            .get("row_index")
            .and_then(|v| v.as_u64())
            .unwrap_or(line_no);
        let row_id = val
            .get("row_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let row_key = encode_row_key(&row_id);
        let row_status = val
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("done")
            .to_string();
        let (record, deferred) = if row_status == "done" {
            let rec: IntelRecord = match serde_json::from_value::<BundleEnvelope>(val.clone()) {
                Ok(env) => env.record.ok_or_else(|| {
                    IntelError::InvalidInput("completed envelope missing record".to_string())
                })?,
                Err(_) => {
                    let rv = val
                        .get("record")
                        .ok_or_else(|| IntelError::InvalidInput("missing record".to_string()))?;
                    serde_json::from_value(rv.clone())?
                }
            };
            (Some(rec), None)
        } else {
            let diag: Option<DeferredDiagnostics> = val
                .get("deferred_diagnostics")
                .filter(|v| v.is_object())
                .map(|v| serde_json::from_value(v.clone()))
                .transpose()?;
            (None, diag)
        };
        rows.push(BundleRowItem {
            row_index,
            row_id,
            row_key,
            row_status,
            record,
            deferred,
        });
    }
    Ok(rows)
}

fn input_query_label(rec: &IntelRecord, fallback_row_id: &str) -> String {
    rec.input
        .name
        .as_deref()
        .or(rec.input.domain.as_deref())
        .or(rec.input.lei.as_deref())
        .or(rec.input.cik.as_deref())
        .or(rec.input.ticker.as_deref())
        .or(rec.input.number.as_deref())
        .unwrap_or(fallback_row_id)
        .to_string()
}

fn build_xlsx_bytes(
    run_id: &str,
    source_kind: &str,
    run_ctx: &ReportRunContext,
    synth_bundle: bool,
    rows: &[BundleRowItem],
) -> Result<(Vec<u8>, u64, u64, u64, bool)> {
    let mut any_synth = synth_bundle;
    let mut state_counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut accepted_rows = 0u64;
    let mut flagged_rows = 0u64;
    let mut facts_exported = 0u64;

    // Sheet 2: Companies
    let mut sh_companies = SheetBuilder::new(
        &[
            8.0, 14.0, 24.0, 16.0, 28.0, 10.0, 16.0, 23.0, 14.0, 18.0, 22.0, 14.0, 14.0, 10.0,
            26.0, 36.0,
        ],
        true,
        Some(16),
    );
    sh_companies.push_row(
        [
            "Row #",
            "Row ID",
            "Input Query",
            "Status",
            "Accepted Name",
            "Country",
            "Company Status",
            "LEI",
            "SEC CIK",
            "Registry Number",
            "Sources",
            "Latest Observed",
            "Effective Date",
            "Conflicts",
            "Missing / Next Step",
            "Decision Summary",
        ]
        .into_iter()
        .map(|h| XlsxCell::text(h, ST_HEADER))
        .collect(),
    );

    // Sheet 3: Facts and Sources (every single accepted fact with its source & date)
    let mut sh_facts = SheetBuilder::new(
        &[
            8.0, 14.0, 26.0, 18.0, 32.0, 22.0, 14.0, 14.0, 14.0, 12.0, 36.0,
        ],
        true,
        Some(11),
    );
    sh_facts.push_row(
        [
            "Row #",
            "Row ID",
            "Company Name",
            "Fact / Field",
            "Value",
            "Source",
            "Observed Date",
            "Effective Date",
            "Retrieval Mode",
            "Freshness",
            "Record Reference",
        ]
        .into_iter()
        .map(|h| XlsxCell::text(h, ST_HEADER))
        .collect(),
    );

    // Sheet 4: Review and Flags
    let mut sh_flags = SheetBuilder::new(
        &[8.0, 14.0, 24.0, 16.0, 18.0, 16.0, 24.0, 24.0, 34.0],
        true,
        Some(9),
    );
    sh_flags.push_row(
        [
            "Row #",
            "Row ID",
            "Input Query",
            "Row Status",
            "Issue Type",
            "Field",
            "Detail / Left",
            "Competing / Right",
            "Recommended Next Step",
        ]
        .into_iter()
        .map(|h| XlsxCell::text(h, ST_HEADER))
        .collect(),
    );

    let mut fact_row_i = 0usize;
    let mut flag_row_i = 0usize;

    for (idx, item) in rows.iter().enumerate() {
        let zebra = idx % 2 == 1;
        let base_st = if zebra { ST_ZEBRA } else { ST_DEFAULT };

        if item.row_status == "done" {
            if let Some(ref rec) = item.record {
                if rec.synthetic_demo {
                    any_synth = true;
                }
                let accepted = rec.identity_state.is_accepted();
                let query = input_query_label(rec, &item.row_id);
                let (status_lbl, status_style, bucket) = match rec.identity_state {
                    IdentityState::Verified => ("VERIFIED", ST_STATUS_OK, "verified"),
                    IdentityState::UserSelected => ("USER SELECTED", ST_STATUS_OK, "user_selected"),
                    IdentityState::Review => ("NEEDS REVIEW", ST_STATUS_WARN, "review"),
                    IdentityState::Conflict => ("CONFLICT", ST_STATUS_ERR, "conflict"),
                    IdentityState::Unresolved => ("UNRESOLVED", ST_STATUS_MUTED, "unresolved"),
                };
                *state_counts.entry(bucket).or_insert(0) += 1;

                let mut row_has_flag = !accepted
                    || !rec.conflicts.is_empty()
                    || !rec.withheld_fields.is_empty()
                    || !rec.stale_warnings.is_empty();

                if accepted {
                    accepted_rows += 1;
                    let accepted_name = rec
                        .fields
                        .get("legal_name")
                        .map(|e| val_to_plain(&e.value))
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            rec.fields
                                .get("filer_name")
                                .map(|e| format!("{} [SEC filer_name]", val_to_plain(&e.value)))
                                .filter(|s| !s.starts_with(" ["))
                        })
                        .unwrap_or_default();
                    let get_f = |k: &str| -> String {
                        rec.fields
                            .get(k)
                            .map(|e| val_to_plain(&e.value))
                            .unwrap_or_default()
                    };
                    let reg_id = rec
                        .fields
                        .get("registry_id")
                        .or_else(|| rec.fields.get("company_number"))
                        .map(|e| val_to_plain(&e.value))
                        .unwrap_or_default();
                    let mut srcs: Vec<String> =
                        rec.fields.values().map(|e| e.source_name.clone()).collect();
                    srcs.sort();
                    srcs.dedup();
                    let latest_obs = rec
                        .fields
                        .values()
                        .map(|e| e.observed_at)
                        .max()
                        .map(|d| d.to_rfc3339().chars().take(10).collect::<String>())
                        .unwrap_or_default();
                    let latest_eff = rec
                        .fields
                        .values()
                        .filter_map(|e| e.effective_date.as_deref())
                        .max()
                        .map(|d| d.get(..10).unwrap_or(d).to_string())
                        .unwrap_or_default();

                    let country_val = rec
                        .fields
                        .get("jurisdiction")
                        .or_else(|| rec.fields.get("country"))
                        .map(|e| val_to_plain(&e.value))
                        .unwrap_or_default();

                    sh_companies.push_row(vec![
                        XlsxCell::int(item.row_index, zebra),
                        XlsxCell::text(&item.row_id, base_st),
                        XlsxCell::text(&query, base_st),
                        XlsxCell::text(status_lbl, status_style),
                        XlsxCell::text(&accepted_name, base_st),
                        XlsxCell::text(country_val, base_st),
                        XlsxCell::text(get_f("company_status"), base_st),
                        XlsxCell::text(get_f("lei"), base_st),
                        XlsxCell::text(get_f("cik"), base_st),
                        XlsxCell::text(reg_id, base_st),
                        XlsxCell::text(srcs.join(", "), base_st),
                        XlsxCell::text(latest_obs, base_st),
                        XlsxCell::text(latest_eff, base_st),
                        XlsxCell::int(rec.conflicts.len() as u64, zebra),
                        XlsxCell::text(rec.missing_information.as_deref().unwrap_or(""), base_st),
                        XlsxCell::text(&rec.summary, base_st),
                    ]);

                    // Emit every accepted fact with its source & dates into "Facts and Sources"
                    for (field_name, ev) in &rec.fields {
                        let fz = fact_row_i % 2 == 1;
                        let fst = if fz { ST_ZEBRA } else { ST_DEFAULT };
                        let val_str =
                            if field_name == "open_postings" && ev.value.as_u64() == Some(0) {
                                "0 observed (complete owned board)".to_string()
                            } else {
                                val_to_plain(&ev.value)
                            };
                        let obs_iso = ev.observed_at.to_rfc3339();
                        let obs_short = obs_iso.get(..10).unwrap_or(&obs_iso);
                        let eff_short = ev
                            .effective_date
                            .as_deref()
                            .map(|d| d.get(..10).unwrap_or(d))
                            .unwrap_or("");
                        sh_facts.push_row(vec![
                            XlsxCell::int(item.row_index, fz),
                            XlsxCell::text(&item.row_id, fst),
                            XlsxCell::text(&accepted_name, fst),
                            XlsxCell::text(field_name, fst),
                            XlsxCell::text(val_str, fst),
                            XlsxCell::text(&ev.source_name, fst),
                            XlsxCell::text(obs_short, fst),
                            XlsxCell::text(eff_short, fst),
                            XlsxCell::text(format!("{:?}", ev.retrieval_mode), fst),
                            XlsxCell::text(format!("{:?}", ev.freshness), fst),
                            XlsxCell::text(&ev.record_ref, fst),
                        ]);
                        fact_row_i += 1;
                        facts_exported += 1;
                    }
                } else {
                    // Unaccepted row: NEVER leak provisional legal name or facts!
                    sh_companies.push_row(vec![
                        XlsxCell::int(item.row_index, zebra),
                        XlsxCell::text(&item.row_id, base_st),
                        XlsxCell::text(&query, base_st),
                        XlsxCell::text(status_lbl, status_style),
                        XlsxCell::text("[Identity withheld]", base_st),
                        XlsxCell::text("", base_st),
                        XlsxCell::text("", base_st),
                        XlsxCell::text("", base_st),
                        XlsxCell::text("", base_st),
                        XlsxCell::text("", base_st),
                        XlsxCell::text("", base_st),
                        XlsxCell::text("", base_st),
                        XlsxCell::text("", base_st),
                        XlsxCell::int(rec.conflicts.len() as u64, zebra),
                        XlsxCell::text(
                            rec.missing_information
                                .as_deref()
                                .unwrap_or("Export review queue and verify entity manually."),
                            base_st,
                        ),
                        XlsxCell::text(&rec.summary, base_st),
                    ]);
                }

                // Populate Review and Flags entries
                if !accepted {
                    let fz = flag_row_i % 2 == 1;
                    let fst = if fz { ST_ZEBRA } else { ST_DEFAULT };
                    sh_flags.push_row(vec![
                        XlsxCell::int(item.row_index, fz),
                        XlsxCell::text(&item.row_id, fst),
                        XlsxCell::text(&query, fst),
                        XlsxCell::text(status_lbl, status_style),
                        XlsxCell::text("Identity not accepted", fst),
                        XlsxCell::text("identity", fst),
                        XlsxCell::text(&rec.summary, fst),
                        XlsxCell::text(format!("{} candidate(s)", rec.candidates.len()), fst),
                        XlsxCell::text(
                            rec.missing_information
                                .as_deref()
                                .unwrap_or("Run `intel review` to resolve or confirm."),
                            fst,
                        ),
                    ]);
                    flag_row_i += 1;
                }
                for cf in &rec.conflicts {
                    let fz = flag_row_i % 2 == 1;
                    let fst = if fz { ST_ZEBRA } else { ST_DEFAULT };
                    sh_flags.push_row(vec![
                        XlsxCell::int(item.row_index, fz),
                        XlsxCell::text(&item.row_id, fst),
                        XlsxCell::text(&query, fst),
                        XlsxCell::text(status_lbl, status_style),
                        XlsxCell::text("Field conflict", ST_STATUS_ERR),
                        XlsxCell::text(&cf.field, fst),
                        XlsxCell::text(format!("{}: {}", cf.left_source, cf.left_value), fst),
                        XlsxCell::text(format!("{}: {}", cf.right_source, cf.right_value), fst),
                        XlsxCell::text(&cf.reason, fst),
                    ]);
                    flag_row_i += 1;
                }
                if !rec.withheld_fields.is_empty() {
                    let fz = flag_row_i % 2 == 1;
                    let fst = if fz { ST_ZEBRA } else { ST_DEFAULT };
                    sh_flags.push_row(vec![
                        XlsxCell::int(item.row_index, fz),
                        XlsxCell::text(&item.row_id, fst),
                        XlsxCell::text(&query, fst),
                        XlsxCell::text(status_lbl, status_style),
                        XlsxCell::text("Withheld fields", ST_STATUS_WARN),
                        XlsxCell::text(rec.withheld_fields.join(", "), fst),
                        XlsxCell::text("Conflicting or unverified field values withheld", fst),
                        XlsxCell::text("", fst),
                        XlsxCell::text("Inspect underlying sources before relying on field", fst),
                    ]);
                    flag_row_i += 1;
                }
                for sw in &rec.stale_warnings {
                    let fz = flag_row_i % 2 == 1;
                    let fst = if fz { ST_ZEBRA } else { ST_DEFAULT };
                    sh_flags.push_row(vec![
                        XlsxCell::int(item.row_index, fz),
                        XlsxCell::text(&item.row_id, fst),
                        XlsxCell::text(&query, fst),
                        XlsxCell::text(status_lbl, status_style),
                        XlsxCell::text("Stale cache warning", ST_STATUS_WARN),
                        XlsxCell::text("freshness", fst),
                        XlsxCell::text(sw, fst),
                        XlsxCell::text("", fst),
                        XlsxCell::text("Refresh from live source when online", fst),
                    ]);
                    flag_row_i += 1;
                }
                if row_has_flag {
                    flagged_rows += 1;
                } else {
                    row_has_flag = false;
                    let _ = row_has_flag;
                }
            }
        } else {
            if item.deferred.as_ref().is_some_and(|d| d.synthetic_demo) {
                any_synth = true;
            }
            let status_lbl = if item.row_status == "deferred" {
                *state_counts.entry("deferred").or_insert(0) += 1;
                "PAUSED / DEFERRED"
            } else {
                *state_counts.entry("pending").or_insert(0) += 1;
                "PAUSED / PENDING"
            };
            flagged_rows += 1;
            let pause_msg = item
                .deferred
                .as_ref()
                .and_then(|d| d.pause_reason.as_deref())
                .unwrap_or("Run paused before this row completed.");
            let next_step = item
                .deferred
                .as_ref()
                .map(|d| d.next_step.as_str())
                .unwrap_or("Resume the originating SQLite run to finish this row.");
            sh_companies.push_row(vec![
                XlsxCell::int(item.row_index, zebra),
                XlsxCell::text(&item.row_id, base_st),
                XlsxCell::text(&item.row_id, base_st),
                XlsxCell::text(status_lbl, ST_STATUS_WARN),
                XlsxCell::text("[Paused — withheld]", base_st),
                XlsxCell::text("", base_st),
                XlsxCell::text("", base_st),
                XlsxCell::text("", base_st),
                XlsxCell::text("", base_st),
                XlsxCell::text("", base_st),
                XlsxCell::text("", base_st),
                XlsxCell::text("", base_st),
                XlsxCell::text("", base_st),
                XlsxCell::int(0, zebra),
                XlsxCell::text(next_step, base_st),
                XlsxCell::text(pause_msg, base_st),
            ]);
            let fz = flag_row_i % 2 == 1;
            let fst = if fz { ST_ZEBRA } else { ST_DEFAULT };
            sh_flags.push_row(vec![
                XlsxCell::int(item.row_index, fz),
                XlsxCell::text(&item.row_id, fst),
                XlsxCell::text(&item.row_id, fst),
                XlsxCell::text(status_lbl, ST_STATUS_WARN),
                XlsxCell::text("Incomplete / paused row", ST_STATUS_WARN),
                XlsxCell::text("run_status", fst),
                XlsxCell::text(pause_msg, fst),
                XlsxCell::text("", fst),
                XlsxCell::text(next_step, fst),
            ]);
            flag_row_i += 1;
        }
    }

    // Sheet 1: Overview (executive sign-off cover sheet)
    let mut sh_overview = SheetBuilder::new(&[30.0, 56.0], false, None);
    sh_overview.push_row(vec![
        XlsxCell::text("Company Intel — Due-Diligence Sign-Off Workbook", ST_TITLE),
        XlsxCell::text("", ST_DEFAULT),
    ]);
    sh_overview.push_row(vec![
        XlsxCell::text(OFFLINE_PROVENANCE_NOTE, ST_NOTE),
        XlsxCell::text("", ST_DEFAULT),
    ]);
    if any_synth {
        sh_overview.push_row(vec![
            XlsxCell::text("ORIGIN NOTICE", ST_BANNER_WARN),
            XlsxCell::text(
                "SYNTHETIC / REPLAY / SAMPLE DATA PRESENT — Not live production registry records.",
                ST_BANNER_WARN,
            ),
        ]);
    }
    if !run_ctx.run_complete {
        sh_overview.push_row(vec![
            XlsxCell::text("COMPLETION NOTICE", ST_BANNER_WARN),
            XlsxCell::text(
                "PAUSED / INCOMPLETE SNAPSHOT — One or more rows have not completed; do not treat totals as final.",
                ST_BANNER_WARN,
            ),
        ]);
    }
    sh_overview.push_row(vec![
        XlsxCell::text("Summary Metric", ST_HEADER),
        XlsxCell::text("Value", ST_HEADER),
    ]);
    let overview_rows: Vec<(&str, CellValue, u32)> = vec![
        ("Run ID", CellValue::Text(run_id.to_string()), ST_DEFAULT),
        (
            "Source Bundle Kind",
            CellValue::Text(source_kind.to_string()),
            ST_ZEBRA,
        ),
        (
            "Snapshot Complete",
            CellValue::Text(if run_ctx.run_complete {
                "COMPLETE".to_string()
            } else {
                "PAUSED / INCOMPLETE".to_string()
            }),
            if run_ctx.run_complete {
                ST_STATUS_OK
            } else {
                ST_STATUS_WARN
            },
        ),
        (
            "Synthetic / Replay / Sample Data",
            CellValue::Text(if any_synth { "YES" } else { "NO" }.to_string()),
            if any_synth {
                ST_STATUS_WARN
            } else {
                ST_STATUS_OK
            },
        ),
        (
            "Total Companies in Batch",
            CellValue::Int(rows.len() as u64),
            ST_NUM,
        ),
        (
            "Accepted (Verified + User Selected)",
            CellValue::Int(accepted_rows),
            ST_NUM_ZEBRA,
        ),
        (
            "  Verified",
            CellValue::Int(*state_counts.get("verified").unwrap_or(&0)),
            ST_NUM,
        ),
        (
            "  User Selected",
            CellValue::Int(*state_counts.get("user_selected").unwrap_or(&0)),
            ST_NUM_ZEBRA,
        ),
        (
            "Needs Review",
            CellValue::Int(*state_counts.get("review").unwrap_or(&0)),
            ST_NUM,
        ),
        (
            "Conflict",
            CellValue::Int(*state_counts.get("conflict").unwrap_or(&0)),
            ST_NUM_ZEBRA,
        ),
        (
            "Unresolved",
            CellValue::Int(*state_counts.get("unresolved").unwrap_or(&0)),
            ST_NUM,
        ),
        (
            "Paused (Deferred + Pending)",
            CellValue::Int(
                *state_counts.get("deferred").unwrap_or(&0)
                    + *state_counts.get("pending").unwrap_or(&0),
            ),
            ST_NUM_ZEBRA,
        ),
        (
            "Rows Requiring Review or Attention",
            CellValue::Int(flagged_rows),
            ST_NUM,
        ),
        (
            "Source-Backed Facts Exported",
            CellValue::Int(facts_exported),
            ST_NUM_ZEBRA,
        ),
        (
            "Workbook Tabs",
            CellValue::Text(
                "Overview | Companies | Facts and Sources | Review and Flags".to_string(),
            ),
            ST_DEFAULT,
        ),
    ];
    for (label, val, st) in overview_rows {
        sh_overview.push_row(vec![
            XlsxCell::text(label, ST_DEFAULT),
            match val {
                CellValue::Int(n) => XlsxCell {
                    val: CellValue::Int(n),
                    style: st,
                },
                CellValue::Text(s) => XlsxCell::text(s, st),
            },
        ]);
    }

    // Package all OOXML parts into an in-memory ZIP archive
    let mut cursor = Cursor::new(Vec::with_capacity(64 * 1024));
    {
        let mut zw = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .unix_permissions(0o644);

        let parts: Vec<(&str, String)> = vec![
            ("[Content_Types].xml", CONTENT_TYPES_XML.to_string()),
            ("_rels/.rels", ROOT_RELS_XML.to_string()),
            ("docProps/core.xml", docprops_core_xml(run_id)),
            ("docProps/app.xml", DOCPROPS_APP_XML.to_string()),
            ("xl/workbook.xml", XL_WORKBOOK_XML.to_string()),
            (
                "xl/_rels/workbook.xml.rels",
                XL_WORKBOOK_RELS_XML.to_string(),
            ),
            ("xl/styles.xml", XL_STYLES_XML.to_string()),
            ("xl/worksheets/sheet1.xml", sh_overview.to_xml()),
            ("xl/worksheets/sheet2.xml", sh_companies.to_xml()),
            ("xl/worksheets/sheet3.xml", sh_facts.to_xml()),
            ("xl/worksheets/sheet4.xml", sh_flags.to_xml()),
        ];

        for (name, body) in parts {
            zw.start_file(name, opts)
                .map_err(|e| IntelError::InvalidInput(format!("xlsx zip error: {e}")))?;
            zw.write_all(body.as_bytes())?;
        }
        zw.finish()
            .map_err(|e| IntelError::InvalidInput(format!("xlsx finalize error: {e}")))?;
    }

    Ok((
        cursor.into_inner(),
        accepted_rows,
        flagged_rows,
        facts_exported,
        any_synth,
    ))
}

fn ensure_path_not_aliasing(target: &Path, inputs: &[&Path]) -> Result<()> {
    let parent_raw = target.parent().unwrap_or_else(|| Path::new("."));
    let parent = if parent_raw.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent_raw
    };
    let Some(fname) = target.file_name() else {
        return Err(IntelError::InvalidInput(format!(
            "invalid output path '{}'",
            target.display()
        )));
    };
    let target_canon: Option<PathBuf> = std::fs::canonicalize(parent).ok().map(|p| p.join(fname));
    for inp in inputs {
        if *inp == target {
            return Err(IntelError::InvalidInput(format!(
                "output path '{}' aliases input file; refusing",
                target.display()
            )));
        }
        if let (Some(tc), Ok(ic)) = (&target_canon, std::fs::canonicalize(inp)) {
            if *tc == ic {
                return Err(IntelError::InvalidInput(format!(
                    "output path '{}' aliases input file '{}'; refusing",
                    target.display(),
                    inp.display()
                )));
            }
        }
    }
    Ok(())
}

/// Verify a portable `.zip` or `.manifest.json` bundle and atomically write a 4-tab
/// compliance sign-off Excel workbook (`.xlsx`) completely offline and DB-free.
pub fn export_bundle_xlsx(
    bundle_path: &Path,
    output_xlsx: &Path,
    max_disk_bytes: u64,
) -> Result<XlsxExportSummary> {
    if output_xlsx.as_os_str().is_empty() {
        return Err(IntelError::InvalidInput(
            "--output XLSX path is empty".to_string(),
        ));
    }
    if std::fs::symlink_metadata(output_xlsx).is_ok() {
        return Err(IntelError::InvalidInput(format!(
            "output path '{}' already exists; refusing to overwrite",
            output_xlsx.display()
        )));
    }
    ensure_path_not_aliasing(output_xlsx, &[bundle_path])?;

    let limit = effective_archive_limit(max_disk_bytes);
    let (_guard, rep, vf_opt, staged_bytes) =
        open_verified_bundle_with_remaining(bundle_path, limit)?;
    if !rep.ok {
        return Err(IntelError::InvalidInput(format!(
            "bundle '{}' failed verification: {}",
            bundle_path.display(),
            rep.errors.join("; ")
        )));
    }
    let vf = vf_opt.ok_or_else(|| {
        IntelError::InvalidInput("verified bundle metadata unexpectedly missing".to_string())
    })?;
    ensure_path_not_aliasing(output_xlsx, &[&vf.manifest_path, &vf.csv_path, &vf.ev_path])?;

    let remaining = limit.saturating_sub(staged_bytes);
    let run_id = rep.run_id.clone().unwrap_or_else(|| "portable".to_string());
    let synth_bundle = rep.replay_data_present == Some(true)
        || rep.replay_configured == Some(true)
        || rep.sample_data_present == Some(true)
        || rep.sample_dataset_configured == Some(true);
    let run_ctx = ReportRunContext {
        run_complete: rep.complete,
        run_status: rep.run_status.clone(),
        total_rows: rep.declared_row_count.or(Some(rep.csv_row_count)),
        completed_rows: rep.completed_rows,
        deferred_rows: rep.deferred_rows,
        pending_rows: rep.pending_rows,
    };

    let rows = load_bundle_rows(&vf.ev_path)?;
    let (xlsx_bytes, accepted_rows, flagged_rows, facts_exported, any_synth) =
        build_xlsx_bytes(&run_id, rep.source_kind, &run_ctx, synth_bundle, &rows)?;

    if (xlsx_bytes.len() as u64) > remaining {
        return Err(IntelError::DiskBudgetExhausted {
            used_bytes: staged_bytes.saturating_add(xlsx_bytes.len() as u64),
            limit_bytes: limit,
            reason: "generated Excel workbook exceeds remaining --max-disk budget".to_string(),
        });
    }

    let parent_raw = output_xlsx.parent().unwrap_or_else(|| Path::new("."));
    let parent = if parent_raw.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent_raw
    };
    if !parent.exists() {
        std::fs::create_dir_all(parent)?;
    }
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(&xlsx_bytes)?;
    tmp.flush()?;
    let sha = hex::encode(Sha256::digest(&xlsx_bytes));
    tmp.persist_noclobber(output_xlsx).map_err(|e| {
        if e.error.kind() == std::io::ErrorKind::AlreadyExists {
            IntelError::InvalidInput(format!(
                "output path '{}' already exists; refusing to overwrite",
                output_xlsx.display()
            ))
        } else {
            IntelError::Io(e.error)
        }
    })?;

    Ok(XlsxExportSummary {
        ok: true,
        output_path: output_xlsx.display().to_string(),
        source_path: bundle_path.display().to_string(),
        source_kind: rep.source_kind,
        run_id,
        complete: rep.complete,
        synthetic_demo: any_synth,
        total_rows: rows.len() as u64,
        accepted_rows,
        review_or_flagged_rows: flagged_rows,
        facts_exported,
        sheets: vec![
            "Overview",
            "Companies",
            "Facts and Sources",
            "Review and Flags",
        ],
        bytes_written: xlsx_bytes.len() as u64,
        sha256: sha,
    })
}

fn sanitize_filename_slug(raw: &str) -> String {
    let mut out = String::with_capacity(40);
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 40 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "company".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Verify a portable `.zip` or `.manifest.json` bundle and atomically create a ready-to-forward
/// compliance deliverable folder containing:
/// - `summary.xlsx` (4-tab Excel workbook with every fact's source and date)
/// - `pdfs/<0001>_<slug>.pdf` (one crisp 1-page sign-off PDF per company)
/// - `PACKET_MANIFEST.json` (SHA-256 inventory of every generated file)
///
/// Refuses to overwrite existing directories; zero DB, zero network, bounded by `--max-disk`.
pub fn export_bundle_packet(
    bundle_path: &Path,
    output_dir: &Path,
    max_disk_bytes: u64,
) -> Result<PacketExportSummary> {
    if output_dir.as_os_str().is_empty() {
        return Err(IntelError::InvalidInput(
            "--output-dir path is empty".to_string(),
        ));
    }
    if std::fs::symlink_metadata(output_dir).is_ok() {
        return Err(IntelError::InvalidInput(format!(
            "output directory '{}' already exists; refusing to overwrite",
            output_dir.display()
        )));
    }
    ensure_path_not_aliasing(output_dir, &[bundle_path])?;

    let limit = effective_archive_limit(max_disk_bytes);
    let (_guard, rep, vf_opt, staged_bytes) =
        open_verified_bundle_with_remaining(bundle_path, limit)?;
    if !rep.ok {
        return Err(IntelError::InvalidInput(format!(
            "bundle '{}' failed verification: {}",
            bundle_path.display(),
            rep.errors.join("; ")
        )));
    }
    let vf = vf_opt.ok_or_else(|| {
        IntelError::InvalidInput("verified bundle metadata unexpectedly missing".to_string())
    })?;
    ensure_path_not_aliasing(output_dir, &[&vf.manifest_path, &vf.csv_path, &vf.ev_path])?;

    let mut used = staged_bytes;
    let run_id = rep.run_id.clone().unwrap_or_else(|| "portable".to_string());
    let synth_bundle = rep.replay_data_present == Some(true)
        || rep.replay_configured == Some(true)
        || rep.sample_data_present == Some(true)
        || rep.sample_dataset_configured == Some(true);
    let run_ctx = ReportRunContext {
        run_complete: rep.complete,
        run_status: rep.run_status.clone(),
        total_rows: rep.declared_row_count.or(Some(rep.csv_row_count)),
        completed_rows: rep.completed_rows,
        deferred_rows: rep.deferred_rows,
        pending_rows: rep.pending_rows,
    };

    let rows = load_bundle_rows(&vf.ev_path)?;
    let (xlsx_bytes, accepted_rows, flagged_rows, _facts_exported, any_synth) =
        build_xlsx_bytes(&run_id, rep.source_kind, &run_ctx, synth_bundle, &rows)?;

    used = used.saturating_add(xlsx_bytes.len() as u64);
    if used > limit {
        return Err(IntelError::DiskBudgetExhausted {
            used_bytes: used,
            limit_bytes: limit,
            reason: "deliverable packet exceeds --max-disk budget".to_string(),
        });
    }

    let parent_raw = output_dir.parent().unwrap_or_else(|| Path::new("."));
    let parent = if parent_raw.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent_raw
    };
    if !parent.exists() {
        std::fs::create_dir_all(parent)?;
    }

    // Stage into a sibling temporary directory and rename atomically on completion.
    let stage_dir = TempDir::new_in(parent)?;
    let pdfs_dir = stage_dir.path().join("pdfs");
    std::fs::create_dir_all(&pdfs_dir)?;

    let xlsx_stage = stage_dir.path().join("summary.xlsx");
    std::fs::write(&xlsx_stage, &xlsx_bytes)?;
    let xlsx_sha = hex::encode(Sha256::digest(&xlsx_bytes));

    let mut pdf_entries: Vec<PacketPdfEntry> = Vec::with_capacity(rows.len());
    let mut pdf_total_bytes = 0u64;

    for item in &rows {
        let slug_source = if item.row_status == "done" {
            item.record
                .as_ref()
                .and_then(|r| {
                    if r.identity_state.is_accepted() {
                        r.fields
                            .get("legal_name")
                            .or_else(|| r.fields.get("filer_name"))
                            .map(|e| val_to_plain(&e.value))
                            .filter(|s| !s.is_empty())
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| item.row_id.clone())
        } else {
            item.row_id.clone()
        };
        let slug = sanitize_filename_slug(&slug_source);
        let fname = format!("{:04}_{}.pdf", item.row_index, slug);
        let rel_path = format!("pdfs/{fname}");

        let pdf_bytes = render_company_signoff_pdf(
            &run_id,
            item.row_index,
            &item.row_id,
            &item.row_key,
            &item.row_status,
            item.record.as_ref(),
            item.deferred.as_ref(),
            synth_bundle,
            rep.source_kind,
            &run_ctx,
            None,
        );

        let b_len = pdf_bytes.len() as u64;
        used = used.saturating_add(b_len);
        if used > limit {
            return Err(IntelError::DiskBudgetExhausted {
                used_bytes: used,
                limit_bytes: limit,
                reason: "deliverable packet PDFs exceed --max-disk budget".to_string(),
            });
        }
        std::fs::write(pdfs_dir.join(&fname), &pdf_bytes)?;
        let pdf_sha = hex::encode(Sha256::digest(&pdf_bytes));
        pdf_total_bytes = pdf_total_bytes.saturating_add(b_len);

        let id_state = if item.row_status == "done" {
            item.record
                .as_ref()
                .map(|r| r.identity_state.as_str().to_string())
                .unwrap_or_else(|| "unknown".to_string())
        } else {
            item.row_status.clone()
        };

        pdf_entries.push(PacketPdfEntry {
            row_index: item.row_index,
            row_id: item.row_id.clone(),
            row_key: item.row_key.clone(),
            row_status: item.row_status.clone(),
            identity_state: id_state,
            relative_path: rel_path,
            bytes: b_len,
            sha256: pdf_sha,
        });
    }

    let final_summary = PacketExportSummary {
        ok: true,
        output_dir: output_dir.display().to_string(),
        source_path: bundle_path.display().to_string(),
        source_kind: rep.source_kind,
        run_id: run_id.clone(),
        complete: rep.complete,
        synthetic_demo: any_synth,
        total_rows: rows.len() as u64,
        accepted_rows,
        review_or_flagged_rows: flagged_rows,
        xlsx_path: output_dir.join("summary.xlsx").display().to_string(),
        xlsx_bytes: xlsx_bytes.len() as u64,
        xlsx_sha256: xlsx_sha,
        pdf_count: pdf_entries.len() as u64,
        pdf_total_bytes,
        manifest_path: output_dir
            .join("PACKET_MANIFEST.json")
            .display()
            .to_string(),
        provenance_note: OFFLINE_PROVENANCE_NOTE,
        pdfs: pdf_entries,
    };

    let manifest_json = serde_json::to_vec_pretty(&final_summary)?;
    used = used.saturating_add(manifest_json.len() as u64);
    if used > limit {
        return Err(IntelError::DiskBudgetExhausted {
            used_bytes: used,
            limit_bytes: limit,
            reason: "deliverable packet manifest exceeds --max-disk budget".to_string(),
        });
    }
    std::fs::write(
        stage_dir.path().join("PACKET_MANIFEST.json"),
        &manifest_json,
    )?;

    // Atomically move staged directory into final destination (refusing if already exists).
    let staged_path = stage_dir.keep();
    if let Err(e) = std::fs::rename(&staged_path, output_dir) {
        let _ = std::fs::remove_dir_all(&staged_path);
        return Err(IntelError::InvalidInput(format!(
            "failed to finalize output directory '{}': {e}",
            output_dir.display()
        )));
    }

    Ok(final_summary)
}

/// Build an in-memory 4-tab sign-off Excel workbook (`.xlsx`) directly from in-memory rows
/// (used by the local loopback dashboard for 1-click browser downloads).
pub fn build_run_xlsx_bytes_from_rows(
    run_id: &str,
    source_kind: &str,
    run_ctx: &ReportRunContext,
    synth_bundle: bool,
    rows: &[DeliverableRowItem],
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let (xlsx_bytes, _, _, _, _) =
        build_xlsx_bytes(run_id, source_kind, run_ctx, synth_bundle, rows)?;
    if (xlsx_bytes.len() as u64) > max_bytes {
        return Err(IntelError::DiskBudgetExhausted {
            used_bytes: xlsx_bytes.len() as u64,
            limit_bytes: max_bytes,
            reason: "generated Excel workbook exceeds bounded download limit".to_string(),
        });
    }
    Ok(xlsx_bytes)
}

/// Build an in-memory compliance packet `.zip` (`summary.xlsx` + 1-page PDF per company + `PACKET_MANIFEST.json`)
/// directly from saved rows for 1-click download from the local loopback UI.
pub fn build_run_packet_zip_bytes_from_rows(
    run_id: &str,
    source_kind: &str,
    run_ctx: &ReportRunContext,
    synth_bundle: bool,
    rows: &[DeliverableRowItem],
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let (xlsx_bytes, accepted_rows, flagged_rows, _facts_exported, any_synth) =
        build_xlsx_bytes(run_id, source_kind, run_ctx, synth_bundle, rows)?;
    let xlsx_sha = hex::encode(Sha256::digest(&xlsx_bytes));

    let mut used = xlsx_bytes.len() as u64;
    if used > max_bytes {
        return Err(IntelError::DiskBudgetExhausted {
            used_bytes: used,
            limit_bytes: max_bytes,
            reason: "deliverable packet exceeds bounded download limit".to_string(),
        });
    }

    let mut cursor = Cursor::new(Vec::with_capacity(xlsx_bytes.len() + 32 * 1024));
    {
        let mut zw = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .unix_permissions(0o644);

        zw.start_file("summary.xlsx", opts)
            .map_err(|e| IntelError::InvalidInput(format!("packet zip error: {e}")))?;
        zw.write_all(&xlsx_bytes)?;

        let mut pdf_entries: Vec<PacketPdfEntry> = Vec::with_capacity(rows.len());
        let mut pdf_total_bytes = 0u64;

        for item in rows {
            let slug_source = if item.row_status == "done" {
                item.record
                    .as_ref()
                    .and_then(|r| {
                        if r.identity_state.is_accepted() {
                            r.fields
                                .get("legal_name")
                                .or_else(|| r.fields.get("filer_name"))
                                .map(|e| val_to_plain(&e.value))
                                .filter(|s| !s.is_empty())
                        } else {
                            None
                        }
                    })
                    .unwrap_or_else(|| item.row_id.clone())
            } else {
                item.row_id.clone()
            };
            let slug = sanitize_filename_slug(&slug_source);
            let rel_path = format!("pdfs/{:04}_{}.pdf", item.row_index, slug);

            let pdf_bytes = render_company_signoff_pdf(
                run_id,
                item.row_index,
                &item.row_id,
                &item.row_key,
                &item.row_status,
                item.record.as_ref(),
                item.deferred.as_ref(),
                synth_bundle,
                source_kind,
                run_ctx,
                None,
            );
            let b_len = pdf_bytes.len() as u64;
            used = used.saturating_add(b_len);
            if used > max_bytes {
                return Err(IntelError::DiskBudgetExhausted {
                    used_bytes: used,
                    limit_bytes: max_bytes,
                    reason: "deliverable packet PDFs exceed bounded download limit".to_string(),
                });
            }

            zw.start_file(&rel_path, opts)
                .map_err(|e| IntelError::InvalidInput(format!("packet zip error: {e}")))?;
            zw.write_all(&pdf_bytes)?;

            let pdf_sha = hex::encode(Sha256::digest(&pdf_bytes));
            pdf_total_bytes = pdf_total_bytes.saturating_add(b_len);
            let id_state = if item.row_status == "done" {
                item.record
                    .as_ref()
                    .map(|r| r.identity_state.as_str().to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            } else {
                item.row_status.clone()
            };
            pdf_entries.push(PacketPdfEntry {
                row_index: item.row_index,
                row_id: item.row_id.clone(),
                row_key: item.row_key.clone(),
                row_status: item.row_status.clone(),
                identity_state: id_state,
                relative_path: rel_path,
                bytes: b_len,
                sha256: pdf_sha,
            });
        }

        let summary = PacketExportSummary {
            ok: true,
            output_dir: ".".to_string(),
            source_path: format!("sqlite:{run_id}"),
            source_kind: "sqlite",
            run_id: run_id.to_string(),
            complete: run_ctx.run_complete,
            synthetic_demo: any_synth,
            total_rows: rows.len() as u64,
            accepted_rows,
            review_or_flagged_rows: flagged_rows,
            xlsx_path: "summary.xlsx".to_string(),
            xlsx_bytes: xlsx_bytes.len() as u64,
            xlsx_sha256: xlsx_sha,
            pdf_count: pdf_entries.len() as u64,
            pdf_total_bytes,
            manifest_path: "PACKET_MANIFEST.json".to_string(),
            provenance_note: OFFLINE_PROVENANCE_NOTE,
            pdfs: pdf_entries,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&summary)?;
        zw.start_file("PACKET_MANIFEST.json", opts)
            .map_err(|e| IntelError::InvalidInput(format!("packet zip error: {e}")))?;
        zw.write_all(&manifest_bytes)?;
        zw.finish()
            .map_err(|e| IntelError::InvalidInput(format!("packet zip finalize error: {e}")))?;
    }

    Ok(cursor.into_inner())
}

// ============================================================================
// Pure-Rust OOXML (.xlsx) Input Reader (zero external XML crates)
// ============================================================================

const MAX_XLSX_INPUT_BYTES: usize = 32 * 1024 * 1024;
const MAX_XLSX_XML_ENTRY_BYTES: u64 = 32 * 1024 * 1024;
const MAX_XLSX_ROWS: usize = 250_000;
const MAX_XLSX_COLS: usize = 512;

#[derive(Debug, Clone, Serialize)]
pub struct ParsedXlsxSheet {
    pub sheet_name: String,
    pub headers: Vec<String>,
    pub row_count: usize,
    pub csv_text: String,
}

/// Returns true if `path` has a `.xlsx` extension (case-insensitive) or starts with ZIP magic `PK\x03\x04`.
pub fn is_xlsx_path(path: &Path) -> bool {
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("xlsx"))
    {
        return true;
    }
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    std::io::Read::read_exact(&mut f, &mut magic).is_ok() && magic == *b"PK\x03\x04"
}

/// Parse the first non-empty worksheet of an Excel `.xlsx` workbook into clean UTF-8 CSV text.
/// Supports Excel, Google Sheets, LibreOffice Calc, Apple Numbers, and openpyxl/pandas `.xlsx` files.
pub fn parse_xlsx_bytes_to_csv(bytes: &[u8]) -> Result<ParsedXlsxSheet> {
    if bytes.is_empty() {
        return Err(IntelError::InvalidInput("Excel file is empty".to_string()));
    }
    if bytes.len() > MAX_XLSX_INPUT_BYTES {
        return Err(IntelError::InvalidInput(format!(
            "Excel file exceeds {} MiB limit",
            MAX_XLSX_INPUT_BYTES / (1024 * 1024)
        )));
    }
    if bytes.len() < 4 || &bytes[..4] != b"PK\x03\x04" {
        return Err(IntelError::InvalidInput(
            "file is not a valid .xlsx workbook (missing ZIP header; legacy .xls binary format is not supported — save as .xlsx or .csv)".to_string(),
        ));
    }

    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| IntelError::InvalidInput(format!("invalid .xlsx archive: {e}")))?;

    // Cap archive entry count and validate archive entries against zip-slip before reading.
    if archive.len() > 2048 {
        return Err(IntelError::InvalidInput(format!(
            ".xlsx archive contains too many entries ({})",
            archive.len()
        )));
    }
    for i in 0..archive.len() {
        let entry = archive
            .by_index_raw(i)
            .map_err(|e| IntelError::InvalidInput(format!("corrupt .xlsx entry: {e}")))?;
        let name = entry.name();
        if name.starts_with('/')
            || name.contains("..")
            || name.contains('\\')
            || name.contains('\0')
        {
            return Err(IntelError::InvalidInput(format!(
                "unsafe path '{name}' inside .xlsx archive"
            )));
        }
    }

    let shared_strings = match read_zip_xml_entry(&mut archive, "xl/sharedStrings.xml")? {
        Some(xml) => parse_shared_strings_xml(&xml),
        None => Vec::new(),
    };

    let (sheet_name, sheet_path) = resolve_first_worksheet(&mut archive)?;
    let sheet_xml = read_zip_xml_entry(&mut archive, &sheet_path)?.ok_or_else(|| {
        IntelError::InvalidInput(format!(
            "worksheet '{sheet_path}' not found inside .xlsx workbook"
        ))
    })?;

    let raw_rows = parse_worksheet_rows_xml(&sheet_xml, &shared_strings)?;
    let mut non_empty_rows: Vec<Vec<String>> = raw_rows
        .into_iter()
        .filter(|r| r.iter().any(|c| !c.trim().is_empty()))
        .collect();

    if non_empty_rows.is_empty() {
        return Err(IntelError::InvalidInput(format!(
            "worksheet '{sheet_name}' contains no data rows"
        )));
    }

    // Trim trailing completely-empty columns from header row.
    let mut header_row = non_empty_rows.remove(0);
    while header_row.last().is_some_and(|h| h.trim().is_empty()) {
        header_row.pop();
    }
    if header_row.is_empty() {
        return Err(IntelError::InvalidInput(format!(
            "worksheet '{sheet_name}' has an empty header row"
        )));
    }
    let col_count = header_row.len();

    let mut out_buf = Vec::new();
    {
        let mut wtr = csv::WriterBuilder::new().from_writer(&mut out_buf);
        wtr.write_record(&header_row)
            .map_err(|e| IntelError::InvalidInput(format!("failed to encode CSV header: {e}")))?;
        for mut row in non_empty_rows.iter().cloned() {
            row.resize(col_count, String::new());
            wtr.write_record(&row)
                .map_err(|e| IntelError::InvalidInput(format!("failed to encode CSV row: {e}")))?;
        }
        wtr.flush()
            .map_err(|e| IntelError::InvalidInput(format!("failed to flush CSV output: {e}")))?;
    }

    let csv_text = String::from_utf8(out_buf)
        .map_err(|e| IntelError::InvalidInput(format!("invalid UTF-8 in converted sheet: {e}")))?;

    Ok(ParsedXlsxSheet {
        sheet_name,
        headers: header_row,
        row_count: non_empty_rows.len(),
        csv_text,
    })
}

fn read_zip_xml_entry(
    archive: &mut zip::ZipArchive<Cursor<&[u8]>>,
    entry_name: &str,
) -> Result<Option<String>> {
    let mut file = match archive.by_name(entry_name) {
        Ok(f) => f,
        Err(zip::result::ZipError::FileNotFound) => return Ok(None),
        Err(e) => {
            return Err(IntelError::InvalidInput(format!(
                "failed to open '{entry_name}' in .xlsx: {e}"
            )));
        }
    };
    if file.size() > MAX_XLSX_XML_ENTRY_BYTES {
        return Err(IntelError::InvalidInput(format!(
            ".xlsx part '{entry_name}' exceeds bounded uncompressed size limit"
        )));
    }
    let mut buf = Vec::new();
    let mut limited = (&mut file).take(MAX_XLSX_XML_ENTRY_BYTES + 1);
    limited.read_to_end(&mut buf)?;
    if (buf.len() as u64) > MAX_XLSX_XML_ENTRY_BYTES {
        return Err(IntelError::InvalidInput(format!(
            ".xlsx part '{entry_name}' exceeded bounded uncompressed size limit"
        )));
    }
    let s = String::from_utf8_lossy(&buf).into_owned();
    Ok(Some(s))
}

fn resolve_first_worksheet(
    archive: &mut zip::ZipArchive<Cursor<&[u8]>>,
) -> Result<(String, String)> {
    let wb_xml = read_zip_xml_entry(archive, "xl/workbook.xml")?;
    let rels_xml = read_zip_xml_entry(archive, "xl/_rels/workbook.xml.rels")?;

    let mut rel_targets: BTreeMap<String, String> = BTreeMap::new();
    if let Some(ref rels) = rels_xml {
        for tag in iter_xml_tags(rels) {
            if tag.local_name() == "Relationship" {
                if let (Some(id), Some(target)) = (tag.attr("Id"), tag.attr("Target")) {
                    rel_targets.insert(id, target);
                }
            }
        }
    }

    if let Some(ref wb) = wb_xml {
        let mut fallback_sheet: Option<(String, String)> = None;
        for tag in iter_xml_tags(wb) {
            if tag.local_name() == "sheet" {
                let name = tag
                    .attr("name")
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "Sheet1".to_string());
                let state = tag.attr("state").unwrap_or_default();
                let rid = tag.attr("id");
                let target = rid
                    .as_deref()
                    .and_then(|r| rel_targets.get(r))
                    .map(|t| normalize_xlsx_target(t))
                    .unwrap_or_else(|| "xl/worksheets/sheet1.xml".to_string());
                if state != "hidden" && state != "veryHidden" {
                    return Ok((name, target));
                }
                if fallback_sheet.is_none() {
                    fallback_sheet = Some((name, target));
                }
            }
        }
        if let Some(found) = fallback_sheet {
            return Ok(found);
        }
    }

    Ok(("Sheet1".to_string(), "xl/worksheets/sheet1.xml".to_string()))
}

fn normalize_xlsx_target(raw: &str) -> String {
    let trimmed = raw.trim_start_matches('/');
    if trimmed.starts_with("xl/") {
        trimmed.to_string()
    } else {
        format!("xl/{trimmed}")
    }
}

fn parse_shared_strings_xml(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_si = false;
    let mut in_rph = false;
    let mut in_t = false;
    let mut cur_si = String::new();
    for tok in iter_xml_tokens(xml) {
        match tok {
            XmlTok::Start(tag) => {
                let name = tag.local_name();
                if name == "si" {
                    in_si = true;
                    in_rph = false;
                    cur_si.clear();
                    if tag.self_closing {
                        out.push(String::new());
                        in_si = false;
                    }
                } else if in_si && name == "rPh" && !tag.self_closing {
                    in_rph = true;
                } else if in_si && !in_rph && name == "t" && !tag.self_closing {
                    in_t = true;
                }
            }
            XmlTok::End(name) => {
                let ln = local_xml_name(name);
                if ln == "t" {
                    in_t = false;
                } else if ln == "rPh" {
                    in_rph = false;
                } else if ln == "si" && in_si {
                    out.push(unescape_excel_text(&cur_si));
                    cur_si.clear();
                    in_si = false;
                    in_rph = false;
                    in_t = false;
                }
            }
            XmlTok::Text(txt) => {
                if in_si && !in_rph && in_t {
                    cur_si.push_str(txt);
                }
            }
        }
    }
    out
}

fn parse_worksheet_rows_xml(xml: &str, shared_strings: &[String]) -> Result<Vec<Vec<String>>> {
    const MAX_XLSX_DECODED_BYTES: usize = 64 * 1024 * 1024;
    let mut decoded_bytes = 0usize;
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut in_row = false;
    let mut cur_row: Vec<String> = Vec::new();
    let mut next_col = 0usize;

    let mut in_cell = false;
    let mut cell_col = 0usize;
    let mut cell_type = String::new();
    let mut in_v = false;
    let mut in_is = false;
    let mut in_rph = false;
    let mut in_t = false;
    let mut cell_v = String::new();
    let mut cell_is_text = String::new();

    for tok in iter_xml_tokens(xml) {
        match tok {
            XmlTok::Start(tag) => {
                let name = tag.local_name();
                match name {
                    "row" => {
                        if rows.len() >= MAX_XLSX_ROWS {
                            return Err(IntelError::InvalidInput(format!(
                                "worksheet exceeds maximum supported row limit ({MAX_XLSX_ROWS})"
                            )));
                        }
                        if !tag.self_closing {
                            in_row = true;
                            cur_row.clear();
                            next_col = 0;
                        }
                    }
                    "c" if in_row => {
                        let col = tag
                            .attr("r")
                            .and_then(|r| parse_col_index_from_ref(&r))
                            .unwrap_or(next_col);
                        if col >= MAX_XLSX_COLS {
                            return Err(IntelError::InvalidInput(format!(
                                "worksheet exceeds maximum supported column limit ({MAX_XLSX_COLS})"
                            )));
                        }
                        next_col = col + 1;
                        if !tag.self_closing {
                            in_cell = true;
                            cell_col = col;
                            cell_type = tag.attr("t").unwrap_or_default();
                            cell_v.clear();
                            cell_is_text.clear();
                            in_v = false;
                            in_is = false;
                            in_t = false;
                        }
                    }
                    "v" if in_cell && !tag.self_closing => {
                        in_v = true;
                    }
                    "is" if in_cell && !tag.self_closing => {
                        in_is = true;
                        in_rph = false;
                    }
                    "rPh" if in_cell && in_is && !tag.self_closing => {
                        in_rph = true;
                    }
                    "t" if in_cell && in_is && !in_rph && !tag.self_closing => {
                        in_t = true;
                    }
                    _ => {}
                }
            }
            XmlTok::End(name) => {
                let ln = local_xml_name(name);
                match ln {
                    "v" => in_v = false,
                    "t" => in_t = false,
                    "rPh" => in_rph = false,
                    "is" => {
                        in_is = false;
                        in_rph = false;
                        in_t = false;
                    }
                    "c" if in_cell => {
                        let value = match cell_type.as_str() {
                            "s" => {
                                let idx = cell_v.trim().parse::<usize>().ok();
                                let s = idx
                                    .and_then(|i| shared_strings.get(i))
                                    .map(String::as_str)
                                    .unwrap_or("");
                                if decoded_bytes.saturating_add(s.len()) > MAX_XLSX_DECODED_BYTES {
                                    return Err(IntelError::InvalidInput(
                                        "expanded .xlsx cell text exceeds 64 MiB safety limit"
                                            .to_string(),
                                    ));
                                }
                                s.to_string()
                            }
                            "inlineStr" => unescape_excel_text(&cell_is_text),
                            "b" => match cell_v.trim() {
                                "1" | "true" | "TRUE" => "TRUE".to_string(),
                                "0" | "false" | "FALSE" => "FALSE".to_string(),
                                other => other.to_string(),
                            },
                            "str" => unescape_excel_text(&cell_v),
                            "e" => String::new(),
                            _ => unescape_excel_text(&cell_v),
                        };
                        decoded_bytes = decoded_bytes.saturating_add(value.len());
                        if decoded_bytes > MAX_XLSX_DECODED_BYTES {
                            return Err(IntelError::InvalidInput(
                                "expanded .xlsx cell text exceeds 64 MiB safety limit".to_string(),
                            ));
                        }
                        if cur_row.len() <= cell_col {
                            cur_row.resize(cell_col + 1, String::new());
                        }
                        cur_row[cell_col] = value;
                        in_cell = false;
                        in_v = false;
                        in_is = false;
                        in_rph = false;
                        in_t = false;
                    }
                    "row" if in_row => {
                        rows.push(std::mem::take(&mut cur_row));
                        in_row = false;
                        in_cell = false;
                        in_v = false;
                        in_is = false;
                        in_rph = false;
                        in_t = false;
                    }
                    _ => {}
                }
            }
            XmlTok::Text(txt) => {
                if in_cell {
                    if in_v {
                        cell_v.push_str(txt);
                    } else if in_is && !in_rph && in_t {
                        cell_is_text.push_str(txt);
                    }
                }
            }
        }
    }

    Ok(rows)
}

fn parse_col_index_from_ref(cell_ref: &str) -> Option<usize> {
    let mut acc: usize = 0;
    let mut saw_letter = false;
    for b in cell_ref.bytes() {
        if b.is_ascii_alphabetic() {
            saw_letter = true;
            let v = (b.to_ascii_uppercase() - b'A') as usize + 1;
            acc = acc.checked_mul(26)?.checked_add(v)?;
        } else {
            break;
        }
    }
    if saw_letter && acc > 0 {
        Some(acc - 1)
    } else {
        None
    }
}

struct XmlStartTag<'a> {
    raw_name: &'a str,
    raw_attrs: &'a str,
    self_closing: bool,
}

impl<'a> XmlStartTag<'a> {
    fn local_name(&self) -> &'a str {
        local_xml_name(self.raw_name)
    }

    fn attr(&self, wanted_local: &str) -> Option<String> {
        let s = self.raw_attrs;
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let name_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
                i += 1;
            }
            let attr_name = &s[name_start..i];
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() || bytes[i] != b'=' {
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                continue;
            }
            i += 1; // skip '='
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let quote = bytes[i];
            if quote != b'"' && quote != b'\'' {
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                continue;
            }
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            let val = &s[val_start..i];
            if i < bytes.len() {
                i += 1;
            }
            if local_xml_name(attr_name) == wanted_local {
                return Some(xml_unescape(val));
            }
        }
        None
    }
}

enum XmlTok<'a> {
    Start(XmlStartTag<'a>),
    End(&'a str),
    Text(&'a str),
}

fn local_xml_name(name: &str) -> &str {
    name.rsplit_once(':').map(|(_, ln)| ln).unwrap_or(name)
}

fn iter_xml_tags(xml: &str) -> Vec<XmlStartTag<'_>> {
    let mut out = Vec::new();
    for tok in iter_xml_tokens(xml) {
        if let XmlTok::Start(tag) = tok {
            out.push(tag);
        }
    }
    out
}

fn iter_xml_tokens(xml: &str) -> Vec<XmlTok<'_>> {
    let mut out = Vec::new();
    let bytes = xml.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            // Skip XML comments <!-- ... -->
            if xml[i..].starts_with("<!--") {
                if let Some(end) = xml[i + 4..].find("-->") {
                    i = i + 4 + end + 3;
                    continue;
                } else {
                    break;
                }
            }
            // Emit CDATA text <![CDATA[ ... ]]>
            if xml[i..].starts_with("<![CDATA[") {
                if let Some(end) = xml[i + 9..].find("]]>") {
                    out.push(XmlTok::Text(&xml[i + 9..i + 9 + end]));
                    i = i + 9 + end + 3;
                    continue;
                } else {
                    break;
                }
            }
            // Skip processing instructions <?...?> or declarations <!...>
            if i + 1 < bytes.len() && (bytes[i + 1] == b'?' || bytes[i + 1] == b'!') {
                if let Some(end) = xml[i + 1..].find('>') {
                    i = i + 1 + end + 1;
                    continue;
                } else {
                    break;
                }
            }
            // Find closing '>' respecting quoted attribute values
            let mut j = i + 1;
            let mut quote: Option<u8> = None;
            while j < bytes.len() {
                let b = bytes[j];
                if let Some(q) = quote {
                    if b == q {
                        quote = None;
                    }
                } else if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    break;
                }
                j += 1;
            }
            if j >= bytes.len() {
                break;
            }
            let inner = xml[i + 1..j].trim();
            i = j + 1;
            if inner.is_empty() {
                continue;
            }
            if let Some(end_name) = inner.strip_prefix('/') {
                out.push(XmlTok::End(end_name.trim()));
            } else {
                let (body, self_closing) = match inner.strip_suffix('/') {
                    Some(b) => (b.trim_end(), true),
                    None => (inner, false),
                };
                let split_at = body
                    .find(|c: char| c.is_ascii_whitespace())
                    .unwrap_or(body.len());
                let raw_name = &body[..split_at];
                let raw_attrs = &body[split_at..];
                out.push(XmlTok::Start(XmlStartTag {
                    raw_name,
                    raw_attrs,
                    self_closing,
                }));
            }
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                i += 1;
            }
            out.push(XmlTok::Text(&xml[start..i]));
        }
    }
    out
}

fn unescape_excel_text(s: &str) -> String {
    let xml_decoded = xml_unescape(s);
    // Excel encodes literal CR inside shared strings as `_x000D_`.
    xml_decoded.replace("_x000D_", "")
}

fn xml_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.as_bytes().iter().take(16).position(|&b| b == b';') {
            let ent = &after[..semi];
            let decoded: Option<char> = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    u32::from_str_radix(&ent[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}
