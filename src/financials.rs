use crate::error::{IntelError, Result};
use crate::normalize::normalize_cik;
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Precedence-ordered US-GAAP concepts per supported financial metric (never summed together!).
const REVENUE_CONCEPTS: &[&str] = &[
    "RevenueFromContractWithCustomerExcludingAssessedTax",
    "Revenues",
    "SalesRevenueNet",
    "RevenueFromContractWithCustomerIncludingAssessedTax",
];
const NET_INCOME_CONCEPTS: &[&str] = &["NetIncomeLoss", "ProfitLoss"];
const ASSETS_CONCEPTS: &[&str] = &["Assets"];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FinancialDiagnostic {
    pub code: String,
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinancialFact {
    pub metric: String,
    pub taxonomy: String,
    pub concept: String,
    pub unit: String,
    /// Exact supplied decimal/integer string (never rounded through binary float).
    pub value: String,
    pub fiscal_year: Option<i64>,
    pub fiscal_period: String,
    /// `"annual_flow"`, `"instant"`, `"quarterly_flow"`, `"ytd_flow"`, or `"other"`.
    pub period_type: String,
    pub start_date: Option<String>,
    pub end_date: String,
    pub form: String,
    pub filed_date: String,
    pub accession: String,
    pub filing_url: String,
    pub is_amendment: bool,
    pub selection_reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub superseded_accessions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub corroborating_accessions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternative_start_dates: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternative_fiscal_years: Vec<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filing_url_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance_strength: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisputedFinancialFact {
    pub metric: String,
    pub taxonomy: String,
    pub concept: String,
    pub unit: String,
    pub end_date: String,
    pub filed_date: String,
    pub accession: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accessions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub start_dates: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_amendment: Option<bool>,
    pub conflicting_values: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeriodGrowth {
    pub metric: String,
    pub unit: String,
    pub from_end_date: String,
    pub to_end_date: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_start_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_start_date: Option<String>,
    pub from_value: String,
    pub to_value: String,
    pub growth_pct: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comparison_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld_reason: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompanyFinancialSummary {
    pub cik: String,
    pub entity_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_filings_url: Option<String>,
    pub facts: Vec<FinancialFact>,
    pub growth: Vec<PeriodGrowth>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snapshot_changes: Vec<PeriodGrowth>,
    pub skipped_incompatible_count: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rejection_reasons: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disputed_facts: Vec<DisputedFinancialFact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<FinancialDiagnostic>,
    pub coverage_note: String,
}

#[derive(Debug, Clone)]
enum RawJsonVal {
    Null,
    Bool,
    Array,
    Object,
    Number(String),
    Str(String),
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn parse_string(&mut self) -> Option<String> {
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Some(out);
            }
            if b == b'\\' {
                let esc = *self.bytes.get(self.pos)?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let u1 = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&u1)
                            && self.bytes.get(self.pos..self.pos + 2) == Some(b"\\u")
                        {
                            self.pos += 2;
                            let u2 = self.parse_hex4()?;
                            let code =
                                0x10000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                            out.push(char::from_u32(code)?);
                        } else {
                            out.push(char::from_u32(u1 as u32)?);
                        }
                    }
                    _ => return None,
                }
            } else {
                let start = self.pos - 1;
                while self.pos < self.bytes.len()
                    && self.bytes[self.pos] != b'"'
                    && self.bytes[self.pos] != b'\\'
                {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
                out.push_str(s);
            }
        }
        None
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let slice = self.bytes.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        let s = std::str::from_utf8(slice).ok()?;
        u16::from_str_radix(s, 16).ok()
    }

    fn parse_number_raw(&mut self) -> Option<String> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len()
            && !matches!(
                self.bytes[self.pos],
                b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n'
            )
        {
            self.pos += 1;
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        Some(raw.to_string())
    }

    fn skip_value(&mut self) -> Option<()> {
        let b = self.peek()?;
        match b {
            b'"' => {
                self.parse_string()?;
            }
            b'{' => {
                self.pos += 1;
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    self.parse_string()?;
                    self.skip_ws();
                    if self.bytes.get(self.pos) != Some(&b':') {
                        return None;
                    }
                    self.pos += 1;
                    self.skip_value()?;
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            break;
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    self.skip_value()?;
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            break;
                        }
                        _ => return None,
                    }
                }
            }
            _ => {
                self.parse_number_raw()?;
            }
        }
        Some(())
    }

    fn parse_raw_val(&mut self) -> Option<RawJsonVal> {
        let b = self.peek()?;
        match b {
            b'"' => Some(RawJsonVal::Str(self.parse_string()?)),
            b'n' => {
                self.bytes.get(self.pos..self.pos + 4)?;
                self.pos += 4;
                Some(RawJsonVal::Null)
            }
            b't' => {
                self.bytes.get(self.pos..self.pos + 4)?;
                self.pos += 4;
                Some(RawJsonVal::Bool)
            }
            b'f' => {
                self.bytes.get(self.pos..self.pos + 5)?;
                self.pos += 5;
                Some(RawJsonVal::Bool)
            }
            b'[' => {
                self.skip_value()?;
                Some(RawJsonVal::Array)
            }
            b'{' => {
                self.skip_value()?;
                Some(RawJsonVal::Object)
            }
            b'-' | b'0'..=b'9' => Some(RawJsonVal::Number(self.parse_number_raw()?)),
            _ => None,
        }
    }
}

/// Extract exact raw JSON `val` tokens for supported US-GAAP concepts without losing precision
/// to IEEE-754 f64 (and without altering `serde_json` global features).
fn extract_raw_us_gaap_vals(
    body: &[u8],
    wanted: &BTreeSet<&str>,
) -> BTreeMap<(String, String), Vec<Option<RawJsonVal>>> {
    let mut result = BTreeMap::new();
    let mut c = JsonCursor::new(body);
    if c.peek() != Some(b'{') {
        return result;
    }
    c.pos += 1;
    if c.peek() == Some(b'}') {
        return result;
    }
    while let Some(k) = c.parse_string() {
        c.skip_ws();
        if c.bytes.get(c.pos) != Some(&b':') {
            break;
        }
        c.pos += 1;
        if k == "facts" && c.peek() == Some(b'{') {
            c.pos += 1;
            if c.peek() != Some(b'}') {
                while let Some(fk) = c.parse_string() {
                    c.skip_ws();
                    if c.bytes.get(c.pos) != Some(&b':') {
                        break;
                    }
                    c.pos += 1;
                    if fk == "us-gaap" && c.peek() == Some(b'{') {
                        c.pos += 1;
                        if c.peek() != Some(b'}') {
                            while let Some(concept) = c.parse_string() {
                                c.skip_ws();
                                if c.bytes.get(c.pos) != Some(&b':') {
                                    break;
                                }
                                c.pos += 1;
                                if wanted.contains(concept.as_str()) && c.peek() == Some(b'{') {
                                    parse_concept_raw_vals(&mut c, &concept, &mut result);
                                } else if c.skip_value().is_none() {
                                    break;
                                }
                                match c.peek() {
                                    Some(b',') => c.pos += 1,
                                    Some(b'}') => {
                                        c.pos += 1;
                                        break;
                                    }
                                    _ => break,
                                }
                            }
                        } else {
                            c.pos += 1;
                        }
                    } else if c.skip_value().is_none() {
                        break;
                    }
                    match c.peek() {
                        Some(b',') => c.pos += 1,
                        Some(b'}') => {
                            c.pos += 1;
                            break;
                        }
                        _ => break,
                    }
                }
            } else {
                c.pos += 1;
            }
        } else if c.skip_value().is_none() {
            break;
        }
        match c.peek() {
            Some(b',') => c.pos += 1,
            Some(b'}') => break,
            _ => break,
        }
    }
    result
}

fn parse_concept_raw_vals(
    c: &mut JsonCursor<'_>,
    concept: &str,
    out: &mut BTreeMap<(String, String), Vec<Option<RawJsonVal>>>,
) {
    if c.peek() != Some(b'{') {
        return;
    }
    c.pos += 1;
    if c.peek() == Some(b'}') {
        c.pos += 1;
        return;
    }
    loop {
        let Some(ck) = c.parse_string() else { return };
        c.skip_ws();
        if c.bytes.get(c.pos) != Some(&b':') {
            return;
        }
        c.pos += 1;
        if ck == "units" && c.peek() == Some(b'{') {
            c.pos += 1;
            if c.peek() != Some(b'}') {
                loop {
                    let Some(unit) = c.parse_string() else { return };
                    c.skip_ws();
                    if c.bytes.get(c.pos) != Some(&b':') {
                        return;
                    }
                    c.pos += 1;
                    if c.peek() == Some(b'[') {
                        c.pos += 1;
                        let mut vals = Vec::new();
                        if c.peek() != Some(b']') {
                            loop {
                                if c.peek() == Some(b'{') {
                                    c.pos += 1;
                                    let mut found_val: Option<RawJsonVal> = None;
                                    if c.peek() != Some(b'}') {
                                        loop {
                                            let Some(ek) = c.parse_string() else { return };
                                            c.skip_ws();
                                            if c.bytes.get(c.pos) != Some(&b':') {
                                                return;
                                            }
                                            c.pos += 1;
                                            if ek == "val" {
                                                found_val = c.parse_raw_val();
                                            } else if c.skip_value().is_none() {
                                                return;
                                            }
                                            match c.peek() {
                                                Some(b',') => c.pos += 1,
                                                Some(b'}') => {
                                                    c.pos += 1;
                                                    break;
                                                }
                                                _ => return,
                                            }
                                        }
                                    } else {
                                        c.pos += 1;
                                    }
                                    vals.push(found_val);
                                } else {
                                    if c.skip_value().is_none() {
                                        return;
                                    }
                                    vals.push(None);
                                }
                                match c.peek() {
                                    Some(b',') => c.pos += 1,
                                    Some(b']') => {
                                        c.pos += 1;
                                        break;
                                    }
                                    _ => return,
                                }
                            }
                        } else {
                            c.pos += 1;
                        }
                        out.insert((concept.to_string(), unit), vals);
                    } else if c.skip_value().is_none() {
                        return;
                    }
                    match c.peek() {
                        Some(b',') => c.pos += 1,
                        Some(b'}') => {
                            c.pos += 1;
                            break;
                        }
                        _ => return,
                    }
                }
            } else {
                c.pos += 1;
            }
        } else if c.skip_value().is_none() {
            return;
        }
        match c.peek() {
            Some(b',') => c.pos += 1,
            Some(b'}') => {
                c.pos += 1;
                break;
            }
            _ => return,
        }
    }
}

#[derive(Debug, Clone)]
struct ExactDecimal {
    neg: bool,
    /// ASCII digits with no leading zeros (except `"0"`).
    int_digits: String,
    /// ASCII digits after the decimal point (trailing zeros trimmed for comparison).
    frac_digits: String,
}

impl ExactDecimal {
    fn is_zero(&self) -> bool {
        self.int_digits == "0" && self.frac_digits.is_empty()
    }

    fn parse_strict(raw: &str) -> std::result::Result<Self, &'static str> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("empty_value");
        }
        let lower = s.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "nan"
                | "inf"
                | "-inf"
                | "+inf"
                | "infinity"
                | "-infinity"
                | "+infinity"
                | "null"
                | "true"
                | "false"
        ) {
            return Err("non_numeric_or_nonfinite_value");
        }
        let (neg, unsigned) = if let Some(rest) = s.strip_prefix('-') {
            (true, rest)
        } else if s.starts_with('+') {
            return Err("invalid_numeric_syntax");
        } else {
            (false, s)
        };
        let (mant, exp_i): (&str, i32) = if let Some((m, e)) = unsigned.split_once(['e', 'E']) {
            let parsed_exp: i32 = e.parse().map_err(|_| "invalid_exponent")?;
            if !(-100..=100).contains(&parsed_exp) {
                return Err("exponent_out_of_range");
            }
            (m, parsed_exp)
        } else {
            (unsigned, 0)
        };
        let (int_p, frac_p) = match mant.split_once('.') {
            Some((i, f)) => {
                if i.is_empty()
                    || f.is_empty()
                    || !i.bytes().all(|b| b.is_ascii_digit())
                    || !f.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err("invalid_numeric_syntax");
                }
                (i, f)
            }
            None => {
                if mant.is_empty() || !mant.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("invalid_numeric_syntax");
                }
                (mant, "")
            }
        };
        // Reject leading zeros on multi-digit integers ("0123").
        if int_p.len() > 1 && int_p.starts_with('0') {
            return Err("invalid_numeric_syntax");
        }

        let mut all_digits = String::with_capacity(int_p.len() + frac_p.len());
        all_digits.push_str(int_p);
        all_digits.push_str(frac_p);
        let point_pos = int_p.len() as i32 + exp_i;
        let (mut int_digits, mut frac_digits) = if point_pos <= 0 {
            let zeros = "0".repeat((-point_pos) as usize);
            ("0".to_string(), format!("{zeros}{all_digits}"))
        } else if (point_pos as usize) >= all_digits.len() {
            let zeros = "0".repeat(point_pos as usize - all_digits.len());
            (format!("{all_digits}{zeros}"), String::new())
        } else {
            let split = point_pos as usize;
            (
                all_digits[..split].to_string(),
                all_digits[split..].to_string(),
            )
        };
        let trimmed_int = int_digits.trim_start_matches('0');
        int_digits = if trimmed_int.is_empty() {
            "0".to_string()
        } else {
            trimmed_int.to_string()
        };
        while frac_digits.ends_with('0') {
            frac_digits.pop();
        }
        let is_zero = int_digits == "0" && frac_digits.is_empty();
        Ok(Self {
            neg: neg && !is_zero,
            int_digits,
            frac_digits,
        })
    }

    fn cmp_numeric(&self, other: &Self) -> std::cmp::Ordering {
        match (self.neg, other.neg) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (false, false) => cmp_unsigned_dec(self, other),
            (true, true) => cmp_unsigned_dec(other, self),
        }
    }

    fn to_scaled_digits(&self, scale: usize) -> String {
        let mut s = format!("{}{}", self.int_digits, self.frac_digits);
        if scale > self.frac_digits.len() {
            s.push_str(&"0".repeat(scale - self.frac_digits.len()));
        }
        let t = s.trim_start_matches('0');
        if t.is_empty() {
            "0".to_string()
        } else {
            t.to_string()
        }
    }
}

fn cmp_unsigned_dec(a: &ExactDecimal, b: &ExactDecimal) -> std::cmp::Ordering {
    a.int_digits
        .len()
        .cmp(&b.int_digits.len())
        .then_with(|| a.int_digits.cmp(&b.int_digits))
        .then_with(|| a.frac_digits.cmp(&b.frac_digits))
}

fn cmp_uint_str(a: &str, b: &str) -> std::cmp::Ordering {
    let ta = a.trim_start_matches('0');
    let tb = b.trim_start_matches('0');
    let a = if ta.is_empty() { "0" } else { ta };
    let b = if tb.is_empty() { "0" } else { tb };
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn sub_uint_str(a: &str, b: &str) -> String {
    // Assumes a >= b.
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut out = Vec::with_capacity(ab.len());
    let mut borrow = 0i32;
    let mut i = ab.len();
    let mut j = bb.len();
    while i > 0 {
        i -= 1;
        let da = (ab[i] - b'0') as i32 - borrow;
        let db = if j > 0 {
            j -= 1;
            (bb[j] - b'0') as i32
        } else {
            0
        };
        if da < db {
            out.push((da + 10 - db) as u8 + b'0');
            borrow = 1;
        } else {
            out.push((da - db) as u8 + b'0');
            borrow = 0;
        }
    }
    while out.len() > 1 && out.last() == Some(&b'0') {
        out.pop();
    }
    out.reverse();
    String::from_utf8(out).unwrap()
}

fn add_uint_str(a: &str, b: &str) -> String {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut out = Vec::with_capacity(ab.len().max(bb.len()) + 1);
    let mut carry = 0u8;
    let mut i = ab.len();
    let mut j = bb.len();
    while i > 0 || j > 0 || carry > 0 {
        let da = if i > 0 {
            i -= 1;
            ab[i] - b'0'
        } else {
            0
        };
        let db = if j > 0 {
            j -= 1;
            bb[j] - b'0'
        } else {
            0
        };
        let s = da + db + carry;
        out.push((s % 10) + b'0');
        carry = s / 10;
    }
    while out.len() > 1 && out.last() == Some(&b'0') {
        out.pop();
    }
    out.reverse();
    String::from_utf8(out).unwrap()
}

fn divmod_uint_str(num: &str, den: &str) -> (String, String) {
    let mut rem = "0".to_string();
    let mut quot = String::with_capacity(num.len());
    for &b in num.as_bytes() {
        let mut cur = if rem == "0" {
            String::new()
        } else {
            rem.clone()
        };
        cur.push(b as char);
        let t = cur.trim_start_matches('0');
        let cur = if t.is_empty() {
            "0".to_string()
        } else {
            t.to_string()
        };
        let mut digit = 0u8;
        let mut r = cur;
        while cmp_uint_str(&r, den) != std::cmp::Ordering::Less {
            r = sub_uint_str(&r, den);
            digit += 1;
        }
        quot.push((digit + b'0') as char);
        rem = r;
    }
    let qt = quot.trim_start_matches('0');
    let quot = if qt.is_empty() {
        "0".to_string()
    } else {
        qt.to_string()
    };
    (quot, rem)
}

/// Exact decimal YoY growth percentage rounded half-away-from-zero to 2 decimal places.
/// Returns `None` if `prev <= 0`.
fn compute_growth_pct_exact(prev: &ExactDecimal, curr: &ExactDecimal) -> Option<String> {
    if prev.neg || prev.is_zero() {
        return None;
    }
    let scale = prev.frac_digits.len().max(curr.frac_digits.len());
    let p_s = prev.to_scaled_digits(scale);
    let c_s = curr.to_scaled_digits(scale);
    let (diff_neg, abs_diff) = if curr.neg {
        (true, add_uint_str(&p_s, &c_s))
    } else {
        match cmp_uint_str(&c_s, &p_s) {
            std::cmp::Ordering::Less => (true, sub_uint_str(&p_s, &c_s)),
            _ => (false, sub_uint_str(&c_s, &p_s)),
        }
    };
    let scaled_num = if abs_diff == "0" {
        "0".to_string()
    } else {
        format!("{abs_diff}0000")
    };
    let (mut q, r) = divmod_uint_str(&scaled_num, &p_s);
    let twice_r = add_uint_str(&r, &r);
    if cmp_uint_str(&twice_r, &p_s) != std::cmp::Ordering::Less {
        q = add_uint_str(&q, "1");
    }
    if q == "0" {
        return Some("0.00".to_string());
    }
    let (int_part, frac_part) = if q.len() <= 2 {
        ("0".to_string(), format!("{q:0>2}"))
    } else {
        let split = q.len() - 2;
        (q[..split].to_string(), q[split..].to_string())
    };
    if diff_neg {
        Some(format!("-{int_part}.{frac_part}"))
    } else {
        Some(format!("{int_part}.{frac_part}"))
    }
}

fn parse_strict_iso_date(raw: &str) -> Option<NaiveDate> {
    let s = raw.trim();
    if s.len() != 10 {
        return None;
    }
    let d = NaiveDate::parse_from_str(s, "%Y-%m-%d").ok()?;
    if d.format("%Y-%m-%d").to_string() == s {
        Some(d)
    } else {
        None
    }
}

fn is_valid_currency_unit(unit: &str) -> bool {
    let u = unit.trim();
    u.len() == 3 && u.bytes().all(|b| b.is_ascii_uppercase()) && u != "XXX"
}

/// Validate standard SEC EDGAR accession number shape (`NNNNNNNNNN-NN-NNNNNN`).
/// Never assumes the accession prefix alone establishes issuer identity.
pub fn is_valid_sec_accession(raw: &str) -> bool {
    let b = raw.as_bytes();
    b.len() == 20
        && b[10] == b'-'
        && b[13] == b'-'
        && b[0..10].iter().all(|c| c.is_ascii_digit())
        && b[11..13].iter().all(|c| c.is_ascii_digit())
        && b[14..20].iter().all(|c| c.is_ascii_digit())
}

fn build_direct_filing_url(cik_dir: &str, accession: &str) -> (String, &'static str, &'static str) {
    if accession.is_empty() {
        (
            String::new(),
            "omitted_missing_accession",
            "missing_accession",
        )
    } else if is_valid_sec_accession(accession) {
        let acc_nodash = accession.replace('-', "");
        (
            format!(
                "https://www.sec.gov/Archives/edgar/data/{cik_dir}/{acc_nodash}/{accession}-index.htm"
            ),
            "direct_filing",
            "standard_accession",
        )
    } else {
        (
            String::new(),
            "omitted_nonstandard_accession",
            "weak_nonstandard_accession",
        )
    }
}

fn bump_reason(reasons: &mut BTreeMap<String, usize>, reason: &str) {
    *reasons.entry(reason.to_string()).or_insert(0) += 1;
}

/// Parse SEC EDGAR `companyfacts/CIK##########.json` strictly for a confirmed issuer CIK.
/// Preserves exact supplied decimals (never rounded through binary float), rejects wrong issuers,
/// non-numeric/null/bool/array/object values, non-monetary units, invalid calendar dates,
/// and impossible chronologies, and withholds disputed same-rank observations regardless of order.
pub fn parse_sec_company_facts(
    expected_cik_raw: &str,
    body: &[u8],
) -> Result<CompanyFinancialSummary> {
    let expected_cik = normalize_cik(expected_cik_raw).ok_or_else(|| {
        IntelError::InvalidInput(format!("invalid expected CIK '{expected_cik_raw}'"))
    })?;
    let val: Value = serde_json::from_slice(body)?;
    let raw_cik = val
        .get("cik")
        .and_then(|v| {
            v.as_u64()
                .map(|n| n.to_string())
                .or_else(|| v.as_str().map(str::to_string))
        })
        .ok_or_else(|| IntelError::InvalidInput("companyfacts JSON missing 'cik'".to_string()))?;
    let actual_cik = normalize_cik(&raw_cik).ok_or_else(|| {
        IntelError::InvalidInput(format!("companyfacts JSON has invalid CIK '{raw_cik}'"))
    })?;
    if actual_cik != expected_cik {
        return Err(IntelError::InvalidInput(format!(
            "SEC companyfacts issuer mismatch: expected CIK {expected_cik}, payload belongs to CIK {actual_cik}"
        )));
    }

    let wanted: BTreeSet<&str> = REVENUE_CONCEPTS
        .iter()
        .chain(NET_INCOME_CONCEPTS.iter())
        .chain(ASSETS_CONCEPTS.iter())
        .copied()
        .collect();
    let raw_vals_map = extract_raw_us_gaap_vals(body, &wanted);

    let entity_name = val
        .get("entityName")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let cik_num_str = actual_cik.trim_start_matches('0');
    let cik_dir = if cik_num_str.is_empty() {
        "0"
    } else {
        cik_num_str
    };
    let issuer_filings_url =
        format!("https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={actual_cik}");
    let us_gaap = val.pointer("/facts/us-gaap").and_then(|v| v.as_object());

    let mut chosen: Vec<FinancialFact> = Vec::new();
    let mut disputed_facts: Vec<DisputedFinancialFact> = Vec::new();
    let mut disputed_end_dates: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut diagnostics_set: BTreeSet<FinancialDiagnostic> = BTreeSet::new();
    let mut skipped_incompatible_count = 0usize;
    let mut rejection_reasons: BTreeMap<String, usize> = BTreeMap::new();

    if let Some(tax) = us_gaap {
        for (metric, concepts, is_instant) in [
            ("annual_revenue", REVENUE_CONCEPTS, false),
            ("net_income", NET_INCOME_CONCEPTS, false),
            ("total_assets", ASSETS_CONCEPTS, true),
        ] {
            type PeriodCand = (usize, ExactDecimal, FinancialFact);
            let mut candidates_by_period: BTreeMap<(String, String), Vec<PeriodCand>> =
                BTreeMap::new();

            for (prio, concept) in concepts.iter().enumerate() {
                let Some(units_obj) = tax
                    .get(*concept)
                    .and_then(|c| c.get("units"))
                    .and_then(|u| u.as_object())
                else {
                    continue;
                };
                for (unit, entries_v) in units_obj {
                    let Some(entries) = entries_v.as_array() else {
                        continue;
                    };
                    if !is_valid_currency_unit(unit) {
                        skipped_incompatible_count += entries.len();
                        if !entries.is_empty() {
                            *rejection_reasons
                                .entry("incompatible_unit".to_string())
                                .or_insert(0) += entries.len();
                        }
                        continue;
                    }
                    let raw_list = raw_vals_map.get(&((*concept).to_string(), unit.clone()));

                    for (idx, item) in entries.iter().enumerate() {
                        let form = item
                            .get("form")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .trim()
                            .to_ascii_uppercase();
                        if !matches!(form.as_str(), "10-K" | "10-K/A") {
                            skipped_incompatible_count += 1;
                            bump_reason(&mut rejection_reasons, "unsupported_form");
                            continue;
                        }
                        let fp = item
                            .get("fp")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .trim()
                            .to_ascii_uppercase();
                        if !fp.is_empty() && fp != "FY" {
                            skipped_incompatible_count += 1;
                            bump_reason(&mut rejection_reasons, "non_annual_fiscal_period");
                            continue;
                        }
                        let Some(filed_raw) = item.get("filed").and_then(|v| v.as_str()) else {
                            skipped_incompatible_count += 1;
                            bump_reason(&mut rejection_reasons, "missing_filed_date");
                            continue;
                        };
                        let Some(filed_d) = parse_strict_iso_date(filed_raw) else {
                            skipped_incompatible_count += 1;
                            bump_reason(&mut rejection_reasons, "invalid_filed_date");
                            continue;
                        };
                        let Some(end_raw) = item.get("end").and_then(|v| v.as_str()) else {
                            skipped_incompatible_count += 1;
                            bump_reason(&mut rejection_reasons, "missing_end_date");
                            continue;
                        };
                        let Some(end_d) = parse_strict_iso_date(end_raw) else {
                            skipped_incompatible_count += 1;
                            bump_reason(&mut rejection_reasons, "invalid_end_date");
                            continue;
                        };
                        if filed_d < end_d {
                            skipped_incompatible_count += 1;
                            bump_reason(&mut rejection_reasons, "filed_before_period_end");
                            continue;
                        }
                        let start_s = item.get("start").and_then(|v| v.as_str());
                        let period_type = if is_instant {
                            if start_s.is_some() {
                                skipped_incompatible_count += 1;
                                bump_reason(&mut rejection_reasons, "instant_has_start_date");
                                continue;
                            }
                            "instant"
                        } else {
                            let Some(st) = start_s else {
                                skipped_incompatible_count += 1;
                                bump_reason(&mut rejection_reasons, "missing_start_date");
                                continue;
                            };
                            let Some(start_d) = parse_strict_iso_date(st) else {
                                skipped_incompatible_count += 1;
                                bump_reason(&mut rejection_reasons, "invalid_start_date");
                                continue;
                            };
                            let days = (end_d - start_d).num_days();
                            if !(350..=380).contains(&days) {
                                skipped_incompatible_count += 1;
                                bump_reason(&mut rejection_reasons, "non_annual_duration");
                                continue;
                            }
                            "annual_flow"
                        };

                        let raw_val = raw_list
                            .and_then(|list| list.get(idx))
                            .and_then(|opt| opt.as_ref());
                        let value_str = match raw_val {
                            Some(RawJsonVal::Number(s)) => s.clone(),
                            Some(RawJsonVal::Str(s)) => s.trim().to_string(),
                            Some(RawJsonVal::Null) | None => {
                                skipped_incompatible_count += 1;
                                bump_reason(&mut rejection_reasons, "null_or_missing_value");
                                continue;
                            }
                            Some(RawJsonVal::Bool) => {
                                skipped_incompatible_count += 1;
                                bump_reason(&mut rejection_reasons, "boolean_value");
                                continue;
                            }
                            Some(RawJsonVal::Array) => {
                                skipped_incompatible_count += 1;
                                bump_reason(&mut rejection_reasons, "array_value");
                                continue;
                            }
                            Some(RawJsonVal::Object) => {
                                skipped_incompatible_count += 1;
                                bump_reason(&mut rejection_reasons, "object_value");
                                continue;
                            }
                        };
                        let dec = match ExactDecimal::parse_strict(&value_str) {
                            Ok(d) => d,
                            Err(reason) => {
                                skipped_incompatible_count += 1;
                                bump_reason(&mut rejection_reasons, reason);
                                continue;
                            }
                        };

                        let filed_date = filed_raw.trim().to_string();
                        let end_s = end_raw.trim().to_string();
                        let accession = match item.get("accn") {
                            Some(v) => v.as_str().unwrap_or("").trim().to_string(),
                            None => String::new(),
                        };
                        let (filing_url, url_kind, prov_strength) =
                            build_direct_filing_url(cik_dir, &accession);
                        if accession.is_empty() {
                            diagnostics_set.insert(FinancialDiagnostic {
                                code: "missing_accession_reference".to_string(),
                                severity: "warning".to_string(),
                                metric: Some(metric.to_string()),
                                unit: Some(unit.clone()),
                                end_date: Some(end_s.clone()),
                                reference: None,
                                message: "observation omits accession number; direct filing link omitted (use issuer SEC page instead)".to_string(),
                            });
                        } else if !is_valid_sec_accession(&accession) {
                            diagnostics_set.insert(FinancialDiagnostic {
                                code: "nonstandard_accession_reference".to_string(),
                                severity: "warning".to_string(),
                                metric: Some(metric.to_string()),
                                unit: Some(unit.clone()),
                                end_date: Some(end_s.clone()),
                                reference: Some(accession.clone()),
                                message: format!(
                                    "accession reference '{accession}' does not match standard SEC format NNNNNNNNNN-NN-NNNNNN; direct filing link omitted and fact retained with weaker provenance"
                                ),
                            });
                        }
                        let is_amendment = form == "10-K/A";
                        let fy = item.get("fy").and_then(|v| v.as_i64());

                        let fact = FinancialFact {
                            metric: metric.to_string(),
                            taxonomy: "us-gaap".to_string(),
                            concept: (*concept).to_string(),
                            unit: unit.clone(),
                            value: value_str,
                            fiscal_year: fy,
                            fiscal_period: if fp.is_empty() { "FY".to_string() } else { fp },
                            period_type: period_type.to_string(),
                            start_date: start_s.map(|s| s.trim().to_string()),
                            end_date: end_s.clone(),
                            form,
                            filed_date: filed_date.clone(),
                            accession,
                            filing_url,
                            is_amendment,
                            selection_reason: format!(
                                "concept precedence #{} ({concept}), {} filing filed {filed_date}",
                                prio + 1,
                                if is_amendment {
                                    "amendment 10-K/A"
                                } else {
                                    "annual 10-K"
                                }
                            ),
                            superseded_accessions: Vec::new(),
                            corroborating_accessions: Vec::new(),
                            alternative_start_dates: Vec::new(),
                            alternative_fiscal_years: Vec::new(),
                            filing_url_kind: Some(url_kind.to_string()),
                            provenance_strength: Some(prov_strength.to_string()),
                        };

                        candidates_by_period
                            .entry((end_s, unit.clone()))
                            .or_default()
                            .push((prio, dec, fact));
                    }
                }
            }

            // Reconcile each (end_date, unit) period completely order-independently.
            // Substantive rank is strictly (concept precedence, filed_date, is_amendment);
            // accession string lexical order is NEVER used to pick a financial amount.
            for ((end_s, unit), cands) in candidates_by_period {
                let best_prio = cands.iter().map(|(p, _, _)| *p).min().unwrap();
                let mut same_concept: Vec<(ExactDecimal, FinancialFact)> = Vec::new();
                let mut superseded: BTreeSet<String> = BTreeSet::new();
                for (p, dec, f) in cands {
                    if p == best_prio {
                        same_concept.push((dec, f));
                    } else if !f.accession.is_empty() {
                        superseded.insert(f.accession);
                    }
                }
                let best_rank = same_concept
                    .iter()
                    .map(|(_, f)| (f.filed_date.clone(), f.is_amendment))
                    .max()
                    .unwrap();
                let mut top_rank_items: Vec<(ExactDecimal, FinancialFact)> = Vec::new();
                for (dec, f) in same_concept {
                    let r = (f.filed_date.clone(), f.is_amendment);
                    if r == best_rank {
                        top_rank_items.push((dec, f));
                    } else if !f.accession.is_empty() {
                        superseded.insert(f.accession);
                    }
                }

                // Collect deterministic sorted references for all top-rank observations.
                let top_accessions: BTreeSet<String> = top_rank_items
                    .iter()
                    .filter(|(_, f)| !f.accession.is_empty())
                    .map(|(_, f)| f.accession.clone())
                    .collect();
                let top_starts: BTreeSet<String> = top_rank_items
                    .iter()
                    .filter_map(|(_, f)| f.start_date.clone())
                    .collect();
                let top_fys: BTreeSet<i64> = top_rank_items
                    .iter()
                    .filter_map(|(_, f)| f.fiscal_year)
                    .collect();

                // Check whether all top-ranked observations agree numerically.
                let first_dec = &top_rank_items[0].0;
                let has_conflict = top_rank_items
                    .iter()
                    .any(|(d, _)| d.cmp_numeric(first_dec) != std::cmp::Ordering::Equal);
                if has_conflict {
                    let mut val_pairs: Vec<(&ExactDecimal, &str)> = top_rank_items
                        .iter()
                        .map(|(d, f)| (d, f.value.as_str()))
                        .collect();
                    val_pairs
                        .sort_by(|(da, sa), (db, sb)| da.cmp_numeric(db).then_with(|| sa.cmp(sb)));
                    let mut values: Vec<String> =
                        val_pairs.into_iter().map(|(_, s)| s.to_string()).collect();
                    values.dedup();
                    let acc_list: Vec<String> = top_accessions.iter().cloned().collect();
                    let acc_display = acc_list.join(", ");
                    let sample_concept = top_rank_items[0].1.concept.clone();
                    let form_str = if best_rank.1 { "10-K/A" } else { "10-K" }.to_string();
                    skipped_incompatible_count += top_rank_items.len();
                    bump_reason(&mut rejection_reasons, "conflicting_same_rank_observations");
                    disputed_end_dates
                        .entry((metric.to_string(), unit.clone()))
                        .or_default()
                        .insert(end_s.clone());
                    disputed_facts.push(DisputedFinancialFact {
                        metric: metric.to_string(),
                        taxonomy: "us-gaap".to_string(),
                        concept: sample_concept,
                        unit,
                        end_date: end_s,
                        filed_date: best_rank.0,
                        accession: acc_display,
                        accessions: acc_list,
                        start_dates: top_starts.into_iter().collect(),
                        form: Some(form_str),
                        is_amendment: Some(best_rank.1),
                        conflicting_values: values,
                        reason: "equally authoritative observations for the same period and rank disagree; fact withheld from summary and growth".to_string(),
                    });
                    continue;
                }

                // All top-ranked observations agree numerically.
                // Reconcile metadata completely deterministically without letting input order decide.
                let canonical_value = top_rank_items
                    .iter()
                    .map(|(_, f)| f.value.as_str())
                    .min_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)))
                    .unwrap()
                    .to_string();

                let primary_accession = top_accessions
                    .iter()
                    .min_by(|a, b| {
                        let va = is_valid_sec_accession(a);
                        let vb = is_valid_sec_accession(b);
                        vb.cmp(&va).then_with(|| a.cmp(b))
                    })
                    .cloned()
                    .unwrap_or_default();
                let corroborating_accessions: Vec<String> = top_accessions
                    .iter()
                    .filter(|a| *a != &primary_accession)
                    .cloned()
                    .collect();
                for acc in &top_accessions {
                    superseded.remove(acc);
                }

                let (filing_url, url_kind, prov_strength) =
                    build_direct_filing_url(cik_dir, &primary_accession);

                let (start_date, alternative_start_dates) = if is_instant {
                    (None, Vec::new())
                } else if top_starts.len() == 1 {
                    (top_starts.into_iter().next(), Vec::new())
                } else {
                    let alts: Vec<String> = top_starts.into_iter().collect();
                    diagnostics_set.insert(FinancialDiagnostic {
                        code: "ambiguous_period_start_dates".to_string(),
                        severity: "warning".to_string(),
                        metric: Some(metric.to_string()),
                        unit: Some(unit.clone()),
                        end_date: Some(end_s.clone()),
                        reference: if primary_accession.is_empty() {
                            None
                        } else {
                            Some(primary_accession.clone())
                        },
                        message: format!(
                            "equal-rank observations agree on amount {canonical_value} {unit} for period ending {end_s} but report multiple start dates ({}); alternative starts preserved and year-over-year comparison withheld",
                            alts.join(", ")
                        ),
                    });
                    (None, alts)
                };

                let (fiscal_year, alternative_fiscal_years) = if top_fys.len() == 1 {
                    (top_fys.into_iter().next(), Vec::new())
                } else if top_fys.len() > 1 {
                    (None, top_fys.into_iter().collect())
                } else {
                    (None, Vec::new())
                };

                let sample = &top_rank_items[0].1;
                let mut selection_reason = sample.selection_reason.clone();
                if !corroborating_accessions.is_empty() {
                    selection_reason.push_str(&format!(
                        " (corroborated across {} equal-rank accession(s))",
                        corroborating_accessions.len() + 1
                    ));
                }
                if !alternative_start_dates.is_empty() {
                    selection_reason.push_str(" (ambiguous start dates preserved)");
                }

                let winner = FinancialFact {
                    metric: sample.metric.clone(),
                    taxonomy: sample.taxonomy.clone(),
                    concept: sample.concept.clone(),
                    unit,
                    value: canonical_value,
                    fiscal_year,
                    fiscal_period: sample.fiscal_period.clone(),
                    period_type: sample.period_type.clone(),
                    start_date,
                    end_date: end_s,
                    form: sample.form.clone(),
                    filed_date: best_rank.0,
                    accession: primary_accession,
                    filing_url,
                    is_amendment: best_rank.1,
                    selection_reason,
                    superseded_accessions: superseded.into_iter().collect(),
                    corroborating_accessions,
                    alternative_start_dates,
                    alternative_fiscal_years,
                    filing_url_kind: Some(url_kind.to_string()),
                    provenance_strength: Some(prov_strength.to_string()),
                };
                chosen.push(winner);
            }
        }
    }

    // Split annual flow YoY comparisons (`growth`) from point-in-time balance-sheet snapshot changes
    // (`snapshot_changes`). Never bridge disputed periods, never mix incompatible concepts or units,
    // and for annual flows require contiguous, non-overlapping, unambiguous annual periods.
    let mut growth = Vec::new();
    let mut snapshot_changes = Vec::new();
    let mut grouped: BTreeMap<(String, String), Vec<&FinancialFact>> = BTreeMap::new();
    for f in &chosen {
        grouped
            .entry((f.metric.clone(), f.unit.clone()))
            .or_default()
            .push(f);
    }

    for ((metric, unit), mut facts) in grouped {
        facts.sort_by(|a, b| a.end_date.cmp(&b.end_date));
        let disp_dates = disputed_end_dates.get(&(metric.clone(), unit.clone()));
        for pair in facts.windows(2) {
            let prev = pair[0];
            let curr = pair[1];
            let is_instant = prev.period_type == "instant" || curr.period_type == "instant";
            let comp_kind = if is_instant {
                "point_in_time_instant"
            } else {
                "annual_flow"
            };
            let target_vec = if is_instant {
                &mut snapshot_changes
            } else {
                &mut growth
            };

            let (Some(d1), Some(d2)) = (
                parse_strict_iso_date(&prev.end_date),
                parse_strict_iso_date(&curr.end_date),
            ) else {
                continue;
            };

            // 1. Never bridge an intervening disputed period.
            if let Some(ds) = disp_dates {
                let between: Vec<&str> = ds
                    .iter()
                    .filter(|d| {
                        d.as_str() > prev.end_date.as_str() && d.as_str() < curr.end_date.as_str()
                    })
                    .map(String::as_str)
                    .collect();
                if !between.is_empty() {
                    target_vec.push(PeriodGrowth {
                        metric: metric.clone(),
                        unit: unit.clone(),
                        from_end_date: prev.end_date.clone(),
                        to_end_date: curr.end_date.clone(),
                        from_start_date: prev.start_date.clone(),
                        to_start_date: curr.start_date.clone(),
                        from_value: prev.value.clone(),
                        to_value: curr.value.clone(),
                        growth_pct: None,
                        comparison_kind: Some(comp_kind.to_string()),
                        status: Some("withheld".to_string()),
                        withheld_reason: Some("intervening_disputed_period".to_string()),
                        note: format!(
                            "comparison withheld: intervening period(s) ({}) are disputed; never bridging across disputed years",
                            between.join(", ")
                        ),
                    });
                    continue;
                }
            }

            let end_gap = (d2 - d1).num_days();
            // 2. Distinguish missing intervening year(s) from withheld comparisons.
            if end_gap > 385 {
                target_vec.push(PeriodGrowth {
                    metric: metric.clone(),
                    unit: unit.clone(),
                    from_end_date: prev.end_date.clone(),
                    to_end_date: curr.end_date.clone(),
                    from_start_date: prev.start_date.clone(),
                    to_start_date: curr.start_date.clone(),
                    from_value: prev.value.clone(),
                    to_value: curr.value.clone(),
                    growth_pct: None,
                    comparison_kind: Some(comp_kind.to_string()),
                    status: Some("missing_period".to_string()),
                    withheld_reason: Some("missing_intervening_period".to_string()),
                    note: format!(
                        "missing intervening annual period(s) ({end_gap} days between {} and {}); no consecutive year-over-year comparison",
                        prev.end_date, curr.end_date
                    ),
                });
                continue;
            }
            if end_gap < 350 {
                target_vec.push(PeriodGrowth {
                    metric: metric.clone(),
                    unit: unit.clone(),
                    from_end_date: prev.end_date.clone(),
                    to_end_date: curr.end_date.clone(),
                    from_start_date: prev.start_date.clone(),
                    to_start_date: curr.start_date.clone(),
                    from_value: prev.value.clone(),
                    to_value: curr.value.clone(),
                    growth_pct: None,
                    comparison_kind: Some(comp_kind.to_string()),
                    status: Some("withheld".to_string()),
                    withheld_reason: Some("non_annual_end_date_interval".to_string()),
                    note: format!(
                        "comparison withheld: period end dates are only {end_gap} days apart (expected an annual interval)"
                    ),
                });
                continue;
            }

            // 3. Require compatible concept semantics across periods.
            if prev.concept != curr.concept {
                target_vec.push(PeriodGrowth {
                    metric: metric.clone(),
                    unit: unit.clone(),
                    from_end_date: prev.end_date.clone(),
                    to_end_date: curr.end_date.clone(),
                    from_start_date: prev.start_date.clone(),
                    to_start_date: curr.start_date.clone(),
                    from_value: prev.value.clone(),
                    to_value: curr.value.clone(),
                    growth_pct: None,
                    comparison_kind: Some(comp_kind.to_string()),
                    status: Some("withheld".to_string()),
                    withheld_reason: Some("incompatible_concepts".to_string()),
                    note: format!(
                        "comparison withheld: incompatible XBRL concepts ({} vs {})",
                        prev.concept, curr.concept
                    ),
                });
                continue;
            }

            // 4. For annual flows, require unambiguous start dates, valid annual durations,
            //    and exact non-overlapping contiguity (curr.start_date == prev.end_date + 1 day).
            if !is_instant {
                if !prev.alternative_start_dates.is_empty()
                    || !curr.alternative_start_dates.is_empty()
                {
                    let mut parts = Vec::new();
                    if !prev.alternative_start_dates.is_empty() {
                        parts.push(format!(
                            "prior period has multiple start dates ({})",
                            prev.alternative_start_dates.join(", ")
                        ));
                    }
                    if !curr.alternative_start_dates.is_empty() {
                        parts.push(format!(
                            "current period has multiple start dates ({})",
                            curr.alternative_start_dates.join(", ")
                        ));
                    }
                    target_vec.push(PeriodGrowth {
                        metric: metric.clone(),
                        unit: unit.clone(),
                        from_end_date: prev.end_date.clone(),
                        to_end_date: curr.end_date.clone(),
                        from_start_date: prev.start_date.clone(),
                        to_start_date: curr.start_date.clone(),
                        from_value: prev.value.clone(),
                        to_value: curr.value.clone(),
                        growth_pct: None,
                        comparison_kind: Some(comp_kind.to_string()),
                        status: Some("withheld".to_string()),
                        withheld_reason: Some("ambiguous_period_boundaries".to_string()),
                        note: format!(
                            "growth percentage withheld due to ambiguous period boundaries: {}",
                            parts.join("; ")
                        ),
                    });
                    continue;
                }

                let (Some(s1), Some(s2)) = (
                    prev.start_date.as_deref().and_then(parse_strict_iso_date),
                    curr.start_date.as_deref().and_then(parse_strict_iso_date),
                ) else {
                    target_vec.push(PeriodGrowth {
                        metric: metric.clone(),
                        unit: unit.clone(),
                        from_end_date: prev.end_date.clone(),
                        to_end_date: curr.end_date.clone(),
                        from_start_date: prev.start_date.clone(),
                        to_start_date: curr.start_date.clone(),
                        from_value: prev.value.clone(),
                        to_value: curr.value.clone(),
                        growth_pct: None,
                        comparison_kind: Some(comp_kind.to_string()),
                        status: Some("withheld".to_string()),
                        withheld_reason: Some("missing_start_date".to_string()),
                        note: "growth percentage withheld: start date unavailable for annual flow comparison".to_string(),
                    });
                    continue;
                };

                let boundary_delta = (s2 - d1).num_days();
                if boundary_delta <= 0 {
                    let overlap_days = 1 - boundary_delta;
                    target_vec.push(PeriodGrowth {
                        metric: metric.clone(),
                        unit: unit.clone(),
                        from_end_date: prev.end_date.clone(),
                        to_end_date: curr.end_date.clone(),
                        from_start_date: prev.start_date.clone(),
                        to_start_date: curr.start_date.clone(),
                        from_value: prev.value.clone(),
                        to_value: curr.value.clone(),
                        growth_pct: None,
                        comparison_kind: Some(comp_kind.to_string()),
                        status: Some("withheld".to_string()),
                        withheld_reason: Some("overlapping_periods".to_string()),
                        note: format!(
                            "growth percentage withheld: periods overlap by {overlap_days} day(s) (prior ended {}, current started {})",
                            prev.end_date,
                            curr.start_date.as_deref().unwrap_or("")
                        ),
                    });
                    continue;
                }
                if boundary_delta > 1 {
                    let missing_days = boundary_delta - 1;
                    target_vec.push(PeriodGrowth {
                        metric: metric.clone(),
                        unit: unit.clone(),
                        from_end_date: prev.end_date.clone(),
                        to_end_date: curr.end_date.clone(),
                        from_start_date: prev.start_date.clone(),
                        to_start_date: curr.start_date.clone(),
                        from_value: prev.value.clone(),
                        to_value: curr.value.clone(),
                        growth_pct: None,
                        comparison_kind: Some(comp_kind.to_string()),
                        status: Some("withheld".to_string()),
                        withheld_reason: Some("period_gap".to_string()),
                        note: format!(
                            "growth percentage withheld: gap of {missing_days} missing day(s) between periods (prior ended {}, current started {})",
                            prev.end_date,
                            curr.start_date.as_deref().unwrap_or("")
                        ),
                    });
                    continue;
                }

                // Inclusive duration check: accepts standard 365/366-day years and 52/53-week
                // (364/371-day) fiscal years, while withholding severely skewed transition spans.
                let prev_inc = (d1 - s1).num_days() + 1;
                let curr_inc = (d2 - s2).num_days() + 1;
                if !(358..=374).contains(&prev_inc) || !(358..=374).contains(&curr_inc) {
                    target_vec.push(PeriodGrowth {
                        metric: metric.clone(),
                        unit: unit.clone(),
                        from_end_date: prev.end_date.clone(),
                        to_end_date: curr.end_date.clone(),
                        from_start_date: prev.start_date.clone(),
                        to_start_date: curr.start_date.clone(),
                        from_value: prev.value.clone(),
                        to_value: curr.value.clone(),
                        growth_pct: None,
                        comparison_kind: Some(comp_kind.to_string()),
                        status: Some("withheld".to_string()),
                        withheld_reason: Some("non_standard_annual_duration".to_string()),
                        note: format!(
                            "growth percentage withheld: non-standard annual durations ({prev_inc} days vs {curr_inc} days)"
                        ),
                    });
                    continue;
                }
            }

            let (Ok(v1), Ok(v2)) = (
                ExactDecimal::parse_strict(&prev.value),
                ExactDecimal::parse_strict(&curr.value),
            ) else {
                continue;
            };
            if v1.neg || v1.is_zero() {
                target_vec.push(PeriodGrowth {
                    metric: metric.clone(),
                    unit: unit.clone(),
                    from_end_date: prev.end_date.clone(),
                    to_end_date: curr.end_date.clone(),
                    from_start_date: prev.start_date.clone(),
                    to_start_date: curr.start_date.clone(),
                    from_value: prev.value.clone(),
                    to_value: curr.value.clone(),
                    growth_pct: None,
                    comparison_kind: Some(comp_kind.to_string()),
                    status: Some("withheld".to_string()),
                    withheld_reason: Some("non_positive_prior_value".to_string()),
                    note: "growth percentage withheld because prior period is zero or negative"
                        .to_string(),
                });
            } else {
                let pct = compute_growth_pct_exact(&v1, &v2);
                let note = if is_instant {
                    format!(
                        "point-in-time balance-sheet snapshot change ({unit}, {end_gap} days apart, exact decimal arithmetic)"
                    )
                } else {
                    format!(
                        "comparable contiguous {unit} annual periods ({end_gap} days apart, exact decimal arithmetic)"
                    )
                };
                target_vec.push(PeriodGrowth {
                    metric: metric.clone(),
                    unit: unit.clone(),
                    from_end_date: prev.end_date.clone(),
                    to_end_date: curr.end_date.clone(),
                    from_start_date: prev.start_date.clone(),
                    to_start_date: curr.start_date.clone(),
                    from_value: prev.value.clone(),
                    to_value: curr.value.clone(),
                    growth_pct: pct,
                    comparison_kind: Some(comp_kind.to_string()),
                    status: Some("computed".to_string()),
                    withheld_reason: None,
                    note,
                });
            }
        }
    }

    Ok(CompanyFinancialSummary {
        cik: actual_cik,
        entity_name,
        issuer_filings_url: Some(issuer_filings_url),
        facts: chosen,
        growth,
        snapshot_changes,
        skipped_incompatible_count,
        rejection_reasons,
        disputed_facts,
        diagnostics: diagnostics_set.into_iter().collect(),
        coverage_note: "Public SEC EDGAR XBRL facts only. Absence of a fact does not imply a company has zero revenue; private companies generally do not file Form 10-K.".to_string(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormDOffering {
    pub cik: String,
    pub entity_name: String,
    pub offering_key: String,
    pub latest_form: String,
    pub latest_filing_date: String,
    pub latest_accession: String,
    pub is_amendment: bool,
    pub total_offering_amount: Option<String>,
    pub total_amount_sold: Option<String>,
    pub date_of_first_sale: Option<String>,
    pub amendment_count: usize,
    pub superseded_accessions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supporting_accessions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linkage_status: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offering_amount_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yet_to_occur: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_refs: Vec<String>,
    pub disclosure_note: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RawFormD {
    cik: String,
    entity_name: String,
    form: String,
    filing_date: String,
    accession: String,
    prev_accession: Option<String>,
    offered: Option<String>,
    offering_amount_status: Option<String>,
    sold: Option<String>,
    first_sale: Option<String>,
    yet_to_occur: Option<bool>,
    is_amendment: bool,
    source_origin: Option<String>,
    source_refs: Vec<String>,
}

/// Parse SEC Form D dates accepting strict ISO `YYYY-MM-DD`, Oracle-style `DD-MON-YY`
/// (stated century policy: `00..=69 -> 2000+YY`, `70..=99 -> 1900+YY`), or `DD-MON-YYYY`.
/// Always validates real calendar dates (rejects `30-FEB-24`, `2026-02-30`, etc.).
pub fn parse_form_d_date(raw: &str) -> Option<NaiveDate> {
    let s = raw.trim();
    if let Some(d) = parse_strict_iso_date(s) {
        return Some(d);
    }
    let mut parts = s.split('-');
    let day_s = parts.next()?;
    let mon_s = parts.next()?;
    let year_s = parts.next()?;
    if parts.next().is_some()
        || !day_s.bytes().all(|b| b.is_ascii_digit())
        || day_s.is_empty()
        || day_s.len() > 2
        || !year_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let month: u32 = match mon_s.to_ascii_uppercase().as_str() {
        "JAN" => 1,
        "FEB" => 2,
        "MAR" => 3,
        "APR" => 4,
        "MAY" => 5,
        "JUN" => 6,
        "JUL" => 7,
        "AUG" => 8,
        "SEP" => 9,
        "OCT" => 10,
        "NOV" => 11,
        "DEC" => 12,
        _ => return None,
    };
    let day: u32 = day_s.parse().ok()?;
    let year: i32 = match year_s.len() {
        2 => {
            let yy: i32 = year_s.parse().ok()?;
            // Stated century policy for SEC Form D `DD-MON-YY`: 00..=69 -> 2000..=2069, 70..=99 -> 1970..=1999.
            if yy <= 69 { 2000 + yy } else { 1900 + yy }
        }
        4 => year_s.parse().ok()?,
        _ => return None,
    };
    NaiveDate::from_ymd_opt(year, month, day)
}

fn parse_form_d_bool(raw: &str, field: &str, acc: &str) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "y" | "1" => Ok(true),
        "false" | "no" | "n" | "0" => Ok(false),
        other => Err(IntelError::InvalidInput(format!(
            "invalid boolean '{other}' for {field} in accession '{acc}'"
        ))),
    }
}

fn parse_form_d_amount(
    raw_opt: Option<String>,
    field: &str,
    acc: &str,
) -> Result<(Option<String>, Option<String>)> {
    match raw_opt {
        None => Ok((None, Some("missing".to_string()))),
        Some(raw) if raw.eq_ignore_ascii_case("indefinite") => {
            Ok((None, Some("indefinite".to_string())))
        }
        Some(raw) => {
            ExactDecimal::parse_strict(&raw).map_err(|r| {
                IntelError::InvalidInput(format!(
                    "invalid Form D {field} ({r}) for accession '{acc}'"
                ))
            })?;
            Ok((Some(raw), Some("disclosed".to_string())))
        }
    }
}

/// Parse flat local SEC Form D / D/A CSV disclosures into conservatively grouped offerings.
///
/// Flat local CSV contract: required headers `CIK`, `SUBMISSIONTYPE` (or `FORM_TYPE`/`FORM`),
/// `FILING_DATE` (or `RECEIPTDATE`), `ACCESSIONNUMBER` (or `ACCESSION`), and at least one of
/// `TOTALOFFERINGAMOUNT`/`TOTALAMOUNTSOLD`. Official multi-file SEC quarterly archives are handled
/// separately once tables are joined.
///
/// Rules:
/// - Distinct initial `D` filings NEVER merge solely on `DATEOFFIRSTSALE`.
/// - Predecessor links follow `PREVIOUSACCESSIONNUMBER` strictly within the same issuer CIK.
/// - Exact duplicate rows are collapsed before counting amendments.
/// - Conflicting duplicates, missing predecessors, cycles, conflicting chains, and cross-issuer
///   predecessor references are flagged explicitly without double-counting or arbitrary winners.
pub fn parse_form_d_csv(bytes: &[u8]) -> Result<Vec<FormDOffering>> {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(bytes);
    let headers: Vec<String> = rdr
        .headers()?
        .iter()
        .map(|h| h.trim().to_ascii_uppercase())
        .collect();
    let idx = |name: &str| headers.iter().position(|h| h == name);

    let cik_i = idx("CIK");
    let name_i = idx("ENTITYNAME").or_else(|| idx("ENTITY_NAME"));
    let form_i = idx("SUBMISSIONTYPE")
        .or_else(|| idx("FORM_TYPE"))
        .or_else(|| idx("FORM"));
    let date_i = idx("FILING_DATE").or_else(|| idx("RECEIPTDATE"));
    let acc_i = idx("ACCESSIONNUMBER").or_else(|| idx("ACCESSION"));
    let offered_i = idx("TOTALOFFERINGAMOUNT").or_else(|| idx("TOTAL_OFFERING_AMOUNT"));
    let sold_i = idx("TOTALAMOUNTSOLD").or_else(|| idx("TOTAL_AMOUNT_SOLD"));
    let first_sale_i = idx("DATEOFFIRSTSALE").or_else(|| idx("DATE_OF_FIRST_SALE"));
    let orig_acc_i = idx("PREVIOUSACCESSIONNUMBER").or_else(|| idx("OFFERING_KEY"));

    let mut missing = Vec::new();
    if cik_i.is_none() {
        missing.push("CIK");
    }
    if form_i.is_none() {
        missing.push("SUBMISSIONTYPE|FORM_TYPE|FORM");
    }
    if date_i.is_none() {
        missing.push("FILING_DATE|RECEIPTDATE");
    }
    if acc_i.is_none() {
        missing.push("ACCESSIONNUMBER|ACCESSION");
    }
    if offered_i.is_none() && sold_i.is_none() {
        missing.push("TOTALOFFERINGAMOUNT|TOTALAMOUNTSOLD");
    }
    if !missing.is_empty() {
        return Err(IntelError::InvalidInput(format!(
            "unsupported Form D CSV schema; missing required column(s): {}. Expected flat local CSV with CIK, SUBMISSIONTYPE, FILING_DATE, ACCESSIONNUMBER, and TOTALOFFERINGAMOUNT/TOTALAMOUNTSOLD.",
            missing.join(", ")
        )));
    }

    let get = |rec: &csv::StringRecord, i: Option<usize>| -> Option<String> {
        i.and_then(|pos| rec.get(pos))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

    let mut raw_rows: Vec<RawFormD> = Vec::new();
    for res in rdr.records() {
        let rec = res?;
        let Some(cik_raw) = get(&rec, cik_i) else {
            continue;
        };
        let Some(cik) = normalize_cik(&cik_raw) else {
            continue;
        };
        let form = get(&rec, form_i).unwrap_or_default().to_ascii_uppercase();
        if !matches!(form.as_str(), "D" | "D/A") {
            continue;
        }
        let Some(accession) = get(&rec, acc_i) else {
            continue;
        };
        let filing_date = match get(&rec, date_i) {
            Some(fd) => parse_strict_iso_date(&fd)
                .ok_or_else(|| {
                    IntelError::InvalidInput(format!(
                        "invalid Form D filing date '{fd}' for accession '{accession}'"
                    ))
                })?
                .format("%Y-%m-%d")
                .to_string(),
            None => String::new(),
        };
        let first_sale = match get(&rec, first_sale_i) {
            Some(fs) => Some(
                parse_strict_iso_date(&fs)
                    .ok_or_else(|| {
                        IntelError::InvalidInput(format!(
                            "invalid Form D DATEOFFIRSTSALE '{fs}' for accession '{accession}'"
                        ))
                    })?
                    .format("%Y-%m-%d")
                    .to_string(),
            ),
            None => None,
        };
        let (offered, offering_amount_status) =
            parse_form_d_amount(get(&rec, offered_i), "TOTALOFFERINGAMOUNT", &accession)?;
        let (sold, _) = parse_form_d_amount(get(&rec, sold_i), "TOTALAMOUNTSOLD", &accession)?;
        let entity_name = get(&rec, name_i).unwrap_or_default();
        let prev_accession = get(&rec, orig_acc_i);
        let is_amendment = form == "D/A";

        raw_rows.push(RawFormD {
            cik,
            entity_name,
            form,
            filing_date,
            accession,
            prev_accession,
            offered,
            offering_amount_status,
            sold,
            first_sale,
            yet_to_occur: None,
            is_amendment,
            source_origin: Some("flat_local_csv".to_string()),
            source_refs: Vec::new(),
        });
    }

    Ok(group_form_d_rows(raw_rows))
}

fn find_unique_tsv_table(dir: &Path, expected_upper: &str) -> Result<std::path::PathBuf> {
    let mut matches = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let fname = entry.file_name();
        let fname_s = fname.to_string_lossy();
        if fname_s.eq_ignore_ascii_case(expected_upper) && entry.path().is_file() {
            matches.push(entry.path());
        }
    }
    if matches.is_empty() {
        return Err(IntelError::InvalidInput(format!(
            "missing required SEC Form D quarterly table '{expected_upper}' in '{}'",
            dir.display()
        )));
    }
    if matches.len() > 1 {
        return Err(IntelError::InvalidInput(format!(
            "ambiguous duplicate table files matching '{expected_upper}' in '{}'",
            dir.display()
        )));
    }
    Ok(matches.remove(0))
}

struct TsvTableHeader {
    cols: BTreeMap<String, usize>,
    col_count: usize,
}

impl TsvTableHeader {
    fn from_reader(
        rdr: &mut csv::Reader<std::io::BufReader<std::fs::File>>,
        table_name: &str,
    ) -> Result<Self> {
        let headers = rdr.headers().map_err(|e| {
            IntelError::InvalidInput(format!("failed to read TSV header from {table_name}: {e}"))
        })?;
        let mut cols = BTreeMap::new();
        for (i, h) in headers.iter().enumerate() {
            let cleaned = if i == 0 {
                h.strip_prefix('\u{FEFF}').unwrap_or(h)
            } else {
                h
            };
            let key = cleaned.trim().to_ascii_uppercase();
            if key.is_empty() {
                return Err(IntelError::InvalidInput(format!(
                    "empty column header in {table_name} at index {i}"
                )));
            }
            if cols.insert(key.clone(), i).is_some() {
                return Err(IntelError::InvalidInput(format!(
                    "duplicate column header '{key}' in {table_name}"
                )));
            }
        }
        Ok(Self {
            col_count: headers.len(),
            cols,
        })
    }

    fn require(&self, table_name: &str, name: &str) -> Result<usize> {
        self.cols.get(name).copied().ok_or_else(|| {
            IntelError::InvalidInput(format!(
                "SEC Form D table '{table_name}' is missing required column '{name}'"
            ))
        })
    }

    fn optional(&self, name: &str) -> Option<usize> {
        self.cols.get(name).copied()
    }
}

fn open_tsv_reader(path: &Path) -> Result<csv::Reader<std::io::BufReader<std::fs::File>>> {
    use std::io::BufRead;
    let file = std::fs::File::open(path)?;
    let mut reader = std::io::BufReader::with_capacity(64 * 1024, file);
    if reader.fill_buf()?.starts_with(&[0xEF, 0xBB, 0xBF]) {
        reader.consume(3);
    }
    Ok(csv::ReaderBuilder::new()
        .delimiter(b'\t')
        .has_headers(true)
        .flexible(false)
        .from_reader(reader))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SubmissionRow {
    accession: String,
    filing_date: String,
    form: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IssuerRow {
    accession: String,
    seq_key: String,
    is_primary: bool,
    cik: String,
    entity_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OfferingRow {
    accession: String,
    is_amendment: bool,
    prev_accession: Option<String>,
    sale_date: Option<String>,
    yet_to_occur: Option<bool>,
    offered: Option<String>,
    offering_amount_status: Option<String>,
    sold: Option<String>,
}

/// Parse a local directory containing the three UTF-8 tab-delimited SEC Form D tables:
/// `FORMDSUBMISSION.tsv`, `ISSUERS.tsv`, and `OFFERING.tsv`.
///
/// Format reference: SEC Form D Data Sets dictionary (sections 3–5).
/// Unrelated tables (contacts, addresses, signatures, compensation) are intentionally ignored.
/// Uses bounded streaming O(N log N) maps keyed by `ACCESSIONNUMBER` (never quadratic joins).
/// Rejects missing tables, missing required columns, ambiguous/missing primary issuers,
/// conflicting duplicate keys, invalid dates/booleans/amounts, and orphan/missing joins
/// with `IntelError::InvalidInput` (exit code `3`) before emitting any output.
pub fn parse_form_d_quarter_dir(dir: &Path) -> Result<Vec<FormDOffering>> {
    if !dir.exists() || !dir.is_dir() {
        return Err(IntelError::InvalidInput(format!(
            "Form D quarterly directory not found or not a directory: '{}'",
            dir.display()
        )));
    }

    let sub_path = find_unique_tsv_table(dir, "FORMDSUBMISSION.tsv")?;
    let iss_path = find_unique_tsv_table(dir, "ISSUERS.tsv")?;
    let off_path = find_unique_tsv_table(dir, "OFFERING.tsv")?;

    let cell = |rec: &csv::StringRecord, idx: usize| -> Option<String> {
        rec.get(idx)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let opt_cell = |rec: &csv::StringRecord, idx: Option<usize>| -> Option<String> {
        idx.and_then(|i| cell(rec, i))
    };

    // 1. Stream FORMDSUBMISSION.tsv.
    let mut submissions: BTreeMap<String, SubmissionRow> = BTreeMap::new();
    {
        let mut rdr = open_tsv_reader(&sub_path)?;
        let hdr = TsvTableHeader::from_reader(&mut rdr, "FORMDSUBMISSION.tsv")?;
        let acc_i = hdr.require("FORMDSUBMISSION.tsv", "ACCESSIONNUMBER")?;
        let fd_i = hdr.require("FORMDSUBMISSION.tsv", "FILING_DATE")?;
        let st_i = hdr.require("FORMDSUBMISSION.tsv", "SUBMISSIONTYPE")?;

        for (line_no, res) in rdr.records().enumerate() {
            let rec = res.map_err(|e| {
                IntelError::InvalidInput(format!(
                    "malformed row {} in FORMDSUBMISSION.tsv: {e}",
                    line_no + 2
                ))
            })?;
            if rec.len() != hdr.col_count {
                return Err(IntelError::InvalidInput(format!(
                    "FORMDSUBMISSION.tsv row {} has {} column(s), expected {}",
                    line_no + 2,
                    rec.len(),
                    hdr.col_count
                )));
            }
            let accession = cell(&rec, acc_i).ok_or_else(|| {
                IntelError::InvalidInput(format!(
                    "FORMDSUBMISSION.tsv row {} missing ACCESSIONNUMBER",
                    line_no + 2
                ))
            })?;
            let fd_raw = cell(&rec, fd_i).ok_or_else(|| {
                IntelError::InvalidInput(format!(
                    "FORMDSUBMISSION.tsv row {} missing FILING_DATE for '{accession}'",
                    line_no + 2
                ))
            })?;
            let filing_date = parse_form_d_date(&fd_raw)
                .ok_or_else(|| {
                    IntelError::InvalidInput(format!(
                        "invalid FILING_DATE '{fd_raw}' in FORMDSUBMISSION.tsv for accession '{accession}'"
                    ))
                })?
                .format("%Y-%m-%d")
                .to_string();
            let form = cell(&rec, st_i)
                .ok_or_else(|| {
                    IntelError::InvalidInput(format!(
                        "FORMDSUBMISSION.tsv row {} missing SUBMISSIONTYPE for '{accession}'",
                        line_no + 2
                    ))
                })?
                .to_ascii_uppercase();
            if !matches!(form.as_str(), "D" | "D/A") {
                return Err(IntelError::InvalidInput(format!(
                    "unsupported SUBMISSIONTYPE '{form}' in FORMDSUBMISSION.tsv for accession '{accession}' (expected 'D' or 'D/A')"
                )));
            }
            let row = SubmissionRow {
                accession: accession.clone(),
                filing_date,
                form,
            };
            if let Some(existing) = submissions.get(&accession) {
                if existing != &row {
                    return Err(IntelError::InvalidInput(format!(
                        "conflicting duplicate ACCESSIONNUMBER '{accession}' in FORMDSUBMISSION.tsv"
                    )));
                }
            } else {
                submissions.insert(accession, row);
            }
        }
    }

    // 2. Stream ISSUERS.tsv — enforce exact dedup by (ACCESSIONNUMBER, ISSUER_SEQ_KEY)
    //    and exactly ONE explicit primary issuer per submission accession.
    let mut issuers_by_key: BTreeMap<(String, String), IssuerRow> = BTreeMap::new();
    let mut primary_by_acc: BTreeMap<String, IssuerRow> = BTreeMap::new();
    {
        let mut rdr = open_tsv_reader(&iss_path)?;
        let hdr = TsvTableHeader::from_reader(&mut rdr, "ISSUERS.tsv")?;
        let acc_i = hdr.require("ISSUERS.tsv", "ACCESSIONNUMBER")?;
        let prim_i = hdr.require("ISSUERS.tsv", "IS_PRIMARYISSUER_FLAG")?;
        let seq_i = hdr.require("ISSUERS.tsv", "ISSUER_SEQ_KEY")?;
        let cik_i = hdr.require("ISSUERS.tsv", "CIK")?;
        let name_i = hdr.optional("ENTITYNAME");

        for (line_no, res) in rdr.records().enumerate() {
            let rec = res.map_err(|e| {
                IntelError::InvalidInput(format!(
                    "malformed row {} in ISSUERS.tsv: {e}",
                    line_no + 2
                ))
            })?;
            if rec.len() != hdr.col_count {
                return Err(IntelError::InvalidInput(format!(
                    "ISSUERS.tsv row {} has {} column(s), expected {}",
                    line_no + 2,
                    rec.len(),
                    hdr.col_count
                )));
            }
            let accession = cell(&rec, acc_i).ok_or_else(|| {
                IntelError::InvalidInput(format!(
                    "ISSUERS.tsv row {} missing ACCESSIONNUMBER",
                    line_no + 2
                ))
            })?;
            if !submissions.contains_key(&accession) {
                return Err(IntelError::InvalidInput(format!(
                    "inconsistent join: ISSUERS.tsv references unknown ACCESSIONNUMBER '{accession}' absent from FORMDSUBMISSION.tsv"
                )));
            }
            let seq_key = cell(&rec, seq_i).ok_or_else(|| {
                IntelError::InvalidInput(format!(
                    "ISSUERS.tsv row {} missing ISSUER_SEQ_KEY for '{accession}'",
                    line_no + 2
                ))
            })?;
            let prim_raw = cell(&rec, prim_i).ok_or_else(|| {
                IntelError::InvalidInput(format!(
                    "ISSUERS.tsv row {} missing IS_PRIMARYISSUER_FLAG for '{accession}'",
                    line_no + 2
                ))
            })?;
            let is_primary = parse_form_d_bool(&prim_raw, "IS_PRIMARYISSUER_FLAG", &accession)?;
            let cik_raw = cell(&rec, cik_i).ok_or_else(|| {
                IntelError::InvalidInput(format!(
                    "ISSUERS.tsv row {} missing CIK for '{accession}'",
                    line_no + 2
                ))
            })?;
            let cik = normalize_cik(&cik_raw).ok_or_else(|| {
                IntelError::InvalidInput(format!(
                    "invalid CIK '{cik_raw}' in ISSUERS.tsv for accession '{accession}'"
                ))
            })?;
            let entity_name = opt_cell(&rec, name_i).unwrap_or_default();

            let row = IssuerRow {
                accession: accession.clone(),
                seq_key: seq_key.clone(),
                is_primary,
                cik,
                entity_name,
            };
            let key = (accession.clone(), seq_key);
            if let Some(existing) = issuers_by_key.get(&key) {
                if existing != &row {
                    return Err(IntelError::InvalidInput(format!(
                        "conflicting duplicate issuer row for ('{accession}', '{}') in ISSUERS.tsv",
                        key.1
                    )));
                }
                continue;
            }
            issuers_by_key.insert(key, row.clone());

            if is_primary {
                if let Some(prev_prim) = primary_by_acc.get(&accession) {
                    if prev_prim != &row {
                        return Err(IntelError::InvalidInput(format!(
                            "ambiguous primary issuer for accession '{accession}' in ISSUERS.tsv (multiple rows marked IS_PRIMARYISSUER_FLAG=Yes)"
                        )));
                    }
                } else {
                    primary_by_acc.insert(accession, row);
                }
            }
        }
    }

    for acc in submissions.keys() {
        if !primary_by_acc.contains_key(acc) {
            return Err(IntelError::InvalidInput(format!(
                "submission '{acc}' has no primary issuer row in ISSUERS.tsv"
            )));
        }
    }

    // 3. Stream OFFERING.tsv — exact repeats collapse; conflicting duplicates or orphan/missing joins reject.
    let mut offerings_by_acc: BTreeMap<String, OfferingRow> = BTreeMap::new();
    {
        let mut rdr = open_tsv_reader(&off_path)?;
        let hdr = TsvTableHeader::from_reader(&mut rdr, "OFFERING.tsv")?;
        let acc_i = hdr.require("OFFERING.tsv", "ACCESSIONNUMBER")?;
        let amend_i = hdr.require("OFFERING.tsv", "ISAMENDMENT")?;
        let prev_i = hdr.require("OFFERING.tsv", "PREVIOUSACCESSIONNUMBER")?;
        let sale_i = hdr.optional("SALE_DATE");
        let yto_i = hdr.optional("YETTOOCCUR");
        let off_i = hdr.require("OFFERING.tsv", "TOTALOFFERINGAMOUNT")?;
        let sold_i = hdr.require("OFFERING.tsv", "TOTALAMOUNTSOLD")?;

        for (line_no, res) in rdr.records().enumerate() {
            let rec = res.map_err(|e| {
                IntelError::InvalidInput(format!(
                    "malformed row {} in OFFERING.tsv: {e}",
                    line_no + 2
                ))
            })?;
            if rec.len() != hdr.col_count {
                return Err(IntelError::InvalidInput(format!(
                    "OFFERING.tsv row {} has {} column(s), expected {}",
                    line_no + 2,
                    rec.len(),
                    hdr.col_count
                )));
            }
            let accession = cell(&rec, acc_i).ok_or_else(|| {
                IntelError::InvalidInput(format!(
                    "OFFERING.tsv row {} missing ACCESSIONNUMBER",
                    line_no + 2
                ))
            })?;
            let Some(sub) = submissions.get(&accession) else {
                return Err(IntelError::InvalidInput(format!(
                    "inconsistent join: OFFERING.tsv references unknown ACCESSIONNUMBER '{accession}' absent from FORMDSUBMISSION.tsv"
                )));
            };
            let amend_raw = cell(&rec, amend_i).ok_or_else(|| {
                IntelError::InvalidInput(format!(
                    "OFFERING.tsv row {} missing ISAMENDMENT for '{accession}'",
                    line_no + 2
                ))
            })?;
            let is_amendment = parse_form_d_bool(&amend_raw, "ISAMENDMENT", &accession)?;
            let sub_is_amend = sub.form == "D/A";
            if is_amendment != sub_is_amend {
                return Err(IntelError::InvalidInput(format!(
                    "inconsistent join for '{accession}': FORMDSUBMISSION.SUBMISSIONTYPE='{}' disagrees with OFFERING.ISAMENDMENT={is_amendment}",
                    sub.form
                )));
            }
            let prev_accession = cell(&rec, prev_i);
            let sale_date = match opt_cell(&rec, sale_i) {
                Some(sd) => Some(
                    parse_form_d_date(&sd)
                        .ok_or_else(|| {
                            IntelError::InvalidInput(format!(
                                "invalid SALE_DATE '{sd}' in OFFERING.tsv for accession '{accession}'"
                            ))
                        })?
                        .format("%Y-%m-%d")
                        .to_string(),
                ),
                None => None,
            };
            let yet_to_occur = match opt_cell(&rec, yto_i) {
                Some(y) => Some(parse_form_d_bool(&y, "YETTOOCCUR", &accession)?),
                None => None,
            };
            let (offered, offering_amount_status) =
                parse_form_d_amount(cell(&rec, off_i), "TOTALOFFERINGAMOUNT", &accession)?;
            let (sold, _) = parse_form_d_amount(cell(&rec, sold_i), "TOTALAMOUNTSOLD", &accession)?;

            let row = OfferingRow {
                accession: accession.clone(),
                is_amendment,
                prev_accession,
                sale_date,
                yet_to_occur,
                offered,
                offering_amount_status,
                sold,
            };
            if let Some(existing) = offerings_by_acc.get(&accession) {
                if existing != &row {
                    return Err(IntelError::InvalidInput(format!(
                        "conflicting duplicate OFFERING.tsv row for accession '{accession}'"
                    )));
                }
            } else {
                offerings_by_acc.insert(accession, row);
            }
        }
    }

    for acc in submissions.keys() {
        if !offerings_by_acc.contains_key(acc) {
            return Err(IntelError::InvalidInput(format!(
                "missing required OFFERING.tsv row for submission accession '{acc}'"
            )));
        }
    }

    let dir_refs = vec![
        "FORMDSUBMISSION.tsv".to_string(),
        "ISSUERS.tsv".to_string(),
        "OFFERING.tsv".to_string(),
    ];
    let mut joined = Vec::with_capacity(submissions.len());
    for (acc, sub) in submissions {
        let prim = primary_by_acc.remove(&acc).unwrap();
        let off = offerings_by_acc.remove(&acc).unwrap();
        joined.push(RawFormD {
            cik: prim.cik,
            entity_name: prim.entity_name,
            form: sub.form,
            filing_date: sub.filing_date,
            accession: acc,
            prev_accession: off.prev_accession,
            offered: off.offered,
            offering_amount_status: off.offering_amount_status,
            sold: off.sold,
            first_sale: off.sale_date,
            yet_to_occur: off.yet_to_occur,
            is_amendment: off.is_amendment,
            source_origin: Some("local_form_d_quarter_dir".to_string()),
            source_refs: dir_refs.clone(),
        });
    }

    Ok(group_form_d_rows(joined))
}

fn group_form_d_rows(raw_rows: Vec<RawFormD>) -> Vec<FormDOffering> {
    // Deduplicate exact filing rows first and detect conflicting duplicate accessions.
    let mut by_accession: BTreeMap<(String, String), BTreeSet<RawFormD>> = BTreeMap::new();
    let mut ciks_by_accession: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for row in raw_rows {
        ciks_by_accession
            .entry(row.accession.clone())
            .or_default()
            .insert(row.cik.clone());
        by_accession
            .entry((row.cik.clone(), row.accession.clone()))
            .or_default()
            .insert(row);
    }

    // Separate clean unique filings from conflicting duplicate accessions.
    let mut unique_rows: BTreeMap<(String, String), RawFormD> = BTreeMap::new();
    let mut conflicting_dups: BTreeMap<(String, String), Vec<RawFormD>> = BTreeMap::new();
    for (key, set) in by_accession {
        if set.len() == 1 {
            unique_rows.insert(key, set.into_iter().next().unwrap());
        } else {
            conflicting_dups.insert(key, set.into_iter().collect());
        }
    }

    type FormDGroup = (Vec<RawFormD>, String, Vec<String>);
    let mut out: Vec<FormDOffering> = Vec::new();
    let mut groups: BTreeMap<(String, String), FormDGroup> = BTreeMap::new();

    // Emit conflicting duplicate accessions explicitly (never pick an arbitrary winner!).
    for ((cik, acc), variants) in &conflicting_dups {
        let sample = &variants[0];
        out.push(FormDOffering {
            cik: cik.clone(),
            entity_name: sample.entity_name.clone(),
            offering_key: acc.clone(),
            latest_form: sample.form.clone(),
            latest_filing_date: sample.filing_date.clone(),
            latest_accession: acc.clone(),
            is_amendment: sample.is_amendment,
            total_offering_amount: None,
            total_amount_sold: None,
            date_of_first_sale: sample.first_sale.clone(),
            amendment_count: 0,
            superseded_accessions: Vec::new(),
            supporting_accessions: vec![acc.clone()],
            linkage_status: Some("conflicting_duplicate".to_string()),
            warnings: vec![format!(
                "conflicting duplicate rows ({}) for accession '{acc}'; monetary amounts withheld",
                variants.len()
            )],
            offering_amount_status: None,
            yet_to_occur: sample.yet_to_occur,
            source_origin: sample.source_origin.clone(),
            source_refs: sample.source_refs.clone(),
            disclosure_note: "Disclosed offering target and reported cumulative amount sold are separate; amendments supersede prior rows without summing. No round name or valuation inferred.",
        });
    }

    // Resolve offering root completely order-independently via explicit predecessor links only.
    for ((cik, acc), row) in &unique_rows {
        let mut status = if row.is_amendment {
            "linked".to_string()
        } else {
            "initial".to_string()
        };
        let mut warnings = Vec::new();

        let root_key = if let Some(ref prev) = row.prev_accession {
            let mut cur = prev.clone();
            let mut visited: BTreeSet<String> = BTreeSet::new();
            let mut chain_path: Vec<String> = vec![acc.clone()];
            visited.insert(acc.clone());
            loop {
                if let Some(owners) = ciks_by_accession.get(&cur) {
                    if !owners.contains(cik) {
                        status = "cross_issuer_predecessor".to_string();
                        warnings.push(format!(
                            "predecessor accession '{cur}' belongs to a different issuer CIK; kept separate"
                        ));
                        break acc.clone();
                    }
                }
                if !visited.insert(cur.clone()) {
                    status = "cycle_detected".to_string();
                    warnings.push(format!(
                        "cycle detected in PREVIOUSACCESSIONNUMBER chain at '{cur}'"
                    ));
                    // Canonical minimum member of the actual cycle (excluding tail nodes).
                    let cycle_min = chain_path
                        .iter()
                        .position(|p| p == &cur)
                        .and_then(|pos| chain_path[pos..].iter().min())
                        .cloned()
                        .unwrap_or_else(|| cur.clone());
                    break cycle_min;
                }
                chain_path.push(cur.clone());
                if conflicting_dups.contains_key(&(cik.clone(), cur.clone())) {
                    status = "conflicting_chain".to_string();
                    warnings.push(format!(
                        "predecessor accession '{cur}' has conflicting duplicate rows; kept separate"
                    ));
                    break acc.clone();
                }
                if let Some(parent_row) = unique_rows.get(&(cik.clone(), cur.clone())) {
                    if !row.is_amendment && !parent_row.is_amendment {
                        status = "conflicting_chain".to_string();
                        warnings.push(format!(
                            "initial Form D '{acc}' links to another initial Form D '{cur}'"
                        ));
                        break acc.clone();
                    }
                    if let Some(ref next_prev) = parent_row.prev_accession {
                        cur = next_prev.clone();
                        continue;
                    }
                    break cur;
                } else {
                    status = "unlinked_missing_predecessor".to_string();
                    warnings.push(format!(
                        "predecessor accession '{cur}' is not present in this CSV"
                    ));
                    break cur;
                }
            }
        } else if row.is_amendment {
            status = "unlinked_missing_predecessor".to_string();
            warnings.push(
                "Form D/A amendment lacks PREVIOUSACCESSIONNUMBER; kept unlinked rather than guessing by first-sale date"
                    .to_string(),
            );
            acc.clone()
        } else {
            acc.clone()
        };

        let entry = groups
            .entry((cik.clone(), root_key))
            .or_insert_with(|| (Vec::new(), status.clone(), Vec::new()));
        entry.0.push(row.clone());
        if status != "initial" && status != "linked" {
            entry.1 = status;
        }
        for w in warnings {
            if !entry.2.contains(&w) {
                entry.2.push(w);
            }
        }
    }

    for ((cik, root_key), (mut items, status, warnings)) in groups {
        items.sort_by(|a, b| {
            (a.filing_date.as_str(), a.is_amendment, a.accession.as_str()).cmp(&(
                b.filing_date.as_str(),
                b.is_amendment,
                b.accession.as_str(),
            ))
        });
        let supporting_accessions: Vec<String> =
            items.iter().map(|x| x.accession.clone()).collect();
        let amendment_count = items.iter().filter(|x| x.is_amendment).count();
        let latest = items.pop().unwrap();
        let superseded_accessions: Vec<String> = items
            .into_iter()
            .map(|x| x.accession)
            .filter(|a| !a.is_empty() && a != &latest.accession)
            .collect();
        let final_status = if status == "initial" && amendment_count > 0 {
            "linked".to_string()
        } else {
            status
        };
        out.push(FormDOffering {
            cik,
            entity_name: latest.entity_name,
            offering_key: root_key,
            latest_form: latest.form,
            latest_filing_date: latest.filing_date,
            latest_accession: latest.accession,
            is_amendment: latest.is_amendment,
            total_offering_amount: latest.offered,
            total_amount_sold: latest.sold,
            date_of_first_sale: latest.first_sale,
            amendment_count,
            superseded_accessions,
            supporting_accessions,
            linkage_status: Some(final_status),
            warnings,
            offering_amount_status: latest.offering_amount_status,
            yet_to_occur: latest.yet_to_occur,
            source_origin: latest.source_origin,
            source_refs: latest.source_refs,
            disclosure_note: "Disclosed offering target and reported cumulative amount sold are separate; amendments supersede prior rows without summing. No round name or valuation inferred.",
        });
    }

    out.sort_by(|a, b| {
        a.cik
            .cmp(&b.cik)
            .then_with(|| a.offering_key.cmp(&b.offering_key))
    });
    out
}
