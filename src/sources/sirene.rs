use crate::error::{IntelError, Result};
use crate::normalize::normalize_search_text;
use serde::{Deserialize, Serialize};
use std::io::Read;

pub const SOURCE_ID: &str = "fr-insee-sirene";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SireneLegalUnit {
    /// Preserved strictly as a 9-digit string (never numeric, never a 14-digit SIRET).
    pub siren: String,
    pub scoped_id: String,
    pub legal_name: String,
    pub administrative_status: String,
    pub legal_form_code: Option<String>,
    pub activity_code: Option<String>,
    pub workforce_band_code: Option<String>,
    /// Official range label (e.g. `"50-99"`), never converted into an exact headcount.
    pub workforce_band_range: Option<String>,
    pub workforce_year: Option<String>,
    pub diffusion_status: String,
    pub jurisdiction: String,
}

/// Map official INSEE `trancheEffectifsUniteLegale` code to its documented range band.
/// Returns `None` for `"NN"`, empty, or unknown codes (never invents an exact employee count).
pub fn map_insee_workforce_band(code: &str) -> Option<&'static str> {
    match code.trim() {
        "00" => Some("0"),
        "01" => Some("1-2"),
        "02" => Some("3-5"),
        "03" => Some("6-9"),
        "11" => Some("10-19"),
        "12" => Some("20-49"),
        "21" => Some("50-99"),
        "22" => Some("100-199"),
        "31" => Some("200-249"),
        "32" => Some("250-499"),
        "41" => Some("500-999"),
        "42" => Some("1000-1999"),
        "51" => Some("2000-4999"),
        "52" => Some("5000-9999"),
        "53" => Some("10000+"),
        _ => None,
    }
}

/// Validate a French SIREN (9 ASCII digits). Rejects 14-digit SIRET establishments explicitly!
pub fn normalize_siren(raw: &str) -> Result<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if cleaned.len() == 14 && cleaned.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IntelError::InvalidInput(format!(
            "'{raw}' is a 14-digit SIRET (establishment), not a 9-digit SIREN (legal unit)"
        )));
    }
    if cleaned.len() != 9 || !cleaned.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IntelError::InvalidInput(format!(
            "'{raw}' is not a valid 9-digit French SIREN"
        )));
    }
    Ok(cleaned)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SireneImportSummary {
    pub records: Vec<SireneLegalUnit>,
    pub excluded_non_diffusible: usize,
    pub excluded_invalid_or_siret: usize,
    #[serde(default)]
    pub total_matched: usize,
    #[serde(default)]
    pub truncated: bool,
}

/// Parse an INSEE Sirene `StockUniteLegale` CSV snapshot from raw bytes.
pub fn parse_sirene_legal_units_csv(bytes: &[u8]) -> Result<SireneImportSummary> {
    parse_sirene_legal_units_reader(bytes, None, None)
}

/// Streaming reader for INSEE Sirene `StockUniteLegale` CSV snapshots (never loads whole file into RAM).
/// Strictly excludes non-diffusible records (`statutDiffusionUniteLegale != "O"`),
/// preserves SIREN as a 9-digit string, rejects SIRET establishments, keeps workforce bands as ranges,
/// and applies consistent Unicode-aware case/composition-normalized matching for `--query`
/// (with numeric identifier matching kept separate from text matching).
pub fn parse_sirene_legal_units_reader<R: Read>(
    reader: R,
    query: Option<&str>,
    limit: Option<usize>,
) -> Result<SireneImportSummary> {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(reader);
    let headers: Vec<String> = rdr
        .headers()?
        .iter()
        .enumerate()
        .map(|(i, h)| {
            let s = if i == 0 {
                h.strip_prefix('\u{FEFF}').unwrap_or(h)
            } else {
                h
            };
            s.trim().to_string()
        })
        .collect();
    let idx = |name: &str| headers.iter().position(|h| h.eq_ignore_ascii_case(name));

    let siren_i = idx("siren").ok_or_else(|| {
        IntelError::InvalidInput("Sirene CSV missing required 'siren' column".to_string())
    })?;
    let name_i = idx("denominationUniteLegale");
    let status_i = idx("etatAdministratifUniteLegale");
    let cat_i = idx("categorieJuridiqueUniteLegale");
    let act_i = idx("activitePrincipaleUniteLegale");
    let diff_i = idx("statutDiffusionUniteLegale");
    let band_i = idx("trancheEffectifsUniteLegale");
    let year_i = idx("anneeEffectifsUniteLegale");

    let q_norm = query.map(normalize_search_text).filter(|s| !s.is_empty());
    let q_digits: Option<String> = query.map(|q| {
        q.trim()
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect::<String>()
    });
    let q_is_siren_like = q_digits
        .as_deref()
        .is_some_and(|d| !d.is_empty() && d.len() <= 9 && d.bytes().all(|b| b.is_ascii_digit()));
    let q_is_siret = q_digits
        .as_deref()
        .is_some_and(|d| d.len() == 14 && d.bytes().all(|b| b.is_ascii_digit()));

    let get = |rec: &csv::StringRecord, i: Option<usize>| -> Option<String> {
        i.and_then(|pos| rec.get(pos))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

    let mut records = Vec::new();
    let mut excluded_non_diffusible = 0usize;
    let mut excluded_invalid_or_siret = 0usize;
    let mut total_matched = 0usize;
    let mut truncated = false;

    for res in rdr.records() {
        let rec = res?;
        // Fail closed on diffusion status: only explicitly publishable ("O") rows pass!
        let diffusion = get(&rec, diff_i).unwrap_or_else(|| "P".to_string());
        if !diffusion.eq_ignore_ascii_case("O") {
            excluded_non_diffusible += 1;
            continue;
        }
        let Some(raw_siren) = get(&rec, Some(siren_i)) else {
            excluded_invalid_or_siret += 1;
            continue;
        };
        let Ok(siren) = normalize_siren(&raw_siren) else {
            excluded_invalid_or_siret += 1;
            continue;
        };
        let Some(legal_name) = get(&rec, name_i) else {
            // Non-corporate natural-person rows without denominationUniteLegale stay excluded.
            excluded_non_diffusible += 1;
            continue;
        };

        if let Some(ref qn) = q_norm {
            if q_is_siret {
                // Keep 14-digit SIRET establishment IDs separate from 9-digit SIREN legal units.
                continue;
            }
            let matched = if q_is_siren_like {
                q_digits
                    .as_deref()
                    .is_some_and(|d| siren == d || siren.starts_with(d))
            } else {
                normalize_search_text(&legal_name).contains(qn)
            };
            if !matched {
                continue;
            }
        }

        total_matched += 1;
        if let Some(max_items) = limit {
            if records.len() >= max_items {
                truncated = true;
                continue;
            }
        }

        let band_code = get(&rec, band_i).filter(|c| !c.eq_ignore_ascii_case("NN"));
        let band_range = band_code
            .as_deref()
            .and_then(map_insee_workforce_band)
            .map(str::to_string);
        let year = if band_range.is_some() {
            get(&rec, year_i)
        } else {
            None
        };
        let scoped_id = format!("FR-SIRENE:{siren}");
        records.push(SireneLegalUnit {
            siren,
            scoped_id,
            legal_name,
            administrative_status: get(&rec, status_i).unwrap_or_else(|| "unknown".to_string()),
            legal_form_code: get(&rec, cat_i),
            activity_code: get(&rec, act_i),
            workforce_band_code: band_code,
            workforce_band_range: band_range,
            workforce_year: year,
            diffusion_status: "O".to_string(),
            jurisdiction: "FR".to_string(),
        });
    }

    Ok(SireneImportSummary {
        records,
        excluded_non_diffusible,
        excluded_invalid_or_siret,
        total_matched,
        truncated,
    })
}
