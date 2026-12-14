//! Validated standalone scholarly identifier parsers (`arXiv`, DOI, PMCID, PMID, RFC).

use std::borrow::Cow;
use std::fmt;
use std::num::NonZeroU32;
use std::str::FromStr;

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};

use super::error::AdfontesError;

pub(super) const ARXIV_SCHEME_PREFIX: &str = "arxiv:";
pub(super) const DOI_SCHEME_PREFIX: &str = "doi:";
pub(super) const DOI_DIRECTORY_PREFIX: &str = "10.";
pub(super) const PMCID_SCHEME_PREFIX: &str = "pmcid:";
pub(super) const PMC_PREFIX: &str = "pmc";
pub(super) const PMID_SCHEME_PREFIX: &str = "pmid:";
pub(super) const RFC_PREFIX: &str = "rfc";
pub(super) const PDF_EXTENSION: &str = ".pdf";

const RFC_RANGE_ERROR: &str = "RFC number must be between 1 and 99999";
const YYMM_MONTH_TENS_INDEX: usize = 2;
const YYMM_MONTH_ONES_INDEX: usize = 3;

const ARXIV_LEGACY_ARCHIVE_MAX_LEN: usize = 24;
const ARXIV_LEGACY_DIGIT_COUNT: usize = 7;
const ARXIV_YYMM_DIGIT_COUNT: usize = 4;
const ARXIV_MIN_SEQUENCE_DIGITS: usize = 4;
const ARXIV_MAX_SEQUENCE_DIGITS: usize = 5;
const ARXIV_MAX_VERSION_DIGITS: usize = 3;
const CALENDAR_MIN_MONTH: u8 = 1;
const CALENDAR_MAX_MONTH: u8 = 12;

const DOI_MIN_REGISTRANT_DIGITS: usize = 4;
const DOI_MAX_REGISTRANT_DIGITS: usize = 9;
const DOI_MAX_REGISTRANT_SEGMENTS: usize = 4;
const DOI_MAX_TOTAL_LEN: usize = 256;
const PMID_MAX_DIGITS: usize = 12;
const PMCID_MAX_DIGITS: usize = 12;
const RFC_MAX_DIGITS: usize = 5;
const RFC_MAX_NUMBER: u32 = 99_999;
const DECIMAL_BASE: u8 = 10;
const DOI_PATH_ENCODED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'/')
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b':')
    .remove(b'(')
    .remove(b')')
    .remove(b';')
    .remove(b',')
    .remove(b'+');

/// Validated `arXiv` identifier (`YYMM.NNNN[N][vV]` or `<archive>/YYMMNNN[vV]`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ArxivId(String);

impl ArxivId {
    /// Parses a bare or `arXiv:`-prefixed identifier.
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::InvalidTarget`] if `raw` is not a valid modern or legacy `arXiv` ID.
    pub fn parse(raw: &str) -> Result<Self, AdfontesError> {
        let candidate = strip_ascii_prefix_ignore_case(raw.trim(), ARXIV_SCHEME_PREFIX)
            .unwrap_or_else(|| raw.trim())
            .trim();
        let candidate =
            strip_ascii_suffix_ignore_case(candidate, PDF_EXTENSION).unwrap_or(candidate);

        if let Some((archive, number_and_version)) = candidate.split_once('/') {
            let canonical_archive = canonicalize_legacy_arxiv_archive(archive, raw)?;
            let split = split_arxiv_version(number_and_version, raw)?;
            if split.digits.len() != ARXIV_LEGACY_DIGIT_COUNT
                || !split.digits.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(AdfontesError::InvalidTarget {
                    input: raw.to_owned(),
                    reason: "legacy arXiv ID must have 7 digits after `<archive>/`".to_owned(),
                });
            }
            validate_yymm_prefix(split.digits, raw)?;
            let base = format!("{canonical_archive}/{}", split.digits);
            return Ok(Self::from_base_and_version(base, split.version));
        }

        let Some((year_month, remainder)) = candidate.split_once('.') else {
            return Err(AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: "modern arXiv ID must match YYMM.NNNN[N][vV]".to_owned(),
            });
        };
        let split = split_arxiv_version(remainder, raw)?;
        let valid_sequence_len =
            (ARXIV_MIN_SEQUENCE_DIGITS..=ARXIV_MAX_SEQUENCE_DIGITS).contains(&split.digits.len());
        if year_month.len() != ARXIV_YYMM_DIGIT_COUNT
            || !year_month.bytes().all(|byte| byte.is_ascii_digit())
            || !valid_sequence_len
            || !split.digits.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: "modern arXiv ID must have 4-digit YYMM and 4-to-5-digit sequence"
                    .to_owned(),
            });
        }
        validate_yymm_prefix(year_month, raw)?;
        let base = format!("{year_month}.{}", split.digits);
        Ok(Self::from_base_and_version(base, split.version))
    }

    /// Returns the canonical `arXiv` identifier string including any explicit `vN` suffix.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the versionless `arXiv` identifier (`2409.13740` or `math/0211159`).
    #[must_use]
    pub fn base_id(&self) -> &str {
        match self.0.rsplit_once('v') {
            Some((base, version))
                if !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                base
            }
            _ => &self.0,
        }
    }

    fn from_base_and_version(base: String, version: Option<u32>) -> Self {
        match version {
            Some(number) => Self(format!("{base}v{number}")),
            None => Self(base),
        }
    }
}

/// Validated Digital Object Identifier (`10.<registrant>/<suffix>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Doi(String);

impl Doi {
    /// Parses and normalizes a bare or `doi:`-prefixed DOI string.
    ///
    /// Rejects non-UTF-8 percent-encoded sequences, path-traversal segments (`.` / `..`),
    /// backslashes, and query/fragment injection characters (`?` / `#`).
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::InvalidTarget`] if the registrant prefix or suffix is malformed.
    pub fn parse(raw: &str) -> Result<Self, AdfontesError> {
        let trimmed = strip_ascii_prefix_ignore_case(raw.trim(), DOI_SCHEME_PREFIX)
            .unwrap_or_else(|| raw.trim())
            .trim();
        let decoded = percent_decode_utf8(trimmed).ok_or_else(|| AdfontesError::InvalidTarget {
            input: raw.to_owned(),
            reason: "percent-encoded identifier is not valid UTF-8".to_owned(),
        })?;
        let cleaned = strip_trailing_sentence_punctuation(&decoded);
        if cleaned.len() > DOI_MAX_TOTAL_LEN {
            return Err(AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: "DOI exceeds maximum supported length".to_owned(),
            });
        }
        let Some(after_directory) = cleaned.strip_prefix(DOI_DIRECTORY_PREFIX) else {
            return Err(AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: "DOI must begin with `10.`".to_owned(),
            });
        };
        let Some((registrant, suffix)) = after_directory.split_once('/') else {
            return Err(AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: "DOI must contain `/` separating registrant and suffix".to_owned(),
            });
        };
        let registrant_segments: Vec<&str> = registrant.split('.').collect();
        let registrant_parts_valid = !registrant_segments.is_empty()
            && registrant_segments.len() <= DOI_MAX_REGISTRANT_SEGMENTS
            && registrant_segments.iter().all(|segment| {
                !segment.is_empty()
                    && segment.len() <= DOI_MAX_REGISTRANT_DIGITS
                    && segment.bytes().all(|byte| byte.is_ascii_digit())
            })
            && registrant_segments.first().is_some_and(|first| {
                (DOI_MIN_REGISTRANT_DIGITS..=DOI_MAX_REGISTRANT_DIGITS).contains(&first.len())
            });
        let suffix_has_forbidden_chars = suffix.is_empty()
            || suffix.chars().any(|character| {
                character.is_whitespace()
                    || character.is_control()
                    || matches!(character, '\\' | '?' | '#')
            });
        let suffix_has_dot_segment = suffix
            .split('/')
            .any(|segment| segment == "." || segment == "..");
        if !registrant_parts_valid || suffix_has_forbidden_chars || suffix_has_dot_segment {
            return Err(AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: "DOI registrant or suffix is invalid".to_owned(),
            });
        }
        Ok(Self(format!("{DOI_DIRECTORY_PREFIX}{registrant}/{suffix}")))
    }

    /// Returns the normalized DOI string (`10.xxxx/...`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the DOI safely percent-encoded for interpolation into HTTP API URL paths.
    ///
    /// Preserves `/` separating the registrant and suffix while encoding characters that could
    /// alter URL syntax (`%`, `<`, `>`, `"`, `{`, `}`, `|`, `^`, `` ` ``, non-ASCII).
    #[must_use]
    pub fn percent_encoded_path(&self) -> String {
        utf8_percent_encode(&self.0, DOI_PATH_ENCODED).to_string()
    }
}

/// Validated PubMed Central identifier (`PMC<digits>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PmcId(String);

impl PmcId {
    /// Parses a `PMC<digits>` identifier (case-insensitive prefix, 1–12 digits, no leading zero).
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::InvalidTarget`] if the identifier lacks a `PMC` prefix or valid digits.
    pub fn parse(raw: &str) -> Result<Self, AdfontesError> {
        let trimmed = raw.trim();
        let without_scheme = strip_ascii_prefix_ignore_case(trimmed, PMCID_SCHEME_PREFIX)
            .unwrap_or(trimmed)
            .trim();
        let digits =
            strip_ascii_prefix_ignore_case(without_scheme, PMC_PREFIX).ok_or_else(|| {
                AdfontesError::InvalidTarget {
                    input: raw.to_owned(),
                    reason: "PMCID must start with `PMC`".to_owned(),
                }
            })?;
        if !is_positive_ascii_digits(digits, Some(PMCID_MAX_DIGITS)) {
            return Err(AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: "PMCID must contain 1-to-12 non-zero-leading digits after `PMC`".to_owned(),
            });
        }
        Ok(Self(format!("PMC{digits}")))
    }

    /// Returns the canonical uppercase `PMC<digits>` string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated PubMed identifier (`<digits>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Pmid(String);

impl Pmid {
    /// Parses a `PMID` numeric string (with optional `pmid:` prefix, 1–12 digits, no leading zero).
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::InvalidTarget`] if `raw` does not consist of 1–12 valid ASCII digits.
    pub fn parse(raw: &str) -> Result<Self, AdfontesError> {
        let digits = strip_ascii_prefix_ignore_case(raw.trim(), PMID_SCHEME_PREFIX)
            .unwrap_or_else(|| raw.trim())
            .trim();
        if !is_positive_ascii_digits(digits, Some(PMID_MAX_DIGITS)) {
            return Err(AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: "PMID must be a positive 1-to-12-digit integer without leading zeros"
                    .to_owned(),
            });
        }
        Ok(Self(digits.to_owned()))
    }

    /// Returns the numeric PMID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated positive IETF RFC number (`RFC 1`..`RFC 99999`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RfcNumber(NonZeroU32);

impl RfcNumber {
    /// Constructs a validated [`RfcNumber`] from a positive integer (`1..=99_999`).
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::InvalidTarget`] if `number` is zero or exceeds 5 digits.
    pub fn new(number: u32) -> Result<Self, AdfontesError> {
        let parsed = NonZeroU32::new(number)
            .filter(|value| value.get() <= RFC_MAX_NUMBER)
            .ok_or_else(|| AdfontesError::InvalidTarget {
                input: number.to_string(),
                reason: RFC_RANGE_ERROR.to_owned(),
            })?;
        Ok(Self(parsed))
    }

    /// Parses `RFC 9110`, `rfc9110`, `rfc-9110`, or `rfc:9110`.
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError::InvalidTarget`] if the `RFC` prefix is missing or the number is invalid.
    pub fn parse(raw: &str) -> Result<Self, AdfontesError> {
        let trimmed = raw.trim();
        let after_prefix =
            strip_ascii_prefix_ignore_case(trimmed, RFC_PREFIX).ok_or_else(|| {
                AdfontesError::InvalidTarget {
                    input: raw.to_owned(),
                    reason: "RFC identifier must begin with `RFC`".to_owned(),
                }
            })?;
        let digits = after_prefix
            .strip_prefix([' ', '-', ':'])
            .unwrap_or(after_prefix);
        if !is_positive_ascii_digits(digits, Some(RFC_MAX_DIGITS)) {
            return Err(AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: "RFC number must be a 1-to-5-digit positive integer".to_owned(),
            });
        }
        let parsed = digits
            .parse::<u32>()
            .ok()
            .and_then(|value| Self::new(value).ok())
            .ok_or_else(|| AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: RFC_RANGE_ERROR.to_owned(),
            })?;
        Ok(parsed)
    }

    /// Returns the numeric RFC number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl fmt::Display for RfcNumber {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "RFC {}", self.0.get())
    }
}

macro_rules! impl_id_from_str {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl FromStr for $ty {
                type Err = AdfontesError;

                fn from_str(raw: &str) -> Result<Self, Self::Err> {
                    Self::parse(raw)
                }
            }
        )+
    };
}

macro_rules! impl_id_display_as_str {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl fmt::Display for $ty {
                fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                    formatter.write_str(self.as_str())
                }
            }
        )+
    };
}

impl_id_from_str!(ArxivId, Doi, PmcId, Pmid, RfcNumber);
impl_id_display_as_str!(ArxivId, Doi, PmcId, Pmid);

pub(super) fn strip_ascii_prefix_ignore_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let head = input.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| input.get(prefix.len()..))
        .flatten()
}

pub(super) fn strip_ascii_suffix_ignore_case<'a>(input: &'a str, suffix: &str) -> Option<&'a str> {
    let prefix_len = input.len().checked_sub(suffix.len())?;
    let tail = input.get(prefix_len..)?;
    tail.eq_ignore_ascii_case(suffix)
        .then(|| input.get(..prefix_len))
        .flatten()
}

pub(super) fn is_positive_ascii_digits(digits: &str, max_len: Option<usize>) -> bool {
    !digits.is_empty()
        && max_len.is_none_or(|limit| digits.len() <= limit)
        && !digits.starts_with('0')
        && digits.bytes().all(|byte| byte.is_ascii_digit())
}

pub(super) fn percent_decode_utf8(input: &str) -> Option<String> {
    percent_decode_str(input)
        .decode_utf8()
        .ok()
        .map(Cow::into_owned)
}

struct ArxivVersionSplit<'a> {
    digits: &'a str,
    version: Option<u32>,
}

fn canonicalize_legacy_arxiv_archive(archive: &str, raw: &str) -> Result<String, AdfontesError> {
    if archive.is_empty() || archive.len() > ARXIV_LEGACY_ARCHIVE_MAX_LEN {
        return Err(AdfontesError::InvalidTarget {
            input: raw.to_owned(),
            reason: "invalid legacy arXiv archive prefix".to_owned(),
        });
    }
    let (primary, subject) = match archive.split_once('.') {
        Some((left, right)) => (left, Some(right)),
        None => (archive, None),
    };
    let primary_valid = is_hyphenated_ascii_letters(primary);
    let subject_valid = subject.is_none_or(is_hyphenated_ascii_letters);
    if !primary_valid || !subject_valid {
        return Err(AdfontesError::InvalidTarget {
            input: raw.to_owned(),
            reason: "legacy arXiv archive must use alphabetic segments without path traversal"
                .to_owned(),
        });
    }
    let canonical_primary = primary.to_ascii_lowercase();
    Ok(match subject {
        Some(class) => format!("{canonical_primary}.{class}"),
        None => canonical_primary,
    })
}

fn is_hyphenated_ascii_letters(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_alphabetic()))
}

fn validate_yymm_prefix(digits: &str, raw: &str) -> Result<(), AdfontesError> {
    let bytes = digits.as_bytes();
    let Some((&tens, &ones)) = bytes
        .get(YYMM_MONTH_TENS_INDEX)
        .zip(bytes.get(YYMM_MONTH_ONES_INDEX))
    else {
        return Err(AdfontesError::InvalidTarget {
            input: raw.to_owned(),
            reason: "arXiv YYMM prefix must contain 4 ASCII digits".to_owned(),
        });
    };
    let month = (tens - b'0') * DECIMAL_BASE + (ones - b'0');
    if !(CALENDAR_MIN_MONTH..=CALENDAR_MAX_MONTH).contains(&month) {
        return Err(AdfontesError::InvalidTarget {
            input: raw.to_owned(),
            reason: format!("arXiv month `{month:02}` must be between 01 and 12"),
        });
    }
    Ok(())
}

fn split_arxiv_version<'a>(
    segment: &'a str,
    raw: &str,
) -> Result<ArxivVersionSplit<'a>, AdfontesError> {
    if let Some((digits, version_digits)) = segment.rsplit_once(['v', 'V']) {
        if !is_positive_ascii_digits(version_digits, Some(ARXIV_MAX_VERSION_DIGITS)) {
            return Err(AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: "arXiv version suffix must be a positive integer (`v1`, `v2`, ...)"
                    .to_owned(),
            });
        }
        let version = version_digits
            .parse::<u32>()
            .ok()
            .filter(|&number| number > 0)
            .ok_or_else(|| AdfontesError::InvalidTarget {
                input: raw.to_owned(),
                reason: "arXiv version number must be >= 1".to_owned(),
            })?;
        Ok(ArxivVersionSplit {
            digits,
            version: Some(version),
        })
    } else {
        Ok(ArxivVersionSplit {
            digits: segment,
            version: None,
        })
    }
}

fn strip_trailing_sentence_punctuation(input: &str) -> &str {
    let mut current = input;
    loop {
        if let Some(stripped) = current.strip_suffix(['.', ',', ';']) {
            current = stripped;
            continue;
        }
        if let Some(stripped) = current.strip_suffix(')')
            && !trailing_paren_is_matched(stripped)
        {
            current = stripped;
            continue;
        }
        return current;
    }
}

fn trailing_paren_is_matched(prefix_without_closing_paren: &str) -> bool {
    let mut open_depth: usize = 0;
    for byte in prefix_without_closing_paren.bytes() {
        if byte == b'(' {
            open_depth += 1;
        } else if byte == b')' {
            open_depth = open_depth.saturating_sub(1);
        }
    }
    open_depth > 0
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("2409.13740", "2409.13740")]
    #[case("2409.13740v2", "2409.13740")]
    #[case("math/0211159v1", "math/0211159")]
    #[case("math.GT/0211159v12", "math.GT/0211159")]
    fn extracts_versionless_arxiv_base_id(#[case] raw: &str, #[case] expected_base: &str) {
        let id = ArxivId::parse(raw).unwrap();
        assert_eq!(id.base_id(), expected_base);
    }

    #[rstest]
    #[case("../0211159")]
    #[case("./0211159")]
    #[case("-/0211159")]
    #[case("..../0211159")]
    #[case("https://doi.org/10.48550/arXiv...%2F0211159")]
    #[case("9999.9999")]
    #[case("0000.0000")]
    #[case("2413.12345")]
    #[case("2409.13740v0")]
    #[case("arxiv:arxiv:2409.13740")]
    fn rejects_invalid_and_traversal_arxiv_ids(#[case] raw: &str) {
        assert!(ArxivId::parse(raw).is_err());
    }

    #[rstest]
    #[case("10.1038/foo%2F..%2F..%2Fadmin")]
    #[case("10.1038/foo%5Cbar")]
    #[case("10.1038/foo%3Femail=evil")]
    #[case("10.1038/foo%23frag")]
    #[case("10.1038/bad%FFutf8")]
    #[case("doi:doi:10.1038/foo")]
    fn rejects_injected_or_malformed_dois(#[case] raw: &str) {
        assert!(Doi::parse(raw).is_err());
    }

    #[test]
    fn percent_encodes_sici_doi_for_api_paths() {
        let doi = Doi::parse("10.1002/(SICI)17:8<857>3.0").unwrap();
        assert_eq!(doi.percent_encoded_path(), "10.1002/(SICI)17:8%3C857%3E3.0");
    }

    #[rstest]
    #[case("PMC0")]
    #[case("PMC 123")]
    #[case("PMC0123")]
    #[case("pmcid:pmcid:PMC123")]
    fn rejects_invalid_pmcids(#[case] raw: &str) {
        assert!(PmcId::parse(raw).is_err());
    }

    #[rstest]
    #[case("0")]
    #[case("001234")]
    #[case("1234567890123")]
    #[case("pmid:pmid:12345")]
    fn rejects_invalid_pmids(#[case] raw: &str) {
        assert!(Pmid::parse(raw).is_err());
    }

    #[rstest]
    #[case("-9110")]
    #[case("RFC0")]
    #[case("RFC---9110")]
    #[case("RFC100000")]
    fn rejects_invalid_rfc_numbers(#[case] raw: &str) {
        assert!(RfcNumber::parse(raw).is_err());
    }
}
