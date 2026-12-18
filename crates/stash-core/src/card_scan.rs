//! Card details from a photo's text: what the apps' card scanner fills in.
//!
//! The apps read a card's front with Apple's on-device text recognition and
//! pass the lines here, one picture at a time. This finds a card number that
//! passes [`payment::validate_card_number`], an expiry date, and a likely
//! cardholder name. It remembers nothing between calls and never sees the
//! picture itself; the apps decide when a number has been read the same way
//! often enough to trust.
//!
//! It only ever *fills a draft*: what it reads is checked by the person and
//! then by the core on save, like typed text. So it errs towards leaving a
//! field blank. A missing name costs a few keystrokes; a wrong one is easily
//! saved without anyone noticing.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use zeroize::Zeroizing;

use crate::payment;

/// What one picture of a card's front showed. Each part is `None` when it
/// wasn't found, or wasn't clear enough to fill in. Its `Debug` shows only
/// the number's last four digits.
#[derive(Default, PartialEq, Eq, Serialize)]
pub struct ScannedCard {
    /// Digits only, wiped when dropped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub number: Option<Zeroizing<String>>,
    /// Normalized to "MM/YY".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiry: Option<String>,
    /// As printed, with spaces tidied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cardholder: Option<String>,
}

impl std::fmt::Debug for ScannedCard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScannedCard")
            .field(
                "number",
                &self
                    .number
                    .as_ref()
                    .map(|n| format!("•••• {}", payment::last4(n))),
            )
            .field("expiry", &self.expiry)
            .field("cardholder", &self.cardholder)
            .finish()
    }
}

/// Read a card's number, expiry, and cardholder from the lines of text
/// recognized in one picture of its front, in reading order.
pub fn card_from_text<S: AsRef<str>>(lines: &[S]) -> ScannedCard {
    card_from_text_on(lines, today())
}

/// A month, as (year, month).
type Month = (u32, u32);

fn card_from_text_on<S: AsRef<str>>(lines: &[S], today: Month) -> ScannedCard {
    let lines: Vec<&str> = lines.iter().map(AsRef::as_ref).collect();
    let found = find_number(&lines);
    let number_line = found.as_ref().map(|(_, line)| *line);
    ScannedCard {
        number: found.map(|(number, _)| number),
        expiry: find_expiry(&lines, today),
        cardholder: find_cardholder(&lines, number_line),
    }
}

// MARK: The number

/// Card numbers are printed in groups ("4242 4242 4242 4242", Amex's
/// "3782 822463 10005"), on one line or, on some vertical cards, over a few.
/// A candidate is always made of whole groups, and of every group in a run,
/// so a misread digit fails the checksum instead of leaving a shorter run of
/// groups that happens to pass.
///
/// Returns the number and the line it ends on.
fn find_number(lines: &[&str]) -> Option<(Zeroizing<String>, usize)> {
    let runs: Vec<Vec<Run>> = lines.iter().map(|line| digit_runs(line)).collect();

    // Each run of groups on one line.
    for (i, line_runs) in runs.iter().enumerate() {
        for run in line_runs {
            if let Some(number) = card_number(&run.digits) {
                return Some((number, i));
            }
        }
    }

    // Lines that are nothing but groups, read together: a number printed
    // over two to four lines.
    let mut start = 0;
    while start < lines.len() {
        if !is_only_digits(&runs[start]) {
            start += 1;
            continue;
        }
        let mut end = start;
        while end + 1 < lines.len() && is_only_digits(&runs[end + 1]) {
            end += 1;
        }
        for first in start..=end {
            let mut joined = Zeroizing::new(String::new());
            for (offset, line_runs) in runs[first..=end].iter().enumerate().take(4) {
                joined.push_str(&line_runs[0].digits);
                if offset > 0
                    && let Some(number) = card_number(&joined)
                {
                    return Some((number, first + offset));
                }
            }
        }
        start = end + 1;
    }

    // A number that wraps: the run that ends one line, then the run that
    // starts the next.
    for i in 0..lines.len().saturating_sub(1) {
        let (Some(last), Some(next)) = (runs[i].last(), runs[i + 1].first()) else {
            continue;
        };
        if last.at_end && next.at_start {
            let mut joined = Zeroizing::new(String::with_capacity(32));
            joined.push_str(&last.digits);
            joined.push_str(&next.digits);
            if let Some(number) = card_number(&joined) {
                return Some((number, i + 1));
            }
        }
    }
    None
}

/// Consecutive groups of digits in a line, with nothing else between them.
struct Run {
    digits: Zeroizing<String>,
    /// Whether the run starts the line, or ends it.
    at_start: bool,
    at_end: bool,
}

/// The runs of digit groups in a line. Dashes count as spaces; any other
/// word ("VISA", "08/27") ends a run.
fn digit_runs(line: &str) -> Vec<Run> {
    let spaced = Zeroizing::new(line.replace('-', " "));
    let tokens: Vec<&str> = spaced.split_whitespace().collect();
    let mut runs = Vec::new();
    let mut current: Option<Run> = None;
    for (i, token) in tokens.iter().enumerate() {
        match digit_group(token) {
            Some(group) => {
                let run = current.get_or_insert_with(|| Run {
                    digits: Zeroizing::new(String::with_capacity(20)),
                    at_start: i == 0,
                    at_end: false,
                });
                run.digits.push_str(&group);
            }
            None => runs.extend(current.take()),
        }
    }
    if let Some(mut run) = current {
        run.at_end = true;
        runs.push(run);
    }
    runs
}

/// A token as digits, if it's a group of a card number. Text recognition
/// sometimes reads an embossed 0 as O, 1 as I or l, 5 as S, or 8 as B; those
/// are read as digits when most of the token already is.
fn digit_group(token: &str) -> Option<Zeroizing<String>> {
    let chars: Vec<char> = token.chars().collect();
    let real = chars.iter().filter(|c| c.is_ascii_digit()).count();
    if real == 0 || real * 2 < chars.len() || chars.len() > 19 {
        return None;
    }
    let mut out = Zeroizing::new(String::with_capacity(chars.len()));
    for c in chars {
        out.push(match c {
            '0'..='9' => c,
            'O' | 'o' | 'D' => '0',
            'I' | 'l' | '|' => '1',
            'S' => '5',
            'B' => '8',
            _ => return None,
        });
    }
    Some(out)
}

fn is_only_digits(runs: &[Run]) -> bool {
    matches!(runs, [only] if only.at_start && only.at_end)
}

/// The digits, if they make a card number a save would accept.
fn card_number(digits: &str) -> Option<Zeroizing<String>> {
    payment::validate_card_number(digits)
        .ok()
        .map(|_| Zeroizing::new(digits.to_owned()))
}

// MARK: The expiry

/// Words printed just before a card's expiry date: "VALID THRU", "GOOD
/// THRU", "EXP", "EXPIRES END". Not "VALID FROM" or "MEMBER SINCE".
const EXPIRY_LABELS: &[&str] = &[
    "THRU",
    "THROUGH",
    "EXP",
    "EXPS",
    "EXPIRES",
    "EXPIRY",
    "EXPIRATION",
    "UNTIL",
    "END",
];

/// The expiry: a date right after an expiry label, or else the latest date
/// that hasn't passed, or else none. A labeled date wins even if it has
/// passed, since an expired card can still be saved.
fn find_expiry(lines: &[&str], today: Month) -> Option<String> {
    let mut labeled: Option<Month> = None;
    let mut latest: Option<Month> = None;
    // The word before each date, which may end the line above.
    let mut previous_word: Option<String> = None;
    for line in lines {
        for word in line.split_whitespace() {
            if let Some(date) = parse_date(word, today.0) {
                let is_labeled = previous_word
                    .as_deref()
                    .is_some_and(|w| EXPIRY_LABELS.contains(&w));
                if is_labeled {
                    labeled = labeled.max(Some(date));
                } else if date >= today {
                    latest = latest.max(Some(date));
                }
            }
            previous_word = Some(label_word(word));
        }
    }
    labeled
        .or(latest)
        .map(|(year, month)| payment::format_expiry(month, year))
}

/// A word as a label to compare: upper case, without its punctuation
/// ("Exp." → "EXP", "THRU:" → "THRU").
fn label_word(word: &str) -> String {
    word.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_uppercase)
        .collect()
}

/// "08/27" or "08/2027" as a plausible expiry: a real month, a year no
/// more than 20 years away, and not before cards had chips.
fn parse_date(word: &str, this_year: u32) -> Option<Month> {
    let word = word.trim_matches(|c: char| !c.is_alphanumeric());
    let (m, y) = word.split_once('/')?;
    let all_digits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    if !(all_digits(m) && all_digits(y) && m.len() <= 2) {
        return None;
    }
    let (month, year) = payment::parse_expiry(word).ok()?;
    payment::validate_expiry_in(word, this_year).ok()?;
    (year >= 2000).then_some((year, month))
}

/// This month, from the system clock.
fn today() -> Month {
    let days = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 86_400);
    month_of_day(days)
}

/// The month a day falls in, counting days from 1970-01-01. (Howard
/// Hinnant's civil-from-days algorithm, keeping only what a month needs.)
fn month_of_day(days: u64) -> Month {
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    (year as u32, month as u32)
}

// MARK: The cardholder

/// Words on a card that aren't a person's name: networks, card tiers and
/// products, printed wording, and common issuers. A line with any of them
/// isn't taken as the name.
const NOT_NAMES: &[&str] = &[
    // Networks.
    "VISA",
    "MASTERCARD",
    "MAESTRO",
    "AMEX",
    "AMERICAN",
    "EXPRESS",
    "DISCOVER",
    "JCB",
    "DINERS",
    "CLUB",
    "INTERNATIONAL",
    "UNIONPAY",
    "CIRRUS",
    "INTERAC",
    // Card kinds, tiers, and products.
    "CARD",
    "CREDIT",
    "DEBIT",
    "PREPAID",
    "GIFT",
    "BUSINESS",
    "CORPORATE",
    "COMMERCIAL",
    "PLATINUM",
    "GOLD",
    "SILVER",
    "BLACK",
    "TITANIUM",
    "CLASSIC",
    "STANDARD",
    "SIGNATURE",
    "INFINITE",
    "WORLD",
    "ELITE",
    "PREFERRED",
    "PREMIER",
    "PRIVATE",
    "RESERVE",
    "REWARDS",
    "REWARD",
    "CASH",
    "CASHBACK",
    "BACK",
    "MILES",
    "POINTS",
    "TRAVEL",
    "SAPPHIRE",
    "FREEDOM",
    "UNLIMITED",
    "VENTURE",
    "QUICKSILVER",
    "SAVOR",
    "PLUS",
    "SELECT",
    "STUDENT",
    "SECURED",
    // Printed wording.
    "VALID",
    "THRU",
    "THROUGH",
    "GOOD",
    "FROM",
    "UNTIL",
    "MEMBER",
    "SINCE",
    "EXP",
    "EXPIRES",
    "EXPIRY",
    "EXPIRATION",
    "DATE",
    "MONTH",
    "YEAR",
    "END",
    "CUSTOMER",
    "AUTHORIZED",
    "AUTHORISED",
    "NOT",
    "TRANSFERABLE",
    "ELECTRONIC",
    "USE",
    "ONLY",
    "CONTACTLESS",
    "CHIP",
    "TAP",
    "PAY",
    "ACCOUNT",
    "NUMBER",
    "NAME",
    "CARDHOLDER",
    "HOLDER",
    // Kinds of issuer, and common issuers.
    "BANK",
    "BANCO",
    "BANQUE",
    "FINANCIAL",
    "UNION",
    "FEDERAL",
    "SAVINGS",
    "TRUST",
    "NATIONAL",
    "COMMUNITY",
    "CAPITAL",
    "ONE",
    "CHASE",
    "CITI",
    "CITIBANK",
    "WELLS",
    "FARGO",
    "BARCLAYS",
    "BARCLAYCARD",
    "HSBC",
    "SANTANDER",
    "NAVY",
    "USAA",
    "PNC",
    "TRUIST",
    "ALLY",
    "SYNCHRONY",
    "APPLE",
    "AMAZON",
    "PRIME",
    "COSTCO",
    "TARGET",
    "REVOLUT",
    "MONZO",
    "CHIME",
];

/// The cardholder: the line nearest the card number (after it, on a tie)
/// that reads as a name, or the last one when there's no number. A name is
/// 2–4 words of letters, which may have an apostrophe, hyphen, or period
/// ("J. O'NEIL"), none of them a [`NOT_NAMES`] word.
fn find_cardholder(lines: &[&str], number_line: Option<usize>) -> Option<String> {
    let mut names = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| looks_like_name(line));
    let (_, best) = match number_line {
        Some(n) => names.min_by_key(|(i, _)| (i.abs_diff(n), *i < n)),
        None => names.next_back(),
    }?;
    Some(best.split_whitespace().collect::<Vec<_>>().join(" "))
}

fn looks_like_name(line: &str) -> bool {
    let words: Vec<&str> = line.split_whitespace().collect();
    (2..=4).contains(&words.len())
        && words.iter().all(|word| {
            let letters = word.chars().filter(|c| c.is_alphabetic()).count();
            letters > 0
                && word
                    .chars()
                    .all(|c| c.is_alphabetic() || matches!(c, '\'' | '’' | '-' | '.'))
                && !NOT_NAMES.contains(&label_word(word).as_str())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TODAY: Month = (2026, 12);

    fn scan(lines: &[&str]) -> ScannedCard {
        card_from_text_on(lines, TODAY)
    }

    fn number(card: &ScannedCard) -> Option<&str> {
        card.number.as_deref().map(String::as_str)
    }

    #[test]
    fn reads_a_typical_embossed_card() {
        let card = scan(&[
            "CHASE",
            "SAPPHIRE PREFERRED",
            "4242 4242 4242 4242",
            "4242",
            "VALID THRU 08/29",
            "SAMUS ARAN",
            "VISA",
        ]);
        assert_eq!(number(&card), Some("4242424242424242"));
        assert_eq!(card.expiry.as_deref(), Some("08/29"));
        assert_eq!(card.cardholder.as_deref(), Some("SAMUS ARAN"));
    }

    #[test]
    fn reads_an_amex_with_its_front_code_above_the_number() {
        let card = scan(&[
            "AMERICAN EXPRESS",
            "1234",
            "3782 822463 10005",
            "MEMBER SINCE 09/18",
            "VALID THRU 07/30",
            "LINK HERO",
        ]);
        assert_eq!(number(&card), Some("378282246310005"));
        assert_eq!(card.expiry.as_deref(), Some("07/30"));
        assert_eq!(card.cardholder.as_deref(), Some("LINK HERO"));
    }

    #[test]
    fn reads_a_flat_number_printed_without_spaces() {
        let card = scan(&["5555555555554444", "Exp. 11/2031"]);
        assert_eq!(number(&card), Some("5555555555554444"));
        assert_eq!(card.expiry.as_deref(), Some("11/31"));
        assert_eq!(card.cardholder, None);
    }

    #[test]
    fn reads_a_vertical_card_with_the_number_over_several_lines() {
        let card = scan(&["Ada Lovelace", "6011", "1111", "1111", "1117", "12/28"]);
        assert_eq!(number(&card), Some("6011111111111117"));
        assert_eq!(card.expiry.as_deref(), Some("12/28"));
        assert_eq!(card.cardholder.as_deref(), Some("Ada Lovelace"));

        let two = scan(&["4242 4242", "4242 4242"]);
        assert_eq!(number(&two), Some("4242424242424242"));
    }

    #[test]
    fn reads_a_number_that_wraps_onto_the_next_line() {
        let card = scan(&["Card no. 4242 4242", "4242 4242 debit"]);
        assert_eq!(number(&card), Some("4242424242424242"));
    }

    #[test]
    fn reads_digits_mistaken_for_letters() {
        let card = scan(&["4242 4242 4242 4Z42"]);
        assert_eq!(card.number, None, "only look-alikes of digits");
        let card = scan(&["4000 O566 S566 5SS6"]);
        assert_eq!(number(&card), Some("4000056655665556"));
        assert_eq!(scan(&["VISA SIGNATURE"]).number, None, "words stay words");
    }

    #[test]
    fn never_takes_part_of_a_misread_number() {
        // One digit misread: the whole run fails its checksum, and no
        // shorter run of its groups is offered instead.
        let card = scan(&["4242 4242 4242 4241"]);
        assert_eq!(card.number, None);
        assert!(payment::validate_card_number("100000000008").is_ok());
        let card = scan(&["1000 0000 0008 4243"]);
        assert_eq!(card.number, None, "not 1000 0000 0008 alone");
    }

    #[test]
    fn ignores_numbers_that_arent_cards() {
        let card = scan(&["CUSTOMER SERVICE 1 800 555 0199", "08/29"]);
        assert_eq!(card.number, None);
        assert_eq!(card.expiry.as_deref(), Some("08/29"));
    }

    #[test]
    fn prefers_a_labeled_expiry() {
        let card = scan(&["VALID FROM 01/25", "GOOD THRU 01/24", "MEMBER SINCE 03/30"]);
        assert_eq!(
            card.expiry.as_deref(),
            Some("01/24"),
            "labeled, though past"
        );

        // A label at the end of the line above.
        let card = scan(&["VALID", "THRU", "05/27", "11/29"]);
        assert_eq!(card.expiry.as_deref(), Some("05/27"));
    }

    #[test]
    fn otherwise_takes_the_latest_date_that_hasnt_passed() {
        let card = scan(&["09/18", "04/27 03/29", "11/26"]);
        assert_eq!(card.expiry.as_deref(), Some("03/29"));
        assert_eq!(
            scan(&["12/26"]).expiry.as_deref(),
            Some("12/26"),
            "this month"
        );
        assert_eq!(scan(&["09/18 11/26"]).expiry, None, "only past dates");
    }

    #[test]
    fn ignores_dates_that_cant_be_an_expiry() {
        for bad in ["13/27", "00/27", "08/99", "8/2", "1/2/27", "a8/27"] {
            assert_eq!(scan(&[bad]).expiry, None, "{bad}");
        }
        assert_eq!(scan(&["(08/29)"]).expiry.as_deref(), Some("08/29"));
    }

    #[test]
    fn takes_only_a_line_that_reads_as_a_name() {
        for not_a_name in [
            "CAPITAL ONE",
            "WELLS FARGO",
            "VALID THRU",
            "WORLD ELITE",
            "SAMUS",
            "SAMUS ARAN 2",
            "THE QUICK BROWN FOX JUMPS",
            "AUTHORIZED SIGNATURE",
        ] {
            assert_eq!(scan(&[not_a_name]).cardholder, None, "{not_a_name}");
        }
        for name in ["J. O'NEIL", "MARY-JANE WATSON", "José Álvarez Ruiz"] {
            assert_eq!(scan(&[name]).cardholder.as_deref(), Some(name), "{name}");
        }
        assert_eq!(
            scan(&["  SAMUS   ARAN "]).cardholder.as_deref(),
            Some("SAMUS ARAN"),
            "spaces tidied"
        );
    }

    #[test]
    fn takes_the_name_nearest_the_number() {
        let card = scan(&["ACME WIDGETS INC", "4242 4242 4242 4242", "SAMUS ARAN"]);
        assert_eq!(
            card.cardholder.as_deref(),
            Some("SAMUS ARAN"),
            "after wins a tie"
        );
        let card = scan(&[
            "SAMUS ARAN",
            "4242 4242 4242 4242",
            "VISA",
            "ACME WIDGETS INC",
        ]);
        assert_eq!(card.cardholder.as_deref(), Some("SAMUS ARAN"));
    }

    #[test]
    fn finds_nothing_in_nothing() {
        assert_eq!(scan(&[]), ScannedCard::default());
        assert_eq!(scan(&["", "   "]), ScannedCard::default());
    }

    #[test]
    fn never_debug_prints_the_whole_number() {
        let shown = format!("{:?}", scan(&["4242 4242 4242 4242"]));
        assert!(shown.contains("•••• 4242"), "{shown}");
        assert!(!shown.contains("4242424242424242"), "{shown}");
    }

    #[test]
    fn serializes_only_what_it_found() {
        let card = scan(&["4242 4242 4242 4242"]);
        assert_eq!(
            serde_json::to_string(&card).unwrap(),
            r#"{"number":"4242424242424242"}"#
        );
    }

    #[test]
    fn knows_what_month_it_is() {
        assert_eq!(month_of_day(0), (1970, 1));
        assert_eq!(month_of_day(31), (1970, 2));
        assert_eq!(month_of_day(11_016), (2000, 2), "2000-02-29");
        assert_eq!(month_of_day(11_017), (2000, 3));
        assert_eq!(month_of_day(20_804), (2026, 12), "2026-12-17");
    }
}
