//! Card details from a photo's text: what the apps' card scanner fills in.
//!
//! The apps read a card's front with Apple's on-device text recognition and
//! pass the lines here, one picture at a time. This finds a card number that
//! passes [`payment::validate_card_number`], an expiry date, and a likely
//! cardholder name. It remembers nothing between calls and never sees the
//! picture itself; the apps decide when a number has been read the same way
//! often enough to trust. It never reads a security code, PIN, or ZIP.
//!
//! It only ever *fills a draft*: what it reads is checked by the person and
//! then by the core on save, like typed text. So whenever the text could
//! mean two things, it leaves the field blank. A missing name costs a few
//! keystrokes; a wrong one is easily saved without anyone noticing.
//!
//! Every copy it makes of the card's digits is wiped when dropped.

use serde::Serialize;
use zeroize::Zeroizing;

use crate::date::Date;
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
    let today = Date::today();
    let this_month = YearMonth {
        year: u32::try_from(today.year).unwrap_or(0),
        month: today.month,
    };
    card_from_text_on(lines, this_month)
}

/// A calendar month. Ordered by year, then month.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct YearMonth {
    year: u32,
    month: u32,
}

fn card_from_text_on<S: AsRef<str>>(lines: &[S], this_month: YearMonth) -> ScannedCard {
    let lines: Vec<&str> = lines.iter().map(AsRef::as_ref).collect();
    ScannedCard {
        number: find_number(&lines),
        expiry: find_expiry(&lines, this_month),
        cardholder: find_cardholder(&lines),
    }
}

// MARK: The number

/// The most digits a line can have and still be one row of a number printed
/// over several lines (vertical cards print 4 or 8 a row). A longer line is
/// a whole number on its own, or not part of one.
const MAX_ROW_DIGITS: usize = 8;

/// Card numbers are printed in groups ("4242 4242 4242 4242", Amex's
/// "3782 822463 10005"), on one line or, on some vertical cards, over a few
/// rows. A candidate is always every group of a run: a whole run on one
/// line, every row of a block of short digit-only lines, or a run that
/// wraps from the end of one line onto the start of the next. Never part of
/// one, so a misread digit fails the checksum instead of leaving a shorter
/// run of groups that happens to pass.
///
/// The number, if exactly one candidate passes the card checks. Two that
/// both pass (a 16-digit number, or that number and the digits on the line
/// below it) mean the text can't tell which, so it's left blank.
fn find_number(lines: &[&str]) -> Option<Zeroizing<String>> {
    let runs: Vec<Vec<Run>> = lines.iter().map(|line| digit_runs(line)).collect();
    let mut candidates: Vec<Zeroizing<String>> = Vec::new();
    let mut offer = |digits: &str| {
        if payment::validate_card_number(digits).is_ok()
            && !candidates.iter().any(|c| c.as_str() == digits)
        {
            candidates.push(Zeroizing::new(digits.to_owned()));
        }
    };

    // Each run on one line.
    for line_runs in &runs {
        for run in line_runs {
            offer(&run.digits);
        }
    }

    // A block of two to four short lines that are nothing but digits, read
    // together: a number printed in rows.
    let is_row = |line_runs: &[Run]| matches!(line_runs, [only] if only.is_whole_line() && only.digits.len() <= MAX_ROW_DIGITS);
    let mut start = 0;
    while start < runs.len() {
        let end = (start..runs.len())
            .take_while(|&i| is_row(&runs[i]))
            .last()
            .map_or(start, |last| last + 1);
        if (2..=4).contains(&(end - start)) {
            let rows = &runs[start..end];
            // Sized up front: a string that grows leaves its old, unwiped
            // buffer behind.
            let length = rows.iter().map(|row| row[0].digits.len()).sum();
            let mut joined = Zeroizing::new(String::with_capacity(length));
            for row in rows {
                joined.push_str(&row[0].digits);
            }
            offer(&joined);
        }
        start = end.max(start + 1);
    }

    // A run that wraps: the one ending a line, then the one starting the
    // next. When both are whole lines of digits, only a long line followed
    // by a short one can be a wrapped number; a short line followed by a
    // long one (an Amex's front code above its number) isn't.
    for pair in runs.windows(2) {
        let (Some(last), Some(next)) = (pair[0].last(), pair[1].first()) else {
            continue;
        };
        let both_whole = last.is_whole_line() && next.is_whole_line();
        if last.at_end && next.at_start && !(both_whole && last.digits.len() <= MAX_ROW_DIGITS) {
            let mut joined =
                Zeroizing::new(String::with_capacity(last.digits.len() + next.digits.len()));
            joined.push_str(&last.digits);
            joined.push_str(&next.digits);
            offer(&joined);
        }
    }

    match candidates.len() {
        1 => candidates.pop(),
        _ => None,
    }
}

/// Consecutive groups of digits in a line, with nothing else between them.
struct Run {
    digits: Zeroizing<String>,
    /// Whether the run starts the line, or ends it.
    at_start: bool,
    at_end: bool,
}

impl Run {
    fn is_whole_line(&self) -> bool {
        self.at_start && self.at_end
    }
}

/// The runs of digit groups in a line. Dashes count as spaces; any other
/// word ("VISA", "08/27") ends a run.
fn digit_runs(line: &str) -> Vec<Run> {
    // Every copy is sized up front, so none grows and leaves an unwiped
    // buffer behind: no run has more digits than the line has bytes.
    let mut spaced = Zeroizing::new(String::with_capacity(line.len()));
    for c in line.chars() {
        spaced.push(if c == '-' { ' ' } else { c });
    }
    let tokens: Vec<&str> = spaced.split_whitespace().collect();
    let mut runs = Vec::new();
    let mut current: Option<Run> = None;
    for (i, token) in tokens.iter().enumerate() {
        match digit_group(token) {
            Some(group) => {
                let run = current.get_or_insert_with(|| Run {
                    digits: Zeroizing::new(String::with_capacity(line.len())),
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
/// sometimes reads an embossed 0 as O or D, 1 as I, l, or |, 5 as S, or 8
/// as B; those are read as digits when at least half the token already is.
fn digit_group(token: &str) -> Option<Zeroizing<String>> {
    let length = token.chars().count();
    let digit_count = token.chars().filter(char::is_ascii_digit).count();
    if digit_count == 0 || digit_count * 2 < length || length > 19 {
        return None;
    }
    let mut out = Zeroizing::new(String::with_capacity(length));
    for c in token.chars() {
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

// MARK: The expiry

/// Words printed just before a card's expiry date, as in "VALID THRU",
/// "GOOD THRU", "EXP", "EXPIRES", "VALID UNTIL". Not "VALID FROM" or
/// "MEMBER SINCE".
const EXPIRY_LABELS: &[&str] = &[
    "THRU",
    "THROUGH",
    "EXP",
    "EXPIRES",
    "EXPIRY",
    "EXPIRATION",
    "UNTIL",
];

/// The expiry: a date right after an expiry label, or else the latest date
/// that hasn't passed, or else none. A labeled date wins even if it has
/// passed, since an expired card can still be saved.
fn find_expiry(lines: &[&str], this_month: YearMonth) -> Option<String> {
    let mut labeled: Option<YearMonth> = None;
    let mut latest: Option<YearMonth> = None;
    // Whether the word before is an expiry label, which may end the line
    // above.
    let mut after_label = false;
    for line in lines {
        for word in line.split_whitespace() {
            // A label may be stuck to its date: "EXP08/29", "THRU:08/29".
            let (prefix, rest) = word.split_at(
                word.find(|c: char| c.is_ascii_digit())
                    .unwrap_or(word.len()),
            );
            let prefix = letters(prefix);
            if let Some(date) = parse_date(rest, this_month.year) {
                let is_labeled = if prefix.is_empty() {
                    Some(after_label)
                } else if is_expiry_label(&prefix) {
                    Some(true)
                } else {
                    None // Some other word run into a date ("a8/27"): not a date.
                };
                match is_labeled {
                    Some(true) => labeled = labeled.max(Some(date)),
                    Some(false) if date >= this_month => latest = latest.max(Some(date)),
                    _ => {}
                }
                after_label = false;
                continue;
            }
            after_label = is_expiry_label(&letters(word));
        }
    }
    labeled
        .or(latest)
        .map(|date| payment::format_expiry(date.month, date.year))
}

fn is_expiry_label(word: &str) -> bool {
    EXPIRY_LABELS.contains(&word)
}

/// A word's letters alone, in upper case, to compare with a list of words
/// ("Exp." → "EXP", "THRU:" → "THRU"). Digits are left out, and since an O
/// in a card's digits may be a 0, it's wiped too.
fn letters(word: &str) -> Zeroizing<String> {
    // Upper case is at most three times as long ("ŉ" → "ʼN"); sized up
    // front so the string never grows and leaves an unwiped buffer behind.
    let mut out = Zeroizing::new(String::with_capacity(word.len() * 3));
    for c in word
        .chars()
        .filter(|c| c.is_alphabetic())
        .flat_map(char::to_uppercase)
    {
        out.push(c);
    }
    out
}

/// "08/27" or "08/2027", with any punctuation after it, as a plausible
/// expiry: a real month and a year no more than 20 years away.
fn parse_date(text: &str, this_year: u32) -> Option<YearMonth> {
    let text = text.trim_end_matches(|c: char| !c.is_alphanumeric());
    let (m, y) = text.split_once('/')?;
    let all_digits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    if !(all_digits(m) && all_digits(y) && m.len() <= 2) {
        return None;
    }
    let (month, year) = payment::checked_expiry(text, this_year).ok()?;
    (year >= 2000).then_some(YearMonth { year, month })
}

// MARK: The cardholder

/// Words on a card that aren't a person's name: networks, card tiers and
/// products, printed wording, kinds of business, and common issuers. A line
/// with any of them, or with an [`EXPIRY_LABELS`] word, isn't a name.
///
/// Words that are also people's names (Gold, Black, Miles, Chase, Wells,
/// Ally) aren't here: "JOHN WELLS" is a name. The words printed beside
/// them are ("WELLS FARGO", "GOLD CARD", "AIR MILES").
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
    "CASHBACK",
    "BACK",
    "POINTS",
    "TRAVEL",
    "AIR",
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
    "GOOD",
    "FROM",
    "MEMBER",
    "SINCE",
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
    "THANK",
    "YOU",
    "WELCOME",
    // Kinds of business.
    "INC",
    "LLC",
    "LTD",
    "LIMITED",
    "CO",
    "CORP",
    "CORPORATION",
    "COMPANY",
    "GROUP",
    "PLC",
    "GMBH",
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
    "CITI",
    "CITIBANK",
    "FARGO",
    "BARCLAYS",
    "BARCLAYCARD",
    "HSBC",
    "SANTANDER",
    "NAVY",
    "USAA",
    "PNC",
    "TRUIST",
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

/// The cardholder: the one line that reads as a name, 2–4 words of letters
/// and nothing else, none of them a [`NOT_NAMES`] or [`EXPIRY_LABELS`] word.
/// When more than one line does (a business card's company and its holder),
/// it can't tell which, so it's left blank.
fn find_cardholder(lines: &[&str]) -> Option<String> {
    let mut names = lines.iter().filter(|line| looks_like_name(line));
    let name = names.next()?;
    if names.next().is_some() {
        return None;
    }
    Some(name.split_whitespace().collect::<Vec<_>>().join(" "))
}

fn looks_like_name(line: &str) -> bool {
    let words: Vec<&str> = line.split_whitespace().collect();
    (2..=4).contains(&words.len())
        && words.iter().all(|word| {
            word.chars().all(char::is_alphabetic) && {
                let word = letters(word);
                !NOT_NAMES.contains(&word.as_str()) && !is_expiry_label(&word)
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const THIS_MONTH: YearMonth = YearMonth {
        year: 2026,
        month: 12,
    };

    fn scan(lines: &[&str]) -> ScannedCard {
        card_from_text_on(lines, THIS_MONTH)
    }

    fn number(card: &ScannedCard) -> Option<&str> {
        card.number.as_deref().map(String::as_str)
    }

    /// `body` with the Luhn check digit that makes it a valid number.
    fn with_check_digit(body: &str) -> String {
        (0..10)
            .map(|d| format!("{body}{d}"))
            .find(|n| payment::luhn(n))
            .unwrap()
    }

    /// `body` with a check digit that fails Luhn.
    fn with_wrong_check_digit(body: &str) -> String {
        let right = with_check_digit(body);
        let last = right.chars().last().unwrap().to_digit(10).unwrap();
        format!("{body}{}", (last + 1) % 10)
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
    fn never_joins_an_amex_front_code_onto_a_misread_number() {
        // A misread Amex number, and the front code above it, that together
        // pass the checksum as a 19-digit number.
        let code = (1000..10_000)
            .map(|n| n.to_string())
            .find(|code| payment::validate_card_number(&format!("{code}378282246310009")).is_ok())
            .unwrap();
        let card = scan(&[code.as_str(), "3782 822463 10009"]);
        assert_eq!(card.number, None);
    }

    #[test]
    fn reads_a_flat_number_printed_without_spaces() {
        let card = scan(&["5555555555554444", "Exp. 11/2031"]);
        assert_eq!(number(&card), Some("5555555555554444"));
        assert_eq!(card.expiry.as_deref(), Some("11/31"));
        assert_eq!(card.cardholder, None);
    }

    #[test]
    fn reads_long_numbers() {
        for length in [17, 18, 19] {
            let digits = with_check_digit(
                &"6011"
                    .chars()
                    .chain("1".repeat(length - 5).chars())
                    .collect::<String>(),
            );
            assert_eq!(digits.len(), length);
            let grouped: Vec<String> = digits
                .as_bytes()
                .chunks(4)
                .map(|g| String::from_utf8(g.to_vec()).unwrap())
                .collect();
            let card = scan(&[grouped.join(" ").as_str()]);
            assert_eq!(number(&card), Some(digits.as_str()), "{length} digits");
        }
    }

    #[test]
    fn reads_a_vertical_card_with_the_number_in_rows() {
        let card = scan(&["Ada Lovelace", "6011", "1111", "1111", "1117", "12/28"]);
        assert_eq!(number(&card), Some("6011111111111117"));
        assert_eq!(card.expiry.as_deref(), Some("12/28"));
        assert_eq!(card.cardholder.as_deref(), Some("Ada Lovelace"));

        let two = scan(&["4242 4242", "4242 4242"]);
        assert_eq!(number(&two), Some("4242424242424242"));
    }

    #[test]
    fn reads_every_row_of_a_number_or_none() {
        // The first three rows pass as a 12-digit number; all four don't.
        let body = with_check_digit("90031111222");
        assert!(payment::validate_card_number(&body).is_ok());
        let rows = [&body[..4], &body[4..8], &body[8..], "0001"];
        assert!(payment::validate_card_number(&rows.concat()).is_err());
        assert_eq!(scan(&rows).number, None);
    }

    #[test]
    fn reads_a_number_that_wraps_onto_the_next_line() {
        let card = scan(&["Card no. 4242 4242", "4242 4242 debit"]);
        assert_eq!(number(&card), Some("4242424242424242"));

        // A 19-digit number wrapping after 16 digits.
        let long = with_check_digit("601111111111111111");
        assert!(payment::validate_card_number(&long[..16]).is_err());
        let card = scan(&[&long[..16], &long[16..]]);
        assert_eq!(number(&card), Some(long.as_str()));
    }

    #[test]
    fn leaves_a_number_blank_when_it_could_be_two() {
        // A 16-digit number that passes alone, and as a 19-digit number with
        // the digits on the line below.
        let long = with_check_digit("424242424242424200");
        assert!(payment::validate_card_number(&long[..16]).is_ok());
        let card = scan(&["4242 4242 4242 4242", &long[16..]]);
        assert_eq!(card.number, None);
    }

    #[test]
    fn reads_digits_mistaken_for_letters() {
        let card = scan(&["4000 O566 S566 5SS6"]);
        assert_eq!(number(&card), Some("4000056655665556"));
        let card = scan(&["4242 4242 4242 4Z42"]);
        assert_eq!(card.number, None, "only look-alikes of digits");
        assert_eq!(scan(&["VISA SIGNATURE"]).number, None, "words stay words");
    }

    #[test]
    fn never_takes_part_of_a_misread_number() {
        // One digit misread: the whole run fails its checksum, and no
        // shorter run of its groups is offered instead.
        assert_eq!(scan(&["4242 4242 4242 4241"]).number, None);
        let prefix = with_check_digit("10000000000");
        let misread = with_wrong_check_digit(&format!("{prefix}424"));
        let grouped = format!(
            "{} {} {} {}",
            &misread[..4],
            &misread[4..8],
            &misread[8..12],
            &misread[12..]
        );
        assert_eq!(scan(&[grouped.as_str()]).number, None, "not {prefix} alone");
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

        // A label stuck to its date.
        for stuck in ["EXP08/29", "THRU:08/29", "Exp.08/29"] {
            let card = scan(&[stuck, "11/30"]);
            assert_eq!(card.expiry.as_deref(), Some("08/29"), "{stuck}");
        }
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
        for bad in [
            "13/27",
            "00/27",
            "08/99",
            "8/2",
            "1/2/27",
            "a8/27",
            "FROM08/29",
        ] {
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
            "THANK YOU",
            "ACME WIDGETS INC",
            "SAMUS",
            "SAMUS ARAN 2",
            "J. O'NEIL",
            "MARY-JANE WATSON",
            "THE QUICK BROWN FOX JUMPS",
            "AUTHORIZED SIGNATURE",
            "GOLD CARD",
            "CASH REWARDS",
            "AIR MILES",
            "CHASE SAPPHIRE",
            "ALLY BANK",
        ] {
            assert_eq!(scan(&[not_a_name]).cardholder, None, "{not_a_name}");
        }
        // Names that are also words on cards.
        for name in [
            "JOHN WELLS",
            "MARY BLACK",
            "MILES GOLD",
            "ALLY CHASE",
            "JOHNNY CASH",
        ] {
            assert_eq!(scan(&[name]).cardholder.as_deref(), Some(name), "{name}");
        }
        for name in ["SAMUS ARAN", "José Álvarez Ruiz"] {
            assert_eq!(scan(&[name]).cardholder.as_deref(), Some(name), "{name}");
        }
        assert_eq!(
            scan(&["  SAMUS   ARAN "]).cardholder.as_deref(),
            Some("SAMUS ARAN"),
            "spaces tidied"
        );
    }

    #[test]
    fn leaves_the_name_blank_when_two_lines_could_be_it() {
        let card = scan(&["ACME WIDGETS", "4242 4242 4242 4242", "SAMUS ARAN"]);
        assert_eq!(card.cardholder, None);
        assert_eq!(number(&card), Some("4242424242424242"));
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
}
