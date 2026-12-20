//! Text from outside (an AI agent's command, a process name, a client's
//! self-chosen name) made safe to show in a Touch ID prompt or a log.

/// Invisible characters that change how text *looks* without being seen:
/// bidirectional overrides and isolates (which can make `curl evil.sh`
/// display reversed), zero-width spaces and joiners, the soft hyphen, the
/// byte-order mark, and Unicode "tag" characters.
fn is_invisible_format(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}'
        | '\u{180B}'..='\u{180F}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}'
        | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFA0}'
        | '\u{FFF0}'..='\u{FFFB}'
        | '\u{E0000}'..='\u{E0FFF}')
}

/// Replace control characters with spaces, drop invisible formatting
/// characters, and cut to `max` characters (ending in `…`).
pub fn clean(s: &str, max: usize) -> String {
    let clean: String = s
        .chars()
        .filter(|&c| !is_invisible_format(c))
        // Line and paragraph separators break lines but aren't "control" characters.
        .map(|c| {
            if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                c
            }
        })
        .collect();
    if clean.chars().count() > max {
        let mut cut: String = clean.chars().take(max.saturating_sub(1)).collect();
        cut.push('…');
        cut
    } else {
        clean
    }
}

/// Text from outside, shown exactly: nothing is dropped or cut. Characters
/// that can't be seen, or change how the rest looks, are spelled out.
pub fn exact(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' => out.push('⏎'),
            '\u{2028}' | '\u{2029}' => out.push_str(&format!("<U+{:04X}>", c as u32)),
            c if c.is_control() || is_invisible_format(c) => {
                out.push_str(&format!("<U+{:04X}>", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// [`exact`], in shell quotes unless it's plainly one word, so where one
/// argument or value ends is never in doubt.
pub fn quoted(s: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-./:=@%+".contains(c);
    if !s.is_empty() && s.chars().all(plain) {
        s.to_owned()
    } else {
        format!("'{}'", exact(s).replace('\'', r"'\''"))
    }
}

/// A path, as prompts show it.
pub fn path(path: &std::path::Path) -> String {
    quoted(&path.to_string_lossy())
}

/// Secret names, as prompts show them: each once, all of them, with the
/// total first when there are more than a few.
pub fn secrets<'a>(names: impl IntoIterator<Item = &'a str>) -> String {
    const FEW: usize = 3;
    let names: std::collections::BTreeSet<&str> = names.into_iter().collect();
    let list = names.iter().copied().collect::<Vec<_>>().join(", ");
    if names.len() > FEW {
        format!("{} secrets: {list}", names.len())
    } else {
        list
    }
}

/// The most characters the Touch ID dialog is asked to show.
const DIALOG: usize = 500;

/// `reason` as the dialog shows it, if it's too long to show in full: the
/// start and the end, saying so. The caller prints all of it in the
/// terminal first.
pub fn cut_for_dialog(reason: &str) -> Option<String> {
    const NOTE: &str = " … [cut: the full request is in the terminal] … ";
    /// Enough of the end for the file and who is asking.
    const END: usize = 220;
    let chars: Vec<char> = reason.chars().collect();
    if chars.len() <= DIALOG {
        return None;
    }
    let start = DIALOG - END - NOTE.chars().count();
    let text = |part: &[char]| part.iter().collect::<String>();
    Some(format!(
        "{}{NOTE}{}",
        text(&chars[..start]),
        text(&chars[chars.len() - END..])
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_text_hides_nothing() {
        assert_eq!(exact("a\nb\x1b[31m\u{202E}c"), "a⏎b<U+001B>[31m<U+202E>c");
        assert_eq!(exact("a\u{2028}b café"), "a<U+2028>b café");
        assert_eq!(quoted("--flag=a/b:c"), "--flag=a/b:c");
        assert_eq!(quoted(""), "''");
        assert_eq!(quoted("a b"), "'a b'");
        assert_eq!(quoted("it's"), r"'it'\''s'");
        assert_eq!(quoted("a`b"), "'a`b'");
    }

    #[test]
    fn every_secret_is_listed_once() {
        assert_eq!(secrets(["b", "a", "b", "b", "b"]), "a, b");
        assert_eq!(secrets(["d", "c", "b", "a"]), "4 secrets: a, b, c, d");
    }

    #[test]
    fn a_cut_reason_says_so_and_keeps_both_ends() {
        assert_eq!(cut_for_dialog(&"é".repeat(DIALOG)), None);
        let long = format!("start {} end", "é".repeat(DIALOG));
        let cut = cut_for_dialog(&long).unwrap();
        assert_eq!(cut.chars().count(), DIALOG);
        assert!(cut.starts_with("start ") && cut.ends_with(" end"));
        assert!(cut.contains("the full request is in the terminal"));
    }

    #[test]
    fn line_separators_cant_fake_a_new_line() {
        assert_eq!(
            clean("a.csv\u{2028}requested by zsh\u{2029}", 80),
            "a.csv requested by zsh "
        );
    }

    #[test]
    fn strips_what_could_disguise_a_command() {
        assert_eq!(clean("a\nb\x1b[31m", 40), "a b [31m");
        assert_eq!(clean("abcdef", 4), "abc…");
        // "curl evil.sh" written backwards behind a right-to-left override.
        assert_eq!(
            clean("echo hi \u{202E}hs.live lruc", 40),
            "echo hi hs.live lruc"
        );
        assert_eq!(clean("g\u{200B}it\u{2066}hub\u{FEFF}", 40), "github");
        assert_eq!(clean("tag\u{E0041}\u{E0042}s", 40), "tags");
        // Ordinary text, including other scripts and emoji, is kept.
        assert_eq!(clean("café 東京 ✅", 40), "café 東京 ✅");
    }
}
