use crate::{origin::Copy, policy::{Mode, Policy}};
use base64::Engine as _;
use regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub category: String,
    pub label: String,
    /// Masked, so neither the dialog nor the audit log repeats the secret.
    pub sample: String,
    /// `rule`, `company`, `origin` or `ai`.
    pub source: &'static str,
    /// A marking covers the whole document, so cutting the words out does not make it safe.
    pub redactable: bool,
    pub mode: Mode,
    #[serde(skip)]
    pub start: usize,
    #[serde(skip)]
    pub end: usize,
}

struct Rule {
    category: &'static str,
    label: &'static str,
    regex: Regex,
    /// Capture group holding the sensitive value.
    group: usize,
    accept: fn(&str, &str, usize, usize) -> bool,
}

fn any(_: &str, _: &str, _: usize, _: usize) -> bool {
    true
}

fn digits(value: &str) -> Vec<u8> {
    value.bytes().filter(u8::is_ascii_digit).map(|b| b - b'0').collect()
}

/// The last `length` bytes before a value, in small letters.
fn before(text: &str, start: usize, length: usize) -> String {
    text[text.floor_char_boundary(start.saturating_sub(length))..start].to_lowercase()
}

/// Whole test numbers from the manuals of Stripe and the card brands. 4111... and 5555... are
/// missing on purpose: people try Cordon out with them.
const TEST_CARDS: [&str; 9] = ["4242424242424242", "4000000000000002", "4000056655665556", "5105105105105100", "378282246310005", "371449635398431", "6011111111111117", "30569309025904", "38520000023237"];

/// One in ten numbers passes the checksum, so a length or grouping no card has needs a word beside it.
fn luhn(value: &str, text: &str, start: usize, _: usize) -> bool {
    static CARD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"card|karte|visa|maestro|amex|rupay|कार्ड").unwrap());
    let d = digits(value);
    let usual_length = match d.first() {
        Some(2) => d.len() == 16,
        Some(3) => (14..=16).contains(&d.len()),
        Some(4) => matches!(d.len(), 16 | 19),
        _ => d.len() >= 16,
    };
    let groups: Vec<_> = value.split(|c: char| !c.is_ascii_digit()).filter(|group| !group.is_empty()).collect();
    let usual = usual_length && groups[..groups.len() - 1].iter().all(|group| group.len() >= 4);
    if TEST_CARDS.contains(&groups.concat().as_str()) || !(usual || CARD.is_match(&before(text, start, 40))) {
        return false;
    }
    if !(13..=19).contains(&d.len()) || !(2..=6).contains(&d[0]) || d.iter().all(|x| *x == d[0]) {
        return false;
    }
    // Cards starting with 2 only run from 2221 to 2720; the rest are years and dates.
    if d[0] == 2 && !(2221..=2720).contains(&d[..4].iter().fold(0u32, |n, &x| n * 10 + u32::from(x))) {
        return false;
    }
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &x)| {
            let x = u32::from(x);
            if i % 2 == 0 { x } else if x > 4 { x * 2 - 9 } else { x * 2 }
        })
        .sum();
    sum % 10 == 0
}

fn verhoeff(value: &str) -> bool {
    const D: [[u8; 10]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
        [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
        [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
        [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
        [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
        [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    ];
    const P: [[u8; 10]; 8] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
        [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
        [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
        [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
        [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
        [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
        [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
    ];
    digits(value)
        .iter()
        .rev()
        .enumerate()
        .fold(0u8, |c, (i, &x)| D[c as usize][P[i % 8][x as usize] as usize])
        == 0
}

/// One in ten bare 12-digit identifiers passes the checksum, so those need a word beside them.
fn aadhaar(value: &str, text: &str, start: usize, end: usize) -> bool {
    // Years and rows of a table have groups of four as well.
    static ROW: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:20\d\d[ -]){2}20\d\d$").unwrap());
    static NEXT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[ -]\d{4}\b").unwrap());
    static LAST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b\d{4}[ -]$").unwrap());
    let near = before(text, start, 30);
    let named = near.contains("aadha") || near.contains("uid") || text[end..].starts_with(" (aadha");
    let grouped = value.contains([' ', '-']) && !ROW.is_match(value) && !NEXT.is_match(&text[end..]) && !LAST.is_match(&near);
    verhoeff(value) && (named || grouped)
}

fn iban(value: &str, _: &str, _: usize, _: usize) -> bool {
    let compact: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    if !(15..=34).contains(&compact.len()) {
        return false;
    }
    let rotated = format!("{}{}", &compact[4..], &compact[..4]);
    rotated.chars().try_fold(0u32, |acc, c| {
        c.to_digit(36).map(|v| if v < 10 { (acc * 10 + v) % 97 } else { (acc * 100 + v) % 97 })
    }) == Some(1)
}

fn phone(value: &str, text: &str, start: usize, end: usize) -> bool {
    let n = digits(value).len();
    // A number glued to dots, slashes or dashes is a version, path, date or identifier.
    let glued = |c: Option<char>| c.is_some_and(|c| matches!(c, '-' | '_' | '/' | '.' | '=' | '#'));
    let after = text[end..].chars().next();
    let ends_sentence = after == Some('.') && !text[end + 1..].starts_with(|c: char| c.is_ascii_digit());
    // 555-01xx is kept free for films, and an order number is only its label away from a phone number.
    static FILM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"555[ .-]01\d\d$").unwrap());
    static ORDER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:order|tracking|part|article|item|invoice|ticket|serial|batch) ?(?:no\.?|number|nr\.?|id|#):? ?$").unwrap());
    let numbered = value.len() == 10 && ORDER.is_match(&before(text, start, 30));
    !numbered && !FILM.is_match(value) && (10..=15).contains(&n) && !glued(text[..start].chars().next_back()) && (!glued(after) || ends_sentence)
}

fn secret_value(value: &str, _: &str, _: usize, _: usize) -> bool {
    // What a message says about a password, a stand-in from a manual, or a variable named after it.
    static NONE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^(?:(?:required|incorrect|invalid|wrong|expired|missing|changed|updated|correct)\W*|your[_-][\w-]+|[&*@](?:string|[\w.]*(?:password|passwd|pwd|secret|token|key))\W*)$").unwrap()
    });
    let has = |f: fn(&char) -> bool| value.chars().any(|c| f(&c));
    !PLACEHOLDER.is_match(value)
        && !NONE.is_match(value)
        && !value.contains(['(', '$', '<', '{', '`'])
        && !value.contains("process.env")
        && !value.contains("environ")
        && !value.contains("***")
        && has(|c| c.is_ascii_digit() || matches!(c, '!' | '@' | '#' | '%' | '^' | '&' | '*'))
        && has(char::is_ascii_alphabetic)
}

fn access_key(value: &str, _: &str, _: usize, _: usize) -> bool {
    // `sk-` also opens names of CSS classes, which hold no digit.
    !value.to_ascii_lowercase().contains("xxxxx") && (!value.starts_with("sk-") || value.bytes().any(|b| b.is_ascii_digit()))
}

/// Code and manuals name the first line of a key without the key.
fn private_key(value: &str, _: &str, _: usize, _: usize) -> bool {
    static NAMED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"^-----[A-Z ]+-----(?:["'`)]|\s*(?:\.\.\.|…|<))"#).unwrap());
    static BODY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/]{40}").unwrap());
    !NAMED.is_match(value) || BODY.is_match(value)
}

/// The login every manual and compose file prints, on a server that every reader has.
fn real_login(value: &str, text: &str, _: usize, end: usize) -> bool {
    static MANUAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^(?:password|passwd|pass|pwd|secret|guest|postgres|root|admin|changeme)$").unwrap());
    static ANYWHERE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^@(?:localhost|127\.0\.0\.1|host|db|database|postgres|mysql|redis|rabbitmq|mongo|(?:[\w-]+\.)*example\.(?:com|org|net))(?:[^\w.-]|$)").unwrap());
    !value.contains(['$', '<', '{', '*']) && !PLACEHOLDER.is_match(value) && !(MANUAL.is_match(value) && ANYWHERE.is_match(&text[end..]))
}

fn private_ip(value: &str, text: &str, start: usize, end: usize) -> bool {
    // The private ranges themselves, what home routers and Docker come with, and `Version=10.0.0.0`.
    let everywhere = matches!(value, "192.168.0.1" | "192.168.1.1" | "172.17.0.1")
        || [("10.0.0.0", "/8"), ("172.16.0.0", "/12"), ("192.168.0.0", "/16")].iter().any(|(ip, size)| value == *ip && text[end..].starts_with(size));
    !everywhere && !before(text, start, 9).trim_end_matches([' ', '=', ':']).ends_with("version") && value.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_private())
}

fn internal_host(value: &str, _: &str, _: usize, _: usize) -> bool {
    // Docker's and Google's own names, Java packages and fields in code.
    static CODE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^(?:https?://)?(?:(?:host|gateway|kubernetes)\.docker\.internal|metadata\.google\.internal)\b|^(?:com|org|java|javax|jdk|sun|kotlin|android|androidx|self|this|window)\.[\w.]*internal$").unwrap()
    });
    !CODE.is_match(value)
}

fn unc_path(value: &str, text: &str, start: usize, _: usize) -> bool {
    let lower = value.to_ascii_lowercase();
    !lower.starts_with(r"\\wsl")
        && !lower.starts_with(r"\\server\share")
        && !lower.starts_with(r"\\localhost")
        && text[..start].chars().next_back().is_none_or(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '`'))
}

/// The author's line of a published open source file: `Copyright 2021 Name <mail>` right above such a
/// licence, so that naming a licence somewhere else in a text excuses nothing.
fn licence_header(text: &str, start: usize, end: usize) -> bool {
    static AUTHOR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(?:^|\n)\W*(?:copyright|spdx-filecopyrighttext:|©)\W*(?:c\W+)?\d{4}[\d, -]*[^\d<>@\n]+<$").unwrap());
    static OPEN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"^>[^\n]*\n(?i:\W*(?:copyright|spdx-filecopyrighttext|©)[^\n]*\n|\W*\n)*[^\n]*?",
            r"(?:\bMIT License\b|Apache License|This program is free software|GNU (?:Lesser |Affero )?General Public License|Mozilla Public License|Permission is hereby granted, free of charge|Redistribution and use in source and binary|SPDX-License-Identifier: ?(?:MIT|Apache|0?BSD|ISC|[AL]?GPL|MPL))",
        )).unwrap()
    });
    let (from, to) = (text.floor_char_boundary(start.saturating_sub(120)), text.floor_char_boundary(end + 600));
    AUTHOR.is_match(&text[from..start]) && OPEN.is_match(&text[end..to])
}

fn person_email(value: &str, text: &str, start: usize, end: usize) -> bool {
    let lower = value.to_ascii_lowercase();
    let (local, domain) = lower.split_once('@').unwrap_or(("", ""));
    // Addresses of a desk, not of a person.
    const DESKS: [&str; 24] = ["noreply", "no-reply", "git", "info", "contact", "hello", "press", "media", "news", "newsletter", "events", "jobs", "careers", "hr", "sales", "support", "help", "office", "security", "privacy", "legal", "admin", "webmaster", "postmaster"];
    !DESKS.contains(&local)
        && !domain.starts_with("example.")
        && ![".example.com", ".example.org", ".example.net"].iter().any(|example| domain.ends_with(example))
        && !domain.starts_with("users.noreply.")
        && !matches!(domain, "test.com" | "localhost.localdomain")
        // `icon@2x.png` and `package@1.2.3.tgz` are file names, `user@1000.service` is a program.
        && !["png", "jpg", "jpeg", "svg", "webp", "gif", "ico", "avif", "css", "tgz", "js", "ts", "service"]
            .contains(&domain.rsplit('.').next().unwrap_or(""))
        && !licence_header(text, start, end)
}

/// The same for `name (at) acme (dot) com` and `name%40acme.com`.
fn disguised_email(value: &str, text: &str, start: usize, end: usize) -> bool {
    static AT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)%40| ?[\[(] ?at ?[\])] ?").unwrap());
    static DOT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i) ?[\[(] ?dot ?[\])] ?").unwrap());
    person_email(&DOT.replace_all(&AT.replace(value, "@"), "."), text, start, end)
}

/// A label on this text, not a text about labels: a guide or a schema names several grades beside
/// each other, and an old paper says that it was released.
fn marking(value: &str, text: &str, start: usize, end: usize) -> bool {
    static GRADES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^\W{0,3}(?:Public|Internal)\b|\b(?:PUBLIC|INTERNAL|CONFIDENTIAL|RESTRICTED|PROPRIETARY|(?:TOP )?SECRET|TLP: ?[A-Z]+(?:\+STRICT)?|(?:Highly )?Confidential|Restricted)\b").unwrap());
    static RELEASED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(?:declassified|downgraded to unclassified|released to the public|(?:cleared|approved) for public release)\b").unwrap());
    // Only this one word is excused, never a label elsewhere in the text.
    static ASKED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?:\bthe (?:word|term|phrase)|\bwhat(?: is|'s| does)|\bwas bedeutet|\bdifference between(?: \S+ and)?) ?["'“„«‘`]?$"#).unwrap()
    });
    // `Class CONFIDENTIAL` is a label, a class for internal use only is a remark in code.
    static CODE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:function|method|class|constant|variable|hook|property|parameter|struct|macro)(?: is| are)? $").unwrap());
    let remark = value.starts_with("for ") && CODE.is_match(&before(text, start, 60));
    let around = &text[text.floor_char_boundary(start.saturating_sub(240))..text.floor_char_boundary(end + 240)];
    let named: std::collections::BTreeSet<_> = GRADES.find_iter(around).map(|grade| grade.as_str().trim_start_matches(|c: char| !c.is_alphanumeric()).to_uppercase()).collect();
    let explained = text[end..].trim_start_matches(['*', '"', '\'', '”', '’', '`']).starts_with(" means") || ASKED.is_match(&before(text, start, 60));
    named.len() < 3 && !explained && !remark && !RELEASED.is_match(&text[..text.floor_char_boundary(1500)])
}

/// A sum of money with a word of business beside it.
fn own_figure(value: &str, text: &str, start: usize, end: usize) -> bool {
    static COUNTED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^[ -](?:parameters?|params|tokens?|rows|records|samples|examples|images|pairs|packets?|people|inhabitants|users|downloads|requests|lines|words|pages|steps|years|times|km|miles)\b").unwrap()
    });
    // `$1` in SQL and awk.
    static VARIABLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(?:[=(,<>{|+]|\b(?:print|limit|offset|like|between|and)) ?$").unwrap());
    static FIRST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(?:[=(,<>{|+]|\b(?:print|limit|offset|like|between|and)) ?\$1(?:$|\s*[;)}|]|\s*\n|,\s| (?:and|or|limit|order|group|returning)\b)").unwrap());
    let variable = || value.len() < 4 && value.starts_with('$') && VARIABLE.is_match(&before(text, start, 10)) && FIRST.is_match(text);
    let counted = value.starts_with(|c: char| c.is_ascii_digit()) && COUNTED.is_match(&text[end..]);
    if counted || digits(value).iter().all(|d| *d == 0) {
        return false;
    }
    // Starts earlier than it accepts, so that the first words of a phrase are seen.
    let from = text.floor_char_boundary(start.saturating_sub(140));
    let business = FINANCE_WORD.captures_iter(&text[from..text.ceil_char_boundary(end + 60)]).filter_map(|c| c.get(1)).any(|word| {
        let at = from + word.start();
        // In a job advert the money for courses comes last in a list, after the pay.
        let perk = at >= end && word.as_str().eq_ignore_ascii_case("budget") && text[end..at].matches(", ").count() > 1;
        at + 80 >= start && !perk
    });
    business && !variable()
}

/// The first group is empty for a phrase that only sounds like business: what a tender asks of
/// bidders, or a loss that is not money.
static FINANCE_WORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?im)\bminimum (?:average )?(?:annual|yearly) (?:financial )?turnover\b|^\W*(?:\w{1,3}[.)] ?)?average (?:annual|yearly) (?:financial )?turnover\b",
        r"|\b(?:should|must|shall) (?:have|show|prove)[\w ]{0,30} turnover of (?:at least|not less than|minimum)\b",
        r"|\bunion budget\b|\b(?:training|validation|test|contrastive|entropy) loss(?:es)?\b|\bloss (?:function|curve)s?\b",
        r"|\b(revenue|turnover|ebitda|profits?|loss(?:es)?|net income|sales figures?|salar(?:y|ies)|ctc|payroll|payslip|bonus|compensation|invoices?|budget|valuation|margins?|bank balance|account balance|cash ?flow|funding|acquisition|merger|contract value|deal|debt|loan|forecast|arr|mrr|payable|receivable|quarter|q[1-4]|fy ?\d{2,4})\b",
    )).unwrap()
});

/// The form `redact` writes. A redacted text must scan clean.
static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[[A-Z_]+_[0-9A-F]{4}\]").unwrap());

static DATE_OR_RANGE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:(?:19|20)\d\d-[01]\d-[0-3]\d|\d{4} - \d{4})$").unwrap());

/// Beginnings the UK never gives out, and `PN 123456A` for a part number.
static NO_NINO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:BG|GB|KN|NK|NT|TN|ZZ|[PS]N \d{6})").unwrap());

/// `10-year`, or German `ein 3D-gedrucktes`, where `ein` is no tax number.
static COMPOUND: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d{1,4}[A-Z]?-[a-z-]+$").unwrap());

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let rule = |category, label, regex: &str, group, accept| Rule {
        category,
        label,
        // With a boundary that follows Unicode, one "é" in a text makes the search thirty times slower.
        regex: Regex::new(&regex.replace(r"\b", r"(?-u:\b)")).unwrap(),
        group,
        accept,
    };
    vec![
        rule("credential", "Private key", r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\z)", 0, private_key),
        rule("credential", "Access key", r"\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[abeoprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|[sr]k_live_[0-9A-Za-z]{16,}|SG\.[\w-]{16,}\.[\w-]{16,}|npm_[A-Za-z0-9]{36}|hf_[A-Za-z0-9]{30,})", 0, access_key),
        rule("credential", "Signed token", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", 0, any),
        rule("credential", "Login in a connection string", r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:([^\s:/@]{3,})@[^\s/]+", 1, real_login),
        rule("credential", "Password or key", r#"(?i)(?:password|passwd|passcode|pwd|secret|api[_ -]?key|access[_ -]?key|access[_ -]?token|auth[_ -]?token|client[_ -]?secret)["']?\s*(?::|=|\bis\b)+\s*["']?([^\s"',;]{6,})"#, 1, secret_value),
        rule("payment_card", "Card number", r"\b\d(?:[ -]?\d){12,18}\b", 0, luhn),
        rule("payment_card", "Card number", r"\b\d{4}(?:(?:[ ._-]|\r?\n){1,2}\d{4}){3}\b", 0, |v, t, a, b| v.lines().count() < 3 && luhn(v, t, a, b)),
        rule("bank_account", "IBAN", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b", 0, iban),
        rule("bank_account", "IFSC code", r"\b[A-Z]{4}0[A-Z0-9]{6}\b", 0, |v, t, a, _| v[5..].bytes().any(|b| b.is_ascii_digit()) && (!matches!(v.as_bytes()[3], b'U' | b'J' | b'Z') || before(t, a, 20).contains("ifsc"))),
        rule("bank_account", "Bank account number", r"(?i)\b(?:account|a/c|acct|routing|sort code|swift|bic)\s*(?:number|no\.?|num|#)?\s*(?::|=|-|\bis\b)?\s*(\d[\d -]{6,20}\d)\b", 1, |v, _, _, _| !DATE_OR_RANGE.is_match(v)),
        rule("bank_account", "UPI address", r"(?i)\b[a-z0-9._-]{3,}@(?:ok(?:hdfcbank|icici|sbi|axis)|ybl|ibl|axl|apl|upi|paytm|ptsbi|pthdfc|ptaxis|ptyes)\b", 0, any),
        rule("government_id", "UK National Insurance number", r"\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b", 0, |v, _, _, _| !NO_NINO.is_match(v)),
        rule("government_id", "US Social Security number", r"\b(\d{3})-(\d{2})-(\d{4})\b", 0, |v, _, _, _| !v.starts_with("000") && !v.starts_with("666") && !v.starts_with('9') && !v[4..].starts_with("00") && !v.ends_with("0000")),
        rule("government_id", "Aadhaar number", r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b", 0, aadhaar),
        rule("government_id", "GSTIN", r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b", 0, any),
        rule("government_id", "PAN", r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b", 0, any),
        rule("government_id", "Passport or licence number", r"(?i)\b(?:passport|driving licen[cs]e|driver'?s licen[cs]e|national id|tax id|ein|tin)\s*(?:number|no\.?|#)?\s*(?::|=|\bis\b)?\s*([A-Z]{0,3}\d[A-Z0-9-]{5,14})\b", 1, |v, _, _, _| !COMPOUND.is_match(v)),
        rule("email", "Email address", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b", 0, person_email),
        rule("email", "Email address", r"(?i)\b[a-z0-9._+-]+(?:%40| ?[\[(] ?at ?[\])] ?)[a-z0-9-]+(?:(?:\.| ?[\[(] ?dot ?[\])] ?)[a-z0-9-]+)+", 0, disguised_email),
        rule("phone", "Phone number", r"\+\d{1,3}[ .-]?(?:\(\d{1,4}\)[ .-]?)?\d{2,5}(?:[ .-]?\d{2,5}){1,3}\b", 0, phone),
        rule("phone", "Phone number", r"(?:\([02-9]\d{2}\) ?|\b[02-9]\d{2}[ .-])\d{3}[ .-]\d{4}\b", 0, phone),
        rule("phone", "Phone number", r"\b0?[6-9]\d{4}[ -]?\d{5}\b", 0, phone),
        rule("internal_system", "Private network address", r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", 0, private_ip),
        rule("internal_system", "Internal host", r"(?i)\bhttps?://[a-z0-9.-]+\.(?:internal|corp|intranet|lan|local|intra)\b(?::\d+)?(?:/[^\s\x22'<>)]*)?", 0, internal_host),
        rule("internal_system", "Internal host", r"(?i)\b(?:[a-z0-9-]+\.){2,}(?:internal|corp|intranet|lan|intra)\b", 0, internal_host),
        rule("internal_system", "Network share", r"\\\\[A-Za-z0-9._-]{2,}\\[A-Za-z0-9$._-]{2,}(?:\\[^\s\x22'<>|]*)?", 0, unc_path),
        rule("financial", "Financial figure", r"(?i)(?:(?:[₹$€£¥]|\b(?:rs\.?|inr|usd|eur|gbp)) ?\d[\d,]*(?:\.\d+)?(?: ?(?:k|m|mn|bn|b|cr|crores?|lakhs?|lacs?|million|billion|thousand))?\b|\b\d[\d,]*(?:\.\d+)? ?(?:crores?|lakhs?|million|billion|usd|inr|eur|gbp|dollars|rupees|euros)\b)", 0, own_figure),
        rule("confidential_marking", "Marked confidential", r"\bCONFIDENTIAL\b|(?i:\b(?:strictly|highly|company|private (?:and|&)|proprietary (?:and|&)) confidential\b|\b(?:for )?internal use only\b|\bnot for (?:external |public )?(?:distribution|circulation|release)\b|\bclassification: ?(?:confidential|restricted|internal|secret)\b|\btrade secret of\b)", 0, marking),
        // Grades and legends of governments, defence, lawyers and companies, wherever they stand.
        rule("confidential_marking", "Marked confidential", r"(?i)\bCUI//[A-Z]|\bcontrolled unclassified information\b|\bdistribution statement [b-f]\b|\bsubject to (?:the )?(?:ITAR\b|EAR\b|international traffic in arms|export administration)|\bSCOMET[ -]controlled\b|\bITAR[ -](?:controlled|restricted)\b|\b(?:NATO|EU|UE) (?:restricted|confidential|secret)\b|\bcosmic top secret\b|\brestreint UE\b|\bdiffusion restreinte\b|\bnur für den dienstgebrauch\b|\bofficial[ -]sensitive\b|\bfor official use only\b|\bTLP: ?(?:RED|AMBER)\b|\battorney[ -]client privileged?\b|\battorney work product\b|\blegally privileged\b|\b(?:commercial|staff)[ -]in[ -]confidence\b|\bLicenseRef-[\w-]*Proprietary\b|\bcontains trade secrets?\b|(?:\b|_)(?:strictly|private)[ _-](?:private|confidential)(?:\b|_)|\b(?:board|insiders?|team|management|committee)[ -](?:list )?(?:eyes )?only\b|\b[A-Z]{2,} eyes only\b", 0, marking),
        // Words that are a label only when they open a short line of their own.
        rule("confidential_marking", "Marked confidential", r"(?m)^[^\w\n]{0,12}(?:MSIP_Label_[\w-]+_Name[:=] ?|(?i:sensitivity|classification|class|data class|label|marking|subject|sheet|keywords)[:=] ?\W{0,3})?(?:[A-Z][\w&.-]{1,15} ){0,3}?((?:TOP |COMPANY |STRICTLY |HIGHLY )?(?:SECRET|RESTRICTED|PROPRIETARY|PRIVILEGED|SENSITIVE|EMBARGOED|VERTRAULICH|GEHEIM|CONFIDENTIEL|CONFIDENCIAL|RISERVATO|CUI|FOUO)|(?:Company |Strictly |Highly )?(?:Confidential|Restricted|Proprietary|Vertraulich|Confidentiel|Confidencial|Riservato)|(?:अति )?(?:गोपनीय|गुप्त)|प्रतिबंधित|NEED TO KNOW|DO NOT (?:COPY|DISTRIBUTE|FORWARD))(?:\W{0,6}$|\W{0,2} ?[-–—/|(,:.] ?[^=\n]{0,90}$)", 1, marking),
    ]
});

/// Long lines of the same width are one value, as mail programs and `certutil` wrap it.
static ENCODED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:[A-Za-z0-9+/_-]{60,}\r?\n)*[A-Za-z0-9+/_-]{24,}={0,2}").unwrap());

/// How PDF, Office and zip files start, in base64 and in hex.
const DOCUMENTS: [(&str, &str); 3] = [("JVBERi", "25504446"), ("UEsDB", "504b0304"), ("0M8R4KGx", "d0cf11e0")];

/// Plain ASCII for characters that only look like it, so invisible or look-alike letters cannot
/// hide a value. None drops the character.
fn plain(c: char) -> Option<char> {
    const LOOKALIKES: [(&str, &str); 2] = [
        ("аеорсхуіјѕһԁАВЕЗІЈКМНОРСТУХЅ", "aeopcxyijshdABE3IJKMHOPCTYXS"),
        ("αορνικΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "aopvikABEZHIKMNOPTYX"),
    ];
    const ZEROS: [u32; 7] = [0x660, 0x6f0, 0x966, 0x9e6, 0xa66, 0xae6, 0xbe6];
    let n = c as u32;
    match n {
        0..=0x7f => Some(c),
        0xad | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x2064 | 0xfeff => None,
        0xa0 | 0x2000..=0x200a | 0x202f | 0x3000 => Some(' '),
        0x2010..=0x2015 => Some('-'),
        0xff01..=0xff5e => char::from_u32(n - 0xfee0),
        _ => Some(
            ZEROS
                .iter()
                .find(|&&zero| (zero..zero + 10).contains(&n))
                .and_then(|zero| char::from_digit(n - zero, 10))
                .or_else(|| {
                    LOOKALIKES.iter().find_map(|(from, to)| to.chars().nth(from.chars().position(|x| x == c)?))
                })
                .unwrap_or(c),
        ),
    }
}

/// The plain form of the text and, for each of its bytes, where that byte came from. None when
/// there is nothing to change. Four bytes a place, since no text here comes near 4 GB.
fn fold(text: &str) -> Option<(String, Vec<u32>)> {
    if text.is_ascii() || text.chars().all(|c| plain(c) == Some(c)) {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut from = Vec::with_capacity(text.len() + 1);
    for (at, c) in text.char_indices() {
        if let Some(c) = plain(c) {
            out.push(c);
            from.resize(out.len(), at as u32);
        }
    }
    from.push(text.len() as u32);
    Some((out, from))
}

/// Whether a company term stands on its own here, counting `ProjectFalcon2` and `project_falcon_v2`.
fn own_word(text: &str, start: usize, end: usize) -> bool {
    let (term, before) = (&text[start..end], text[..start].chars().next_back());
    let (first, last) = (term.chars().next(), term.chars().next_back());
    let lower = |c: Option<char>| c.is_some_and(char::is_lowercase);
    let upper = |c: Option<char>| c.is_some_and(char::is_uppercase);
    let word = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
    let after = text[end..].chars().next();
    (!word(first) || !word(before) || (lower(before) && upper(first)))
        && (!word(last) || !word(after) || (lower(last) && !lower(after)))
}

/// Policy rules compiled once per policy change.
pub struct Detector {
    policy: Policy,
    /// The terms first, then the patterns.
    company: Vec<(String, Regex)>,
    terms: usize,
    placeholder_salt: [u8; 32],
}

#[derive(Clone, Copy, PartialEq)]
pub enum Scope {
    /// Everything the policy covers.
    Full,
    /// Text the model or the CLI wrote. Prose there says "internal use only" or "$5 budget" freely.
    Hard,
}

impl Detector {
    pub fn new(policy: Policy, placeholder_salt: [u8; 32]) -> Result<Self, String> {
        policy.validate()?;
        let mut company = Vec::new();
        for term in policy.terms.iter().map(|t| t.trim()).filter(|t| !t.is_empty()) {
            // Long terms are also found spelled out, as in `F a l c o n`.
            let long = term.chars().filter(|c| c.is_alphanumeric()).count() >= 8;
            let words = term.split_whitespace().map(|word| {
                let letters = word.chars().map(|c| regex::escape(&c.to_string()));
                letters.collect::<Vec<_>>().join(if long { r"[\s._-]?" } else { "" })
            });
            let source = format!("(?i){}", words.collect::<Vec<_>>().join(r"[\s._-]*"));
            company.push(("Company term".to_owned(), Regex::new(&source).map_err(|e| e.to_string())?));
        }
        let terms = company.len();
        for pattern in &policy.patterns {
            company.push((pattern.name.clone(), Regex::new(&pattern.regex).map_err(|e| e.to_string())?));
        }
        Ok(Self { policy, company, terms, placeholder_salt })
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn is_allowed(&self, value: &str) -> bool {
        let value = value.trim();
        self.policy.allowed.iter().map(|a| a.trim()).filter(|a| !a.is_empty()).any(|allowed| {
            allowed.eq_ignore_ascii_case(value)
                || (allowed.starts_with('@')
                    && value.to_ascii_lowercase().ends_with(&allowed.to_ascii_lowercase()))
        })
    }

    pub fn scan(&self, text: &str, scope: Scope) -> Vec<Finding> {
        let mut found = self.scan_plain(text, scope);
        if let Some((folded, from)) = fold(text) {
            for mut finding in self.scan_plain(&folded, scope) {
                (finding.start, finding.end) = (from[finding.start] as usize, from[finding.end] as usize);
                finding.sample = mask(&text[finding.start..finding.end]);
                found.push(finding);
            }
        }
        // shortcut: one layer of base64 or hex, add other encodings if people are seen using them
        for m in ENCODED.find_iter(text) {
            let hex = m.len().is_multiple_of(2) && m.as_str().bytes().all(|b| b.is_ascii_hexdigit());
            let token: String = m.as_str().trim_end_matches('=').split_whitespace().collect::<String>().replace('-', "+").replace('_', "/");
            if DOCUMENTS.iter().any(|(base64, bytes)| token.starts_with(base64) || (hex && token.to_ascii_lowercase().starts_with(bytes))) && token.len() > 200 {
                if self.policy.enabled("unreadable") {
                    found.push(self.finding("unreadable", "File pasted as code", "rule", text, m.start(), m.end()));
                }
                continue;
            }
            let bytes = if hex {
                (0..token.len()).step_by(2).map(|at| u8::from_str_radix(&token[at..at + 2], 16).unwrap_or(0)).collect()
            } else {
                let Ok(bytes) = base64::engine::general_purpose::STANDARD_NO_PAD.decode(token) else { continue };
                bytes
            };
            let Ok(decoded) = String::from_utf8(bytes) else { continue };
            if let Some(hidden) = self.scan_plain(&decoded, scope).into_iter().next() {
                found.push(Finding { start: m.start(), end: m.end(), ..hidden });
            }
        }
        merge(found)
    }

    fn scan_plain(&self, text: &str, scope: Scope) -> Vec<Finding> {
        let mut found = Vec::new();
        for (index, (label, regex)) in self.company.iter().enumerate().filter(|_| self.policy.enabled("company_term")) {
            let term = index < self.terms;
            for m in regex.find_iter(text).filter(|m| !m.is_empty()) {
                if term && !own_word(text, m.start(), m.end()) {
                    continue;
                }
                found.push(self.finding("company_term", label, "company", text, m.start(), m.end()));
            }
        }
        for rule in RULES.iter().filter(|rule| self.policy.enabled(rule.category)) {
            if scope == Scope::Hard
                && matches!(rule.category, "confidential_marking" | "financial" | "internal_system" | "phone")
            {
                continue;
            }
            for captures in rule.regex.captures_iter(text) {
                let Some(m) = captures.get(rule.group) else { continue };
                if (rule.accept)(m.as_str(), text, m.start(), m.end()) && !self.is_allowed(m.as_str()) {
                    found.push(self.finding(rule.category, rule.label, "rule", text, m.start(), m.end()));
                }
            }
        }
        found
    }

    /// What the fingerprints recognised, kept apart from other findings where it covers a whole file.
    pub fn with_copies(&self, text: &str, mut found: Vec<Finding>, copies: Vec<Copy>) -> Vec<Finding> {
        let (files, records): (Vec<_>, Vec<_>) = copies.into_iter().partition(|copy| copy.about.is_some());
        if !records.is_empty() {
            let records = records.iter().filter(|copy| !self.is_allowed(&text[copy.start..copy.end]));
            found.extend(records.map(|copy| self.finding("protected_data", &copy.label, "origin", text, copy.start, copy.end)));
            found = merge(found);
        }
        found.extend(files.into_iter().map(|copy| Finding {
            sample: copy.about.unwrap_or_default(),
            redactable: false,
            ..self.finding("protected_data", &copy.label, "origin", text, copy.start, copy.end)
        }));
        found
    }

    fn finding(&self, category: &str, label: &str, source: &'static str, text: &str, start: usize, end: usize) -> Finding {
        Finding {
            category: category.into(),
            label: label.into(),
            sample: mask(&text[start..end]),
            source,
            redactable: category != "confidential_marking",
            mode: self.policy.mode(category),
            start,
            end,
        }
    }

    /// Something the model saw that has no place in the text. None when it says nothing private.
    pub fn seen(&self, category: &str, label: &str, quote: &str) -> Option<Finding> {
        let quote = quote.trim();
        let remaining = PLACEHOLDER.replace_all(quote, "");
        if remaining.chars().filter(|c| c.is_alphanumeric()).count() < 3 || self.is_allowed(quote) {
            return None;
        }
        Some(Finding { start: 0, end: 0, redactable: false, ..self.finding(category, label, "ai", quote, 0, quote.len()) })
    }

    /// Locates what the model quoted. A quote that is not in the text verbatim is matched by words.
    pub fn locate_quote(&self, text: &str, category: &str, label: &str, quote: &str) -> Vec<Finding> {
        let quote = quote.trim();
        let Some(seen) = self.seen(category, label, quote) else { return Vec::new() };
        let words = quote.split_whitespace().map(regex::escape).collect::<Vec<_>>().join(r"\s+");
        let Ok(regex) = Regex::new(&format!("(?i){words}")) else { return Vec::new() };
        let found: Vec<_> = regex.find_iter(text).map(|m| self.finding(category, label, "ai", text, m.start(), m.end())).collect();
        // Models shorten and reword quotes. Not finding the place is no reason to let it go.
        if found.is_empty() { vec![seen] } else { found }
    }

    /// The same value always gets the same placeholder, so the model can still tell people and
    /// accounts apart and the provider's prompt cache keeps working.
    pub fn redact(&self, text: &str, findings: &[Finding]) -> String {
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        for finding in findings {
            let value = &text[finding.start..finding.end];
            let hash = Sha256::new().chain_update(self.placeholder_salt).chain_update(value.as_bytes()).finalize();
            out.push_str(&text[at..finding.start]);
            out.push_str(&format!("[{}_{:02X}{:02X}]", finding.category.to_uppercase(), hash[0], hash[1]));
            at = finding.end;
        }
        out.push_str(&text[at..]);
        out
    }
}

/// Orders findings and folds overlapping ones together, keeping the widest range.
pub fn merge(mut found: Vec<Finding>) -> Vec<Finding> {
    found.sort_by_key(|f| (f.start, std::cmp::Reverse(f.end)));
    let mut out: Vec<Finding> = Vec::new();
    for finding in found {
        match out.last_mut() {
            Some(last) if finding.start < last.end => {
                last.end = last.end.max(finding.end);
                last.redactable &= finding.redactable;
                last.mode = last.mode.max(finding.mode);
            }
            _ => out.push(finding),
        }
    }
    out
}

fn mask(value: &str) -> String {
    let chars: Vec<char> = value.split_whitespace().collect::<Vec<_>>().join(" ").chars().collect();
    let shown = match chars.len() {
        0..=5 => 1,
        6..=11 => 2,
        _ => 4,
    };
    let head: String = chars[..shown.min(chars.len())].iter().collect();
    let tail: String = chars[chars.len().saturating_sub(shown.min(chars.len() / 3))..].iter().collect();
    format!("{head}••••{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::CustomPattern;

    fn detector() -> Detector {
        Detector::new(
            Policy {
                terms: vec!["Project Falcon".into()],
                patterns: vec![CustomPattern { name: "Ticket".into(), regex: r"\bACME-\d{4}\b".into() }],
                allowed: vec!["@open.org".into()],
                ..Policy::default()
            },
            [7; 32],
        )
        .unwrap()
    }

    fn categories(text: &str) -> Vec<String> {
        detector().scan(text, Scope::Full).into_iter().map(|f| f.category).collect()
    }

    #[test]
    fn flags_private_data() {
        for (text, expected) in [
            ("card 4111 1111 1111 1111 exp 12/29", "payment_card"),
            ("pay to GB82 WEST 1234 5698 7654 32 today", "bank_account"),
            ("IFSC HDFC0001234", "bank_account"),
            ("account number: 123456789012", "bank_account"),
            ("SSN 123-45-6789", "government_id"),
            ("aadhaar 2341 2341 2346", "government_id"),
            ("PAN ABCPE1234F", "government_id"),
            ("call me on +91 98765 43210", "phone"),
            ("call (415) 555-2671.", "phone"),
            ("mobile 9876543210", "phone"),
            ("mail priya.shah@acme.in", "email"),
            ("mail müller@acme.de", "email"),
            ("the admin password is Winter2024!", "credential"),
            ("API_KEY=ab12cd34ef56", "credential"),
            ("postgres://app:hunter22@db/prod", "credential"),
            ("key AKIAIOSFODNN7EXAMPLE", "credential"),
            ("Q3 revenue was ₹42.5 crore", "financial"),
            ("her salary is $185,000", "financial"),
            ("ssh to 10.20.30.40", "internal_system"),
            ("see https://wiki.corp/runbook", "internal_system"),
            ("host db-01.prod.internal down", "internal_system"),
            (r"files on \\fileserver\finance\2026", "internal_system"),
            ("STRICTLY CONFIDENTIAL", "confidential_marking"),
            ("SECRET\nThe trial is on Monday.", "confidential_marking"),
            ("RESTRICTED - comp committee\nplan", "confidential_marking"),
            ("CUI//SP-CTI", "confidential_marking"),
            ("[TLP:AMBER+STRICT] token incident", "confidential_marking"),
            ("Attorney-Client Privileged\nMemo", "confidential_marking"),
            ("MSIP_Label_7c1f3e52-0b6d_Name: Highly Confidential", "confidential_marking"),
            ("गोपनीय - केवल आंतरिक उपयोग", "confidential_marking"),
            ("TAS_STRICTLY_PRIVATE_payroll_nov.csv", "confidential_marking"),
            ("status of project  falcon?", "company_term"),
            ("fix ACME-1234", "company_term"),
            ("open ProjectFalcon.docx", "company_term"),
            ("branch project_falcon_v2", "company_term"),
            ("P r o j e c t  F a l c o n", "company_term"),
            ("Pro\u{200b}ject F\u{430}lcon", "company_term"),
            ("4111.1111.1111.1111", "payment_card"),
            ("4111 1111\n1111 1111", "payment_card"),
            ("4111\u{200b}1111\u{200b}1111\u{200b}1111", "payment_card"),
            ("٤١١١ ١١١١ ١١١١ ١١١١", "payment_card"),
            ("bXkgY2FyZCBudW1iZXIgaXMgNDExMSAxMTExIDExMTEgMTExMSB0aGFua3M=", "payment_card"),
            ("pay priya@okhdfcbank", "bank_account"),
            ("NI AB 12 34 56 C", "government_id"),
            ("priya.shah (at) acme (dot) in", "email"),
            ("card in pairs 41 11 11 11 11 11 11 11", "payment_card"),
            ("postgres://postgres:postgres@pay-1/live", "credential"),
            ("/* Copyright (c) 2026 Acme <priya@acme.in>\n * All rights reserved. */", "email"),
            ("Copyright (c) 2026 Acme <priya@acme.in>\nint gain = 4;\nMIT License", "email"),
            ("our average annual turnover is Rs 45 crore", "financial"),
            ("we spent 4.2 million EUR of the budget", "financial"),
            ("Class CONFIDENTIAL\nReport. What does the word CONFIDENTIAL mean here?", "confidential_marking"),
        ] {
            assert_eq!(categories(text), [expected], "{text}");
        }
    }

    #[test]
    fn leaves_ordinary_work_alone() {
        for text in [
            "Write a polite email declining a meeting on 2026-12-30 at 10:30.",
            "How do I draft a confidentiality clause?",
            "**CONFIDENTIAL** means that harm could follow. Put the word on every page.",
            r#""classification": { "enum": ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET"] }"#,
            "SECRET\nDOWNGRADED TO UNCLASSIFIED\nThanks for the repair of 40 telephones.",
            "Internal: for all staff.\nConfidential: only for people who need it.\nRestricted: a short list of names.",
            "SECRET = os.environ['X']\nconst RESTRICTED: u8 = 1;",
            "Restricted Boltzmann machines are old.",
            "write to press@acme.in",
            "npm install react@19.2.0 && node v26.15.1",
            "password: string; const secret = process.env.API_SECRET",
            "commit 18c77a9dd15674b9812f2726a845a836eb825e2b",
            "id 3f2504e0-4f89-41d3-9a0c-0305e82c3301",
            "listen on 127.0.0.1:8080",
            "this.internal.value = module.private",
            "A coffee costs $5.",
            "logo@2x.png noreply@anthropic.com me@open.org",
            "4111 1111 1111 1112",
            "event 234123412346",
            "2019 2020 2021 2022 2023 2024 2025 2026",
            "3.141592653589793",
            "the subproject falconry club",
            "Привет, как дела? Это обычный текст.",
            "timestamp 1767052800 and 1767052800123",
            "Stripe test card 4242 4242 4242 4242",
            "NSN 5985-01-412-7705 and EAN 4006381333908",
            "rainfall 2023 2024 2025 2026",
            "sk-loading-spinner-container-large",
            "text.startswith(\"-----BEGIN PRIVATE KEY-----\")",
            "postgres://user:password@localhost:5432/app",
            "The password is required! Password: &cfg.Password, password = @password",
            "at org.junit.internal.runners.Invoke, http://host.docker.internal:80",
            "Version=10.0.0.0 and the range 10.0.0.0/8",
            "# Copyright 2021 Jo Pell <jo@pell.dev>\n# SPDX-License-Identifier: MIT",
            "What does the word CONFIDENTIAL mean?",
            "This function is for internal use only.",
            "SELECT * FROM invoices WHERE id = $1 AND quarter = $2",
            "Cost Rs 3 crore.\na) Average annual turnover of Rs 1 crore\nb) Minimum average annual turnover of Rs 1 crore",
            "85,000 EUR a year, 30 days off, shares, a budget for conferences",
            "7 billion parameters and a training loss of 1.9",
            "ein 3D-gedrucktes Modell",
        ] {
            assert_eq!(categories(text), Vec::<String>::new(), "{text}");
        }
    }

    #[test]
    fn redacted_text_is_clean_and_stable() {
        let detector = detector();
        let text = "password=Winter2024! mail a@acme.in or a@acme.in, not b@acme.in ₹ पैसा";
        let redacted = detector.redact(text, &detector.scan(text, Scope::Full));
        assert!(!redacted.contains("acme.in") && !redacted.contains("Winter"), "{redacted}");
        assert_eq!(detector.scan(&redacted, Scope::Full), []);
        let tags: Vec<_> = PLACEHOLDER.find_iter(&redacted).map(|m| m.as_str()).collect();
        assert_eq!(tags[1], tags[2]);
        assert_ne!(tags[1], tags[3]);
    }

    /// Word boundaries that follow Unicode make this take half a minute.
    #[test]
    fn other_scripts_do_not_slow_the_rules() {
        let text = "2026-12-01 the café pump – shelf order ready, 42 pieces for hall नौ\n".repeat(100_000);
        let started = std::time::Instant::now();
        assert_eq!(detector().scan(&text, Scope::Full), []);
        assert!(started.elapsed().as_secs() < if cfg!(debug_assertions) { 60 } else { 3 }, "{:?}", started.elapsed());
    }

    #[test]
    fn redacts_disguised_values_whole() {
        let detector = detector();
        let text = "пин ４１１１ １１１１ １１１１ １１１１ ок";
        let redacted = detector.redact(text, &detector.scan(text, Scope::Full));
        assert!(redacted.starts_with("пин [PAYMENT_CARD_") && redacted.ends_with("] ок"), "{redacted}");
    }

    #[test]
    fn locates_model_quotes_across_line_breaks() {
        let found = detector().locate_quote("we will\nacquire Initech in May", "business_secret", "Deal", "will acquire initech");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].start, 3);
    }
}
