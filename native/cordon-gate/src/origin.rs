//! Recognises copies of the company's own files and records by fingerprints, so data is known by where
//! it came from. Only keyed hashes are kept; the text of a protected file is never stored.
use base64::{Engine as _, prelude::BASE64_STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, RwLock},
};

/// Letters and digits in one fingerprint. Case, spaces and punctuation do not count.
const GRAM: usize = 32;
/// Any copied run of `GRAM + WINDOW - 1` letters and digits leaves a fingerprint (winnowing).
const WINDOW: usize = 16;
/// Surely reached by a copied run of 95 letters, about 20 words. A shorter file needs half of its fingerprints.
const ENOUGH: usize = 4;
/// Rows of ordinary words, as in `Pune | paid`, say nothing about one customer.
const COMMON: usize = 20;
/// How near the values of one record must be to each other, in bytes.
const NEAR: usize = 400;
/// More values than this are reported as one finding.
const MANY: usize = 200;
/// The longest value of a record, in words.
const WORDS: usize = 6;
/// shortcut: every laptop holds the whole index, about 16 bytes each; ask the console instead once a company needs more
pub const LIMIT: usize = 4_000_000;
const MAGIC: &[u8] = b"CORDONP1";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    File,
    Records,
    /// Text that protected files share with the outside, such as a standard contract.
    Harmless,
}

impl Kind {
    pub fn parse(text: &str) -> Option<Self> {
        serde_json::from_value(text.into()).ok()
    }
}

/// One protected file or list.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Item {
    pub id: i64,
    pub kind: Kind,
    pub name: String,
    /// A folder, a site, or who uploaded it.
    pub origin: String,
    /// Fingerprints of a file, or values of a list.
    pub count: usize,
    /// How many values of one record must appear together.
    pub need: usize,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct Head {
    key: String,
    /// Sites whose downloads are company data.
    sites: Vec<String>,
    /// Whether laptops look for copies in people's folders.
    copies: bool,
    items: Vec<Item>,
}

#[derive(Default)]
pub struct Index {
    head: Head,
    /// Sorted: fingerprint, place in `items`.
    files: Vec<(u64, u32)>,
    /// Sorted: value, place in `items`, row.
    records: Vec<(u64, u32, u32)>,
}

/// Part of a text that comes from a protected item.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Copy {
    pub item: i64,
    pub label: String,
    /// Set when the whole text must stay: what was found of a file or of a long list.
    pub about: Option<String>,
    pub start: usize,
    pub end: usize,
}

fn hash(key: &str, text: &str) -> u64 {
    let digest = Sha256::new().chain_update(key).chain_update([0]).chain_update(text).finalize();
    u64::from_le_bytes(digest[..8].try_into().expect("eight bytes"))
}

fn plain(text: &str) -> impl Iterator<Item = char> {
    text.chars().filter(|c| c.is_alphanumeric()).filter_map(|c| c.to_lowercase().next())
}

/// The fingerprints of a text and the bytes each covers.
fn prints(key: &str, text: &str) -> Vec<(u64, usize, usize)> {
    const PIECE: usize = 1 << 20;
    let boundary = |mut at: usize| {
        while !text.is_char_boundary(at) {
            at -= 1;
        }
        at
    };
    let (mut out, mut start) = (Vec::new(), 0);
    loop {
        // Pieces overlap, so nothing falls between two of them.
        let end = boundary((start + PIECE).min(text.len()));
        out.extend(piece_prints(key, &text[start..end]).into_iter().map(|(print, from, to)| (print, from + start, to + start)));
        if end == text.len() {
            return out;
        }
        start = boundary(end - 1024);
    }
}

fn piece_prints(key: &str, text: &str) -> Vec<(u64, usize, usize)> {
    const BASE: u64 = 0x0100_0000_01b3;
    let chars: Vec<(usize, char)> = text.char_indices().filter(|(_, c)| c.is_alphanumeric()).filter_map(|(at, c)| Some((at, c.to_lowercase().next()?))).collect();
    let out_factor = (0..GRAM).fold(1u64, |factor, _| factor.wrapping_mul(BASE));
    let (mut rolling, mut last) = (0u64, usize::MAX);
    let mut lowest: VecDeque<(usize, u64)> = VecDeque::new();
    let mut out = Vec::new();
    for (at, (_, c)) in chars.iter().enumerate() {
        rolling = rolling.wrapping_mul(BASE).wrapping_add(u64::from(*c) + 1);
        if at >= GRAM {
            rolling = rolling.wrapping_sub((u64::from(chars[at - GRAM].1) + 1).wrapping_mul(out_factor));
        }
        let Some(first) = (at + 1).checked_sub(GRAM) else { continue };
        let mixed = (rolling ^ (rolling >> 29)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mixed = mixed ^ (mixed >> 32);
        while lowest.back().is_some_and(|(_, value)| *value >= mixed) {
            lowest.pop_back();
        }
        lowest.push_back((first, mixed));
        if lowest.front().is_some_and(|(place, _)| place + WINDOW <= first) {
            lowest.pop_front();
        }
        let chosen = lowest[0].0;
        if first + 1 < WINDOW || chosen == last {
            continue;
        }
        last = chosen;
        let gram = &chars[chosen..chosen + GRAM];
        // Rows of zeros and lines look alike in every file.
        if gram.iter().map(|(_, c)| c).collect::<HashSet<_>>().len() < 6 {
            continue;
        }
        let (from, (to, end)) = (gram[0].0, gram[GRAM - 1]);
        out.push((hash(key, &gram.iter().map(|(_, c)| c).collect::<String>()), from, to + end.len_utf8().min(text.len() - to)));
    }
    out
}

/// The cells of one line, with CSV quotes taken off.
fn cells(line: &str, between: char) -> Vec<String> {
    let (mut out, mut cell, mut quoted) = (Vec::new(), String::new(), false);
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            c if c == between && !quoted => out.push(std::mem::take(&mut cell)),
            c => cell.push(c),
        }
    }
    out.push(cell);
    out
}

/// A value that can point at one record: not `Yes`, `2024` or a street number.
fn telling(value: &str) -> bool {
    let long = value.chars().count();
    long >= if value.chars().all(|c| c.is_ascii_digit()) { 6 } else { 4 }
}

/// What is stored for an item: bytes, how many values they hold, and how many must appear together.
pub fn digest(key: &str, kind: Kind, text: &str) -> Result<(Vec<u8>, usize, usize), String> {
    if kind != Kind::Records {
        let found: HashSet<u64> = prints(key, text).into_iter().map(|(print, ..)| print).collect();
        if found.len() < 2 {
            return Err("There is too little text in it to recognise a copy. Add its key words as company terms instead.".into());
        }
        return Ok((found.iter().flat_map(|print| print.to_le_bytes()).collect(), found.len(), 1));
    }
    let mut rows = text.lines().filter(|line| !line.trim().is_empty() && !line.starts_with(crate::extract::SHEET));
    let head = rows.next().ok_or("The list is empty.")?;
    let between = ['|', '\t', ';', ','].into_iter().max_by_key(|c| (head.matches(*c).count(), *c == ',')).unwrap_or(',');
    let mut values: Vec<(u64, u32)> = Vec::new();
    for (row, line) in rows.enumerate() {
        let row = u32::try_from(row).map_err(|_| "The list is too long.")?;
        let own: HashSet<String> = cells(line, between).iter().filter(|cell| cell.split_whitespace().count() <= WORDS).map(|cell| plain(cell).collect()).filter(|value: &String| telling(value)).collect();
        values.extend(own.iter().map(|value| (hash(key, value), row)));
    }
    let mut often: HashMap<u64, usize> = HashMap::new();
    values.iter().for_each(|(value, _)| *often.entry(*value).or_default() += 1);
    values.retain(|(value, _)| often[value] <= COMMON);
    let mut per_row: HashMap<u32, usize> = HashMap::new();
    values.iter().for_each(|(_, row)| *per_row.entry(*row).or_default() += 1);
    let need = per_row.values().max().copied().unwrap_or(0).min(2);
    if need == 0 {
        return Err("No row holds a value that points at one record, such as a name, a number or an email address. The first row must be the headings.".into());
    }
    let count = values.len();
    Ok((values.iter().flat_map(|(value, row)| value.to_le_bytes().into_iter().chain(row.to_le_bytes())).collect(), count, need))
}

/// Everything a laptop needs, as one file.
pub fn pack(key: &str, sites: Vec<String>, copies: bool, items: Vec<(Item, Vec<u8>)>) -> Vec<u8> {
    let (items, bodies): (Vec<_>, Vec<_>) = items.into_iter().unzip();
    let head = serde_json::to_vec(&Head { key: key.into(), sites, copies, items }).expect("plain data");
    let mut out = MAGIC.to_vec();
    out.extend((head.len() as u32).to_le_bytes());
    out.extend(head);
    bodies.iter().for_each(|body| out.extend(body));
    out
}

impl Index {
    pub fn unpack(packed: &[u8]) -> Option<Self> {
        let rest = packed.strip_prefix(MAGIC)?;
        let (long, rest) = rest.split_first_chunk::<4>()?;
        let (head, mut rest) = rest.split_at_checked(u32::from_le_bytes(*long) as usize)?;
        let head: Head = serde_json::from_slice(head).ok()?;
        let (mut files, mut records, mut harmless) = (Vec::new(), Vec::new(), HashSet::new());
        let print = |bytes: &[u8]| u64::from_le_bytes(bytes[..8].try_into().expect("eight bytes"));
        for (place, item) in head.items.iter().enumerate() {
            let wide = if item.kind == Kind::Records { 12 } else { 8 };
            let (body, after) = rest.split_at_checked(item.count.checked_mul(wide)?)?;
            rest = after;
            for value in body.chunks_exact(wide) {
                match item.kind {
                    Kind::File => files.push((print(value), place as u32)),
                    Kind::Harmless => drop(harmless.insert(print(value))),
                    Kind::Records => records.push((print(value), place as u32, u32::from_le_bytes(value[8..].try_into().expect("four bytes")))),
                }
            }
        }
        files.retain(|(value, _)| !harmless.contains(value));
        files.sort_unstable();
        records.sort_unstable();
        Some(Self { head, files, records })
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.records.is_empty()
    }

    pub fn looks_for_copies(&self) -> bool {
        self.head.copies && !self.is_empty()
    }

    pub fn sites(&self) -> &[String] {
        &self.head.sites
    }

    /// Whether downloads from this host are company data.
    pub fn is_origin(&self, host: &str) -> bool {
        self.head.sites.iter().any(|site| crate::policy::site_matches(site, host, ""))
    }

    /// The fingerprints of a downloaded file, for the console.
    pub fn learn(&self, text: &str) -> Option<String> {
        let (body, ..) = digest(&self.head.key, Kind::File, text).ok()?;
        Some(BASE64_STANDARD.encode(body))
    }

    pub fn copies(&self, text: &str) -> Vec<Copy> {
        let mut out = self.file_copies(text);
        out.extend(self.record_copies(text));
        out
    }

    fn file_copies(&self, text: &str) -> Vec<Copy> {
        if self.files.is_empty() {
            return Vec::new();
        }
        let mut hits: HashMap<u32, (HashSet<u64>, usize, usize)> = HashMap::new();
        for (print, start, end) in prints(&self.head.key, text) {
            let first = self.files.partition_point(|(value, _)| *value < print);
            for (_, place) in self.files[first..].iter().take_while(|(value, _)| *value == print) {
                let hit = hits.entry(*place).or_insert((HashSet::new(), start, end));
                hit.0.insert(print);
                (hit.1, hit.2) = (hit.1.min(start), hit.2.max(end));
            }
        }
        let mut found: Vec<_> = hits.into_iter().map(|(place, hit)| (&self.head.items[place as usize], hit)).filter(|(item, hit)| hit.0.len() >= ENOUGH.min(item.count.div_ceil(2))).collect();
        // The same page may be in many versions of a file; the closest ones say enough.
        found.sort_by_key(|(item, hit)| (std::cmp::Reverse(hit.0.len() * 1000 / item.count.max(1)), item.id));
        found
            .into_iter()
            .take(3)
            .map(|(item, (values, start, end))| Copy {
                item: item.id,
                label: format!("Copy of {}", item.name),
                about: Some(format!("from {}, {} % of the file", item.origin, (values.len() * 100).div_ceil(item.count.max(1)))),
                start,
                end,
            })
            .collect()
    }

    fn record_copies(&self, text: &str) -> Vec<Copy> {
        if self.records.is_empty() {
            return Vec::new();
        }
        let mut words: Vec<(usize, usize)> = Vec::new();
        let mut from = None;
        for (at, c) in text.char_indices().chain([(text.len(), ' ')]) {
            match (c.is_whitespace() || "|,;\t\"<>()[]{}=".contains(c), from) {
                (true, Some(start)) => {
                    words.push((start, at));
                    from = None;
                }
                (false, None) => from = Some(at),
                _ => {}
            }
        }
        let mut hits: HashMap<(u32, u32), Vec<(usize, usize, u64)>> = HashMap::new();
        for (first, (start, _)) in words.iter().enumerate() {
            let mut value = String::new();
            for (word, end) in &words[first..words.len().min(first + WORDS)] {
                let before = value.len();
                value.extend(plain(&text[*word..*end]));
                if before == value.len() || !telling(&value) {
                    continue;
                }
                let value = hash(&self.head.key, &value);
                let place = self.records.partition_point(|(known, ..)| *known < value);
                for (_, item, row) in self.records[place..].iter().take_while(|(known, ..)| *known == value) {
                    hits.entry((*item, *row)).or_default().push((*start, *end, value));
                }
            }
        }
        let mut out = Vec::new();
        for ((place, _), found) in hits {
            let item = &self.head.items[place as usize];
            let near = |one: &(usize, usize, u64)| item.need < 2 || found.iter().any(|other| other.2 != one.2 && other.0.abs_diff(one.0) <= NEAR);
            out.extend(found.iter().filter(|hit| near(hit)).map(|(start, end, _)| Copy { item: item.id, label: format!("Record from {}", item.name), about: None, start: *start, end: *end }));
        }
        out.sort_by_key(|copy| (copy.start, copy.end, copy.item));
        out.dedup();
        // Nobody reads a list this long, and what is left after cutting it out is no use.
        if out.len() > MANY {
            let mut lists: BTreeMap<i64, (usize, Copy)> = BTreeMap::new();
            for copy in out {
                let list = lists.entry(copy.item).or_insert((0, copy.clone()));
                (list.0, list.1.end) = (list.0 + 1, list.1.end.max(copy.end));
            }
            return lists.into_values().map(|(count, copy)| Copy { about: Some(format!("{count} values")), ..copy }).collect();
        }
        out
    }
}

/// Every file under a folder. Links are not followed, so nothing outside it is read.
pub fn files_in(folder: &Path) -> Vec<PathBuf> {
    let (mut left, mut out) = (vec![folder.to_path_buf()], Vec::new());
    while let Some(next) = left.pop() {
        for entry in std::fs::read_dir(&next).into_iter().flatten().flatten() {
            // Reading a file that is only in the cloud would download it.
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const ONLINE: u32 = 0x1000 | 0x0004_0000 | 0x0040_0000;
                if entry.metadata().is_ok_and(|about| about.file_attributes() & ONLINE != 0) {
                    continue;
                }
            }
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => left.push(entry.path()),
                Ok(kind) if kind.is_file() && !entry.file_name().to_string_lossy().starts_with("~$") => out.push(entry.path()),
                _ => {}
            }
        }
    }
    out
}

static CURRENT: LazyLock<RwLock<Arc<Index>>> = LazyLock::new(RwLock::default);

/// The index this computer checks with.
pub fn current() -> Arc<Index> {
    CURRENT.read().unwrap().clone()
}

/// False when the file is damaged; the old index stays.
pub fn load(packed: &[u8]) -> bool {
    let Some(index) = Index::unpack(packed) else { return false };
    *CURRENT.write().unwrap() = Arc::new(index);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAN: &str = "The Falcon project moves to the Pune plant in April. We close the Nashik line and offer 140 people a place in Pune. The board agreed on 12 crore for the move, and nobody outside the team may know before the union talks on 3 March. Suppliers hear about it a week later, together with new delivery terms.";
    const PEOPLE: &str = "Name,City,Phone,Email\nAsha Pillai,Pune,9876543210,asha@bluelotus.example\nRavi Menon,Pune,9123456780,ravi@bluelotus.example\n\"Shaikh, Imran\",Nashik,9988776655,imran@bluelotus.example\n";

    fn index(items: &[(Kind, &str, &str)]) -> Index {
        let packed = items.iter().enumerate().map(|(at, (kind, name, text))| {
            let (body, count, need) = digest("key", *kind, text).unwrap();
            (Item { id: at as i64 + 1, kind: *kind, name: (*name).into(), origin: r"\\srv\plans".into(), count, need }, body)
        });
        Index::unpack(&pack("key", vec!["*.crm.example".into()], true, packed.collect())).unwrap()
    }

    #[test]
    fn knows_a_file_by_any_copied_part() {
        let index = index(&[(Kind::File, "plan.docx", PLAN)]);
        let whole = index.copies(PLAN);
        assert_eq!((whole.len(), whole[0].item, whole[0].about.as_deref()), (1, 1, Some(r"from \\srv\plans, 100 % of the file")));
        let part = "The board agreed on 12 crore for the move, and nobody outside the team may know before the union talks on 3 March.";
        let mail = format!("Hi all,\n\nplease make this nicer:\n> {}\n\nThanks", part.to_uppercase().replace(' ', "  \n> "));
        let found = index.copies(&mail);
        assert_eq!(found.len(), 1, "case, line breaks and quote marks do not matter");
        assert!(mail[found[0].start..found[0].end].contains("CRORE"));
        for other in ["We plan a move to a new office in April. The board agreed, and the team knows.", "The board agreed on 12 crore", ""] {
            assert!(index.copies(other).is_empty(), "{other}");
        }
        let long = format!("{}{PLAN}", "An ordinary line about the weather and the canteen.\n".repeat(60_000));
        assert_eq!(index.copies(&long).len(), 1, "also far into a long text");
    }

    #[test]
    fn leaves_shared_wording_alone() {
        let terms = "This agreement is governed by the laws of India. Each party keeps the information of the other party secret for a period of five years after the end of this agreement, and returns all documents on request within thirty days.";
        let contract = format!("{terms}\n{PLAN}");
        assert_eq!(index(&[(Kind::File, "contract.docx", &contract)]).copies(terms).len(), 1);
        let index = index(&[(Kind::File, "contract.docx", &contract), (Kind::Harmless, "terms.docx", terms)]);
        assert!(index.copies(terms).is_empty());
        assert_eq!(index.copies(PLAN).len(), 1);
    }

    #[test]
    fn finds_records_by_values_that_belong_together() {
        let index = index(&[(Kind::Records, "customers.csv", PEOPLE)]);
        let found = |text: &str| index.copies(text).into_iter().map(|c| text[c.start..c.end].to_owned()).collect::<Vec<_>>();
        assert_eq!(found("Please call Asha Pillai at 98765 43210 today"), ["Asha Pillai", "98765 43210"]);
        assert_eq!(found("Imran Shaikh"), [""; 0], "a name alone is not a record");
        assert_eq!(found("Shaikh, Imran <imran@bluelotus.example>"), ["Shaikh, Imran", "imran@bluelotus.example"]);
        assert_eq!(found("Asha Pillai and Ravi Menon met today"), [""; 0], "two people are not one record");
        assert_eq!(found("Asha Pillai from Pune"), ["Asha Pillai", "Pune"]);
        assert!(found(&format!("Asha Pillai {} 9876543210", "and so on ".repeat(80))).is_empty(), "too far apart");
        let all: String = (0..300).map(|i| format!("Name{i} Family,{}\n", 70_000_000 + i)).collect();
        let whole = super::tests::index(&[(Kind::Records, "all.csv", &format!("Name,Phone\n{all}"))]).copies(&all);
        assert_eq!((whole.len(), whole[0].about.as_deref()), (1, Some("600 values")));
        let codes = super::tests::index(&[(Kind::Records, "codes.csv", "Project\nBluebird 7\nNorthern Star\n")]);
        assert_eq!(codes.copies("status of northern star?").len(), 1, "one column needs one value");
    }

    #[test]
    fn refuses_what_cannot_work() {
        assert!(digest("key", Kind::File, "Too short.").is_err());
        assert!(digest("key", Kind::Records, "Name\n").is_err());
        assert!(Index::unpack(b"CORDONP1\xff\xff\xff\xff").is_none() && Index::unpack(b"").is_none());
        let index = index(&[(Kind::File, "plan.docx", PLAN)]);
        assert!(index.is_origin("eu.crm.example") && !index.is_origin("crm.example.net") && index.looks_for_copies());
        assert_ne!(digest("a", Kind::File, PLAN).unwrap().0, digest("b", Kind::File, PLAN).unwrap().0, "another company's key gives other hashes");
    }
}
