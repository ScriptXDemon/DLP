//! Kinds of websites, from the Université Toulouse Capitole lists (CC BY-SA 4.0), which the
//! console downloads. A laptop holds only the lists that its rules name, as hashes.
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, RwLock},
};

pub const SOURCE: &str = "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists";

pub const SITE_CATEGORIES: &[(&str, &str)] = &[
    ("malware", "Malware"),
    ("phishing", "Phishing"),
    ("cryptojacking", "Hidden cryptocurrency mining"),
    ("stalkerware", "Spying apps"),
    ("ddos", "Attack services"),
    ("hacking", "Hacking"),
    ("residential-proxies", "Residential proxies"),
    ("vpn", "VPN services"),
    ("redirector", "Ways around filters"),
    ("doh", "Encrypted DNS"),
    ("dynamic-dns", "Dynamic DNS"),
    ("shortener", "Link shorteners"),
    ("remote-control", "Remote control tools"),
    ("adult", "Adult"),
    ("mixed_adult", "Partly adult"),
    ("lingerie", "Lingerie"),
    ("sexual_education", "Sex education"),
    ("dating", "Dating"),
    ("gambling", "Gambling"),
    ("arjel", "Licensed gambling (France)"),
    ("drogue", "Drugs"),
    ("dangerous_material", "Dangerous materials"),
    ("agressif", "Hate and aggression"),
    ("sect", "Sects"),
    ("warez", "Pirated software and media"),
    ("tricheur", "Cheating"),
    ("ai", "AI services"),
    ("filehosting", "File hosting"),
    ("download", "Downloads"),
    ("webmail", "Webmail"),
    ("webhosting", "Web hosting"),
    ("translation", "Translation"),
    ("social_networks", "Social networks"),
    ("chat", "Chat"),
    ("forums", "Forums"),
    ("blog", "Blogs"),
    ("audio-video", "Video and music"),
    ("radio", "Radio"),
    ("games", "Games"),
    ("educational_games", "Educational games"),
    ("manga", "Comics and manga"),
    ("sports", "Sports"),
    ("celebrity", "Celebrities"),
    ("shopping", "Shopping"),
    ("press", "News"),
    ("fakenews", "False news"),
    ("jobsearch", "Job search"),
    ("bank", "Banks"),
    ("financial", "Finance"),
    ("bitcoin", "Cryptocurrency"),
    ("publicite", "Advertising"),
    ("marketingware", "Marketing trackers"),
    ("mobile-phone", "Mobile phones"),
    ("dialer", "Paid dialers"),
    ("astrology", "Astrology"),
    ("associations_religieuses", "Religious groups"),
    ("cooking", "Cooking"),
    ("cleaning", "Cleaning"),
    ("child", "Children"),
];

static LISTS: LazyLock<RwLock<HashMap<String, Arc<Vec<u64>>>>> = LazyLock::new(RwLock::default);

fn key(domain: &str) -> u64 {
    let digest = Sha256::digest(domain.as_bytes());
    u64::from_le_bytes(digest[..8].try_into().expect("eight bytes"))
}

/// A list of one domain per line, as sorted eight-byte hashes.
pub fn pack(text: &str) -> Vec<u8> {
    let domains = text.lines().map(|line| line.trim().trim_end_matches('.').to_ascii_lowercase());
    let mut keys: Vec<u64> = domains.filter(|domain| domain.contains('.') && !domain.starts_with('#')).map(|domain| key(&domain)).collect();
    keys.sort_unstable();
    keys.dedup();
    keys.into_iter().flat_map(u64::to_le_bytes).collect()
}

pub fn load(id: &str, packed: &[u8]) {
    // shortcut: the largest list takes 40 MB of memory, search the file on disk if that is too much
    let keys = packed.chunks_exact(8).map(|bytes| u64::from_le_bytes(bytes.try_into().expect("eight bytes"))).collect();
    LISTS.write().unwrap().insert(id.into(), Arc::new(keys));
}

pub fn loaded(id: &str) -> bool {
    LISTS.read().unwrap().contains_key(id)
}

/// Whether the list names this host or a domain above it.
pub fn lists(id: &str, host: &str) -> bool {
    let Some(list) = LISTS.read().unwrap().get(id).cloned() else { return false };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let mut domain = host.as_str();
    while domain.contains('.') {
        if list.binary_search(&key(domain)).is_ok() {
            return true;
        }
        domain = domain.split_once('.').map_or("", |(_, parent)| parent);
    }
    false
}

pub fn known(id: &str) -> bool {
    SITE_CATEGORIES.iter().any(|(known, _)| *known == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_covers_a_domain_and_what_is_under_it() {
        load("test", &pack("# comment\nBad.example\r\n\nworse.co.uk.\ncom\n"));
        assert!(lists("test", "bad.example") && lists("test", "a.b.BAD.example") && lists("test", "worse.co.uk"));
        assert!(!lists("test", "notbad.example") && !lists("test", "example") && !lists("test", "x.com"));
        assert!(!lists("missing", "bad.example"));
    }
}
