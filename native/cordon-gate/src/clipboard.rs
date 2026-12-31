//! Text copied from a page, with the address browsers put beside it on the clipboard.
use std::time::Duration;
use windows::{
    Win32::{
        Foundation::HGLOBAL,
        System::{
            DataExchange::{CloseClipboard, GetClipboardData, GetClipboardSequenceNumber, OpenClipboard, RegisterClipboardFormatW},
            Memory::{GlobalLock, GlobalSize, GlobalUnlock},
        },
    },
    core::{HSTRING, w},
};

const UNICODE_TEXT: u32 = 13;
/// How often to look. A person needs longer to change windows and paste.
const EVERY: Duration = Duration::from_millis(250);

/// The bytes the clipboard holds in one format. The clipboard must be open.
fn read(format: u32) -> Option<Vec<u8>> {
    // SAFETY: the block belongs to the clipboard, which stays open, and is copied while locked.
    unsafe {
        let block = HGLOBAL(GetClipboardData(format).ok()?.0);
        let at = GlobalLock(block);
        if at.is_null() {
            return None;
        }
        let bytes = std::slice::from_raw_parts(at.cast::<u8>(), GlobalSize(block)).to_vec();
        let _ = GlobalUnlock(block);
        Some(bytes)
    }
}

/// The page's host. Chromium has a format of its own; every browser names the page in its HTML.
fn host(chromium: Option<&[u8]>, html: Option<&[u8]>) -> Option<String> {
    let own = chromium.map(|bytes| String::from_utf8_lossy(bytes).into_owned());
    let from_html = || Some(String::from_utf8_lossy(html?).lines().take(10).find_map(|line| line.strip_prefix("SourceURL:"))?.to_owned());
    let address = own.or_else(from_html)?;
    let url = reqwest::Url::parse(address.trim_end_matches('\0').trim()).ok()?;
    url.host_str().map(str::to_ascii_lowercase)
}

fn copied(wanted: &dyn Fn(&str) -> bool) -> Option<(String, String)> {
    // SAFETY: plain calls; the clipboard is closed again on every way out.
    unsafe {
        let chromium = RegisterClipboardFormatW(w!("Chromium internal source URL"));
        let html = RegisterClipboardFormatW(&HSTRING::from("HTML Format"));
        // Another program may hold it for a moment.
        (0..10).find(|_| OpenClipboard(None).is_ok() || { std::thread::sleep(Duration::from_millis(20)); false })?;
        let host = host(read(chromium).as_deref(), read(html).as_deref()).filter(|host| wanted(host));
        // Text from anywhere else is never looked at.
        let text = host.as_ref().and_then(|_| read(UNICODE_TEXT));
        let _ = CloseClipboard();
        let units: Vec<u16> = text?.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).take_while(|unit| *unit != 0).collect();
        Some((host?, String::from_utf16_lossy(&units)))
    }
}

/// Calls `found` with the host and the text of everything copied from a site that `wanted` names.
pub fn watch(wanted: impl Fn(&str) -> bool, found: impl Fn(String, String)) {
    let number = || unsafe { GetClipboardSequenceNumber() };
    let mut last = number();
    loop {
        std::thread::sleep(EVERY);
        let now = number();
        if now != last {
            last = now;
            if let Some((host, text)) = copied(&wanted) {
                found(host, text);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_the_page_from_either_format() {
        let html = b"Version:0.9\r\nStartHTML:0000000105\r\nSourceURL:https://CRM.example.com/deals/7\r\n<html>".as_slice();
        assert_eq!(super::host(None, Some(html)).as_deref(), Some("crm.example.com"));
        assert_eq!(super::host(Some(b"https://a.example/x\0"), Some(html)).as_deref(), Some("a.example"));
        assert_eq!(super::host(None, Some(b"Version:0.9\r\n<html>")), None);
        assert_eq!(super::host(None, None), None);
    }
}
