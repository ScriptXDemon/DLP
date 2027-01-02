//! Turns a document into the text a reader would see. Whatever cannot be read is an error, and
//! the caller blocks it: a file nobody could check must not leave.
use std::io::{Cursor, Read};

/// Files stay in memory while they are checked, and laptops have little of it.
pub const MAX_FILE: usize = 200 * 1024 * 1024;
const MAX_EXPANDED: u64 = 200 * 1024 * 1024;
/// In one document, and in everything inside an archive together.
const MAX_IMAGES: usize = 60;
const MAX_PICTURES: usize = 300;

const MAX_ENTRIES: usize = 1_000;
const MAX_DEPTH: usize = 3;
/// A page with less text than this is a scan or a drawing.
const THIN_PAGE: usize = 200;

/// What a file holds, for the rules and the model.
#[derive(Debug, Default)]
pub struct Content {
    pub text: String,
    /// JPEG pictures of scans and images, for a model that can look at them.
    pub pictures: Vec<Vec<u8>>,
}

/// `look` also returns the pictures.
pub fn extract(name: &str, bytes: &[u8], look: bool) -> Result<Content, String> {
    let mut out = Content::default();
    if !bytes.is_empty() {
        read(name, bytes, look, 0, &mut 0, &mut out)?;
    }
    Ok(out)
}

/// `expanded` counts what came out of archives, over all levels.
fn read(name: &str, bytes: &[u8], look: bool, depth: usize, expanded: &mut u64, out: &mut Content) -> Result<(), String> {
    if bytes.len() > MAX_FILE {
        return Err("it is larger than 200 MB".into());
    }
    if bytes.starts_with(b"%PDF") {
        return pdf(bytes, look, out);
    }
    if bytes.starts_with(b"PK\x03\x04") {
        return zipped(bytes, look, depth, expanded, out);
    }
    if bytes.starts_with(b"\xd0\xcf\x11\xe0") {
        // Old Office files. Only the spreadsheets can be read.
        out.text.push_str(&tables(bytes).ok_or("it is locked with a password or uses an old format; save it as docx, xlsx or pptx")?);
        return Ok(());
    }
    if bytes.starts_with(b"{\\rtf") {
        return Err("RTF files cannot be read; save it as docx".into());
    }
    if is_image(bytes) {
        return picture(bytes, look, out);
    }
    let text = decode_text(bytes).ok_or_else(|| {
        let kind = name.rsplit_once('.').map_or("this type of", |(_, ext)| ext);
        format!("{kind} files cannot be read")
    })?;
    mail_parts(&text, look, depth, expanded, out)?;
    out.text.push_str(&text);
    Ok(())
}

/// Files inside an email or a saved web page, which are base64 there.
fn mail_parts(text: &str, look: bool, depth: usize, expanded: &mut u64, out: &mut Content) -> Result<(), String> {
    use base64::{Engine as _, prelude::BASE64_STANDARD};
    const MARK: &str = "content-transfer-encoding:";
    let lower = text.to_ascii_lowercase();
    for (at, _) in lower.match_indices(MARK) {
        let kind = lower[at + MARK.len()..].lines().next().unwrap_or("").trim();
        let rest = &text[at..];
        let Some(body) = ["\r\n\r\n", "\n\n"].iter().filter_map(|gap| Some(rest.find(gap)? + gap.len())).min().map(|start| &rest[start..]) else { continue };
        let lines = body.lines().take_while(|line| !line.starts_with("--"));
        if kind == "base64" {
            if depth >= MAX_DEPTH {
                return Err("its attachments are nested too deeply".into());
            }
            let data: String = lines.map(str::trim).collect();
            let bytes = BASE64_STANDARD.decode(data).map_err(|_| "one of its attachments is damaged")?;
            *expanded += bytes.len() as u64;
            if *expanded > MAX_EXPANDED {
                return Err("it expands past the size limit".into());
            }
            read("attachment", &bytes, look, depth + 1, expanded, out)?;
            out.text.push('\n');
        } else if kind == "quoted-printable" {
            // Lines are cut in the middle of values with a trailing equals sign.
            let joined = lines.fold(String::new(), |all, line| match line.strip_suffix('=') {
                Some(part) => all + part,
                None => all + line + "\n",
            });
            out.text.push_str(&joined.replace("=3D", "=").replace("=20", " ").replace("=40", "@"));
        }
    }
    Ok(())
}

/// Spreadsheet rows with their cells side by side, so a number stays with its name and heading.
fn tables(bytes: &[u8]) -> Option<String> {
    use calamine::{Data, Reader};
    let owned = bytes.to_vec();
    // Like the PDF parser, this one may panic on a malformed file.
    std::panic::catch_unwind(move || {
        let mut book = calamine::open_workbook_auto_from_rs(Cursor::new(owned)).ok()?;
        let mut out = String::new();
        for (name, range) in book.worksheets() {
            if range.is_empty() {
                continue;
            }
            out.push_str(&format!("{SHEET}{name}\n"));
            for row in range.rows() {
                let cells = row.iter().map(|cell| match cell {
                    Data::DateTime(at) => at.as_datetime().map_or_else(|| cell.to_string(), |at| at.to_string()),
                    _ => cell.to_string(),
                });
                let line = cells.collect::<Vec<_>>().join(" | ");
                let line = line.trim_end_matches([' ', '|']);
                if !line.is_empty() {
                    out.push_str(line);
                    out.push('\n');
                }
            }
        }
        Some(out)
    })
    .ok()
    .flatten()
}

/// Starts each sheet in the text of a spreadsheet.
pub const SHEET: &str = "Sheet: ";

fn picture(bytes: &[u8], look: bool, out: &mut Content) -> Result<(), String> {
    let (text, jpeg) = ocr_image(bytes, look)?;
    out.text.push_str(&text);
    out.text.push('\n');
    // Word files from one template all carry the same preview.
    out.pictures.extend(jpeg.filter(|jpeg| !out.pictures.contains(jpeg)));
    if out.pictures.len() > MAX_PICTURES {
        return Err(format!("it holds more than {MAX_PICTURES} pictures"));
    }
    Ok(())
}

pub fn is_image(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x89PNG")
        || bytes.starts_with(b"\xff\xd8\xff")
        || bytes.starts_with(b"GIF8")
        || bytes.starts_with(b"BM")
        || bytes.starts_with(b"II*\0")
        || bytes.starts_with(b"MM\0*")
        || (bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP"))
}

fn decode_text(bytes: &[u8]) -> Option<String> {
    let utf16 = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        String::from_utf16(&rest.chunks_exact(2).map(|c| unit([c[0], c[1]])).collect::<Vec<_>>()).ok()
    };
    if let Some(rest) = bytes.strip_prefix(b"\xff\xfe") {
        return utf16(rest, u16::from_le_bytes);
    }
    if let Some(rest) = bytes.strip_prefix(b"\xfe\xff") {
        return utf16(rest, u16::from_be_bytes);
    }
    // A NUL or a run of control bytes means a binary format hiding under a text name.
    let control = bytes.iter().filter(|b| **b < 9 || (14..27).contains(*b)).count();
    if bytes.contains(&0) || control * 100 > bytes.len() {
        return None;
    }
    // Excel still saves CSV in the Windows code page; Latin-1 keeps every ASCII detector working.
    Some(String::from_utf8(bytes.to_vec()).unwrap_or_else(|_| bytes.iter().map(|b| *b as char).collect()))
}

fn zipped(bytes: &[u8], look: bool, depth: usize, expanded: &mut u64, out: &mut Content) -> Result<(), String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| "the file is damaged or encrypted")?;
    let names: Vec<String> = archive.file_names().map(str::to_owned).collect();
    let document = names.iter().any(|n| n == "[Content_Types].xml" || n == "content.xml");
    let sheet = names.iter().any(|n| n.starts_with("xl/workbook.")) || (names.iter().any(|n| n == "content.xml") && bytes.windows(40).take(200).any(|w| w.starts_with(b"application/vnd.oasis.opendocument.spre")));
    if archive.len() > MAX_ENTRIES && !document {
        return Err(format!("it holds more than {MAX_ENTRIES} files"));
    }
    if !document && depth >= MAX_DEPTH {
        return Err("its archives are nested too deeply".into());
    }
    let mut text = String::new();
    let mut images = 0;
    let mut binary = false;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|_| "the file is damaged or encrypted")?;
        let full = entry.name().to_owned();
        let name = full.to_ascii_lowercase();
        if entry.is_dir() {
            continue;
        }
        let mut data = Vec::new();
        entry.by_ref().take(MAX_EXPANDED + 1).read_to_end(&mut data).map_err(|_| "the file is damaged")?;
        *expanded += data.len() as u64;
        if *expanded > MAX_EXPANDED {
            return Err("it expands past the size limit".into());
        }
        if !document {
            out.text.push_str(&format!("File: {full}\n"));
            read(&full, &data, look, depth + 1, expanded, out).map_err(|why| format!("{full} inside it cannot be checked, because {why}"))?;
            out.text.push('\n');
        } else if name.ends_with(".xml") || name.ends_with(".rels") {
            let layout = ["styles.xml", "numbering.xml", "fonttable.xml", "websettings.xml", "[content_types].xml", "docprops/app.xml"];
            // The rows are read as a table below; what is left of a sheet here is its header and links.
            let cells = sheet && (name.starts_with("xl/worksheets/") || name == "xl/sharedstrings.xml" || name == "content.xml");
            if !name.contains("/theme/") && !layout.iter().any(|part| name.ends_with(part)) && !(cells && !name.starts_with("xl/worksheets/")) {
                xml_text(&data, cells, &mut text)?;
            }
        } else if is_image(&data) {
            images += 1;
            if images > MAX_IMAGES {
                return Err(format!("it holds more than {MAX_IMAGES} pictures"));
            }
            picture(&data, look, out)?;
        } else if name.contains("/embeddings/") || name.ends_with("vbaproject.bin") {
            return Err("it has another file embedded in it".into());
        } else if name.starts_with("xl/") && name.ends_with(".bin") && !name.contains("printersettings") {
            binary = true;
        }
    }
    if sheet {
        // Read last, once every part is known to stay within the size limit.
        text.insert_str(0, &tables(bytes).ok_or("the spreadsheet is damaged")?);
    } else if binary {
        return Err("its contents are in a binary form that cannot be read".into());
    }
    out.text.extend(text.lines().map(str::trim).filter(|line| !line.is_empty()).flat_map(|line| [line, "\n"]));
    Ok(())
}

/// `sheet` leaves out cell values, which `tables` reads.
fn xml_text(data: &[u8], sheet: bool, out: &mut String) -> Result<(), String> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_reader(data);
    let mut buffer = Vec::new();
    let mut value = false;
    loop {
        match reader.read_event_into(&mut buffer).map_err(|_| "its contents are damaged")? {
            Event::Eof => break,
            Event::Start(tag) if sheet && matches!(tag.local_name().as_ref(), b"v" | b"t" | b"f") => value = true,
            Event::End(tag) if sheet && matches!(tag.local_name().as_ref(), b"v" | b"t" | b"f") => value = false,
            _ if value => {}
            Event::Text(text) => out.push_str(&text.decode().map_err(|_| "its contents are damaged")?),
            Event::CData(text) => out.push_str(&String::from_utf8_lossy(&text)),
            Event::GeneralRef(entity) => {
                if let Ok(Some(c)) = entity.resolve_char_ref() {
                    out.push(c);
                } else {
                    out.push_str(match &*entity { b"amp" => "&", b"lt" => "<", b"gt" => ">", b"quot" => "\"", _ => "'" });
                }
            }
            // Runs split words mid-value, so only paragraph, cell and row ends add space.
            Event::End(tag) => match tag.local_name().as_ref() {
                b"p" | b"si" | b"row" | b"tr" | b"h" | b"property" => out.push('\n'),
                b"c" | b"tc" | b"v" | b"table-cell" => out.push(' '),
                _ => {}
            },
            Event::Empty(tag) if matches!(tag.local_name().as_ref(), b"tab" | b"br" | b"s") => out.push(' '),
            // Link targets, defined names and header text live in attributes.
            Event::Empty(tag) | Event::Start(tag) if tag.local_name().as_ref() == b"Relationship" => {
                if let Ok(Some(target)) = tag.try_get_attribute("Target") {
                    let target = String::from_utf8_lossy(&target.value).into_owned();
                    if target.contains(':') && !target.contains("schemas.") {
                        out.push_str(&target);
                        out.push('\n');
                    }
                }
            }
            // A watermark, and the name of a property: Microsoft Purview keeps its labels in properties.
            Event::Empty(tag) | Event::Start(tag) if matches!(tag.local_name().as_ref(), b"textpath" | b"property") => {
                let watermark = tag.local_name().as_ref() == b"textpath";
                if let Ok(Some(words)) = tag.try_get_attribute(if watermark { "string" } else { "name" }) {
                    out.push_str(&words.unescape_value().map_err(|_| "its contents are damaged")?);
                    out.push_str(if watermark { "\n" } else { ": " });
                }
            }
            _ => {}
        }
        buffer.clear();
    }
    out.push('\n');
    Ok(())
}

/// The properties in which a PDF may carry a label.
fn properties(document: &pdf_extract::Document) -> String {
    let info = document.trailer.get(b"Info").and_then(|info| document.dereference(info)).and_then(|(_, info)| info.as_dict().cloned());
    info.iter()
        .flat_map(|info| info.iter())
        .filter(|(key, _)| matches!(key.as_slice(), b"Title" | b"Subject" | b"Keywords") || key.starts_with(b"MSIP_Label_"))
        .filter_map(|(key, value)| {
            let value = value.as_str().ok()?;
            let words = match value.strip_prefix(b"\xfe\xff") {
                Some(wide) => String::from_utf16_lossy(&wide.chunks_exact(2).map(|two| u16::from_be_bytes([two[0], two[1]])).collect::<Vec<_>>()),
                None => String::from_utf8_lossy(value).into_owned(),
            };
            (!words.trim().is_empty()).then(|| format!("{}: {}\n", String::from_utf8_lossy(key), words.trim()))
        })
        .collect()
}

fn pdf(bytes: &[u8], look: bool, out: &mut Content) -> Result<(), String> {
    let owned = bytes.to_vec();
    // The parser panics on some malformed files.
    let parsed = std::panic::catch_unwind(move || {
        let document = pdf_extract::Document::load_mem(&owned).map_err(|_| ())?;
        if document.is_encrypted() {
            return Err(());
        }
        let has = |key: &[u8], names: &[&[u8]]| document.objects.values().any(|object| {
            let dict = object.as_stream().map(|s| &s.dict).or_else(|_| object.as_dict());
            dict.is_ok_and(|d| d.get(key).and_then(|t| t.as_name()).is_ok_and(|n| names.contains(&n)))
        });
        let attached = has(b"Type", &[b"EmbeddedFile"]);
        let pictures = has(b"Subtype", &[b"Image"]);
        let pages = pdf_extract::extract_text_from_mem_by_pages(&owned).map_err(|_| ())?;
        Ok((pages, pictures, attached, properties(&document)))
    });
    let (pages, pictures, attached, about) = match parsed {
        Ok(Ok(parsed)) => parsed,
        _ => (Vec::new(), true, false, String::new()),
    };
    if attached {
        return Err("it has another file attached to it".into());
    }
    let full = |page: &String| page.trim().len() >= THIN_PAGE;
    let typed = pages.iter().any(|page| !page.trim().is_empty());
    out.text.push_str(&about);
    out.text.push_str(&pages.join("\n"));
    // Vector-outlined text has neither pictures nor extractable characters.
    if pictures || !typed {
        // Pages with their own text are not shown to the model a second time.
        let thin: Vec<bool> = pages.iter().map(|page| look && !full(page)).collect();
        for (text, jpeg) in ocr_pdf(bytes, &|index| thin.get(index).copied().unwrap_or(look))? {
            out.text.push('\n');
            out.text.push_str(&text);
            out.pictures.extend(jpeg);
        }
    }
    Ok(())
}

/// The words in a picture, and the picture itself when the model should see it.
type Seen = (String, Option<Vec<u8>>);

#[cfg(windows)]
mod ocr {
    use super::Seen;

    /// Longest side of a picture for the model, about 1,700 tokens for a page.
    const LOOK: f64 = 1568.0;
    /// A4 at 200 dots an inch.
    const PAGE_WIDTH: u32 = 1654;
    const MAX_PAGES: u32 = 300;
    /// Together they need up to 1 GB while they work.
    const WORKERS: u32 = 3;
    use windows::{
        Data::Pdf::{PdfDocument, PdfPageRenderOptions},
        Graphics::Imaging::{BitmapAlphaMode, BitmapDecoder, BitmapEncoder, BitmapInterpolationMode, BitmapPixelFormat, BitmapTransform, ColorManagementMode, ExifOrientationMode, SoftwareBitmap},
        Media::Ocr::OcrEngine,
        Storage::Streams::{DataReader, DataWriter, IRandomAccessStream, InMemoryRandomAccessStream},
        core::Result,
    };

    fn stream(bytes: &[u8]) -> Result<InMemoryRandomAccessStream> {
        let stream = InMemoryRandomAccessStream::new()?;
        let writer = DataWriter::CreateDataWriter(&stream)?;
        writer.WriteBytes(bytes)?;
        writer.StoreAsync()?.join()?;
        writer.DetachStream()?;
        stream.Seek(0)?;
        Ok(stream)
    }

    fn read(stream: &IRandomAccessStream, look: bool) -> Result<Seen> {
        let decoder = BitmapDecoder::CreateAsync(stream)?.join()?;
        let (width, height) = (decoder.OrientedPixelWidth()?, decoder.OrientedPixelHeight()?);
        let (raw_width, raw_height) = (decoder.PixelWidth()?, decoder.PixelHeight()?);
        let engine = OcrEngine::TryCreateFromUserProfileLanguages()?;
        // The engine drops different lines at different sizes and refuses anything over its limit.
        let limit = f64::from(OcrEngine::MaxImageDimension()?);
        let longest = f64::from(width.max(height).max(1));
        let scaled = |scale: f64| -> Result<_> {
            let size = |size: u32| ((f64::from(size) * scale) as u32).max(40);
            let transform = BitmapTransform::new()?;
            transform.SetScaledWidth(size(raw_width))?;
            transform.SetScaledHeight(size(raw_height))?;
            transform.SetInterpolationMode(BitmapInterpolationMode::Fant)?;
            decoder
                .GetSoftwareBitmapTransformedAsync(
                    BitmapPixelFormat::Bgra8,
                    BitmapAlphaMode::Premultiplied,
                    &transform,
                    ExifOrientationMode::RespectExifOrientation,
                    ColorManagementMode::DoNotColorManage,
                )?
                .join()
        };
        let mut lines: Vec<String> = Vec::new();
        for scale in if longest < 1600.0 { [2.0, 3.0] } else { [1.0, 1.5] } {
            for line in engine.RecognizeAsync(&scaled(f64::min(scale, limit / longest))?)?.join()?.Lines()? {
                let line = line.Text()?.to_string();
                if !lines.contains(&line) {
                    lines.push(line);
                }
            }
        }
        // Tiny pictures are icons, not documents.
        let jpeg = (look && longest >= 200.0).then(|| jpeg(&scaled(f64::min(1.0, LOOK / longest))?)).transpose()?;
        Ok((lines.join("\n"), jpeg))
    }

    fn jpeg(bitmap: &SoftwareBitmap) -> Result<Vec<u8>> {
        let out = InMemoryRandomAccessStream::new()?;
        let encoder = BitmapEncoder::CreateAsync(BitmapEncoder::JpegEncoderId()?, &out)?.join()?;
        encoder.SetSoftwareBitmap(&SoftwareBitmap::ConvertWithAlpha(bitmap, BitmapPixelFormat::Bgra8, BitmapAlphaMode::Ignore)?)?;
        encoder.FlushAsync()?.join()?;
        let size = out.Size()? as u32;
        let reader = DataReader::CreateDataReader(&out.GetInputStreamAt(0)?)?;
        reader.LoadAsync(size)?.join()?;
        let mut bytes = vec![0; size as usize];
        reader.ReadBytes(&mut bytes)?;
        Ok(bytes)
    }

    pub fn image(bytes: &[u8], look: bool) -> std::result::Result<Seen, String> {
        stream(bytes)
            .and_then(|s| read(&windows::core::Interface::cast::<IRandomAccessStream>(&s)?, look))
            .map_err(|e| format!("the picture could not be read ({})", e.message()))
    }

    /// `look` says which pages the model should see.
    pub fn pdf(bytes: &[u8], look: &(dyn Fn(usize) -> bool + Sync)) -> std::result::Result<Vec<Seen>, String> {
        let failed = |e: windows::core::Error| format!("the PDF could not be read ({})", e.message());
        let open = || PdfDocument::LoadFromStreamAsync(&stream(bytes)?)?.join();
        let pages = open().and_then(|document| document.PageCount()).map_err(failed)?;
        if pages > MAX_PAGES {
            return Err(format!("it is a scanned PDF with more than {MAX_PAGES} pages"));
        }
        // Reading a page takes a good part of a second, so several are read side by side.
        let workers = std::thread::available_parallelism().map_or(1, |n| n.get() as u32 / 2).clamp(1, WORKERS).min(pages.max(1));
        let read_pages = |worker: u32| -> Result<Vec<(u32, Seen)>> {
            let document = open()?;
            (worker..pages).step_by(workers as usize).map(|index| {
                let page = document.GetPage(index)?;
                let options = PdfPageRenderOptions::new()?;
                options.SetDestinationWidth(PAGE_WIDTH)?;
                let rendered = InMemoryRandomAccessStream::new()?;
                page.RenderWithOptionsToStreamAsync(&rendered, &options)?.join()?;
                Ok((index, read(&windows::core::Interface::cast::<IRandomAccessStream>(&rendered)?, look(index as usize))?))
            }).collect()
        };
        let mut done = Vec::new();
        std::thread::scope(|scope| {
            let running: Vec<_> = (0..workers).map(|worker| scope.spawn(move || read_pages(worker))).collect();
            for one in running {
                done.extend(one.join().map_err(|_| "the PDF could not be read".to_owned())?.map_err(failed)?);
            }
            Ok::<(), String>(())
        })?;
        done.sort_unstable_by_key(|(index, _)| *index);
        Ok(done.into_iter().map(|(_, seen)| seen).collect())
    }
}

#[cfg(windows)]
fn ocr_image(bytes: &[u8], look: bool) -> Result<Seen, String> {
    ocr::image(bytes, look)
}
#[cfg(windows)]
fn ocr_pdf(bytes: &[u8], look: &(dyn Fn(usize) -> bool + Sync)) -> Result<Vec<Seen>, String> {
    ocr::pdf(bytes, look)
}
#[cfg(not(windows))]
fn ocr_image(_: &[u8], _: bool) -> Result<Seen, String> {
    Err("pictures cannot be read on this system".into())
}
#[cfg(not(windows))]
fn ocr_pdf(_: &[u8], _: &(dyn Fn(usize) -> bool + Sync)) -> Result<Vec<Seen>, String> {
    Err("scanned PDFs cannot be read on this system".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn text(name: &str, bytes: &[u8]) -> String {
        extract(name, bytes, false).unwrap().text
    }

    fn refused(name: &str, bytes: &[u8]) -> String {
        extract(name, bytes, false).unwrap_err()
    }

    fn docx(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in entries {
            zip.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn joins_runs_that_split_a_value() {
        let bytes = docx(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", b"<w:document><w:p><w:r><w:t>card 4111 1111 </w:t></w:r><w:r><w:t>1111 1111</w:t></w:r></w:p></w:document>"),
        ]);
        assert!(text("a.docx", &bytes).contains("4111 1111 1111 1111"));
    }

    #[test]
    fn reads_labels_that_are_not_in_the_text() {
        let bytes = docx(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/header1.xml", b"<w:hdr><w:p><w:r><w:pict><v:shape><v:textpath string=\"TOP &amp; SECRET\"/></v:shape></w:pict></w:r></w:p></w:hdr>"),
            ("docProps/custom.xml", b"<Properties><property name=\"MSIP_Label_1_Name\"><vt:lpwstr>Restricted</vt:lpwstr></property><property name=\"Other\"><vt:lpwstr>x</vt:lpwstr></property></Properties>"),
        ]);
        let text = text("a.docx", &bytes);
        assert!(text.contains("TOP & SECRET\n") && text.contains("MSIP_Label_1_Name: Restricted\n"), "{text}");
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        refused("a.doc", b"\xd0\xcf\x11\xe0\0\0\0\0");
        refused("notes.txt", b"hi\0\0\0binary");
        refused("a.rtf", b"{\\rtf1 4111\\~1111}");
        let embedded = docx(&[("[Content_Types].xml", b"<Types/>"), ("word/embeddings/o.bin", b"\x01\x02")]);
        refused("a.docx", &embedded);
        assert!(refused("a.zip", &docx(&[("tools/run.exe", b"MZ\0\0")])).contains("run.exe"));
    }

    #[test]
    fn opens_archives_and_mail() {
        let inner = docx(&[("deep/secret.txt", b"plan for May")]);
        let archive = text("a.zip", &docx(&[("list.csv", b"a,b"), ("inner.zip", &inner)]));
        assert!(archive.contains("a,b") && archive.contains("deep/secret.txt") && archive.contains("plan for May"));
        let nested = (0..4).fold(inner, |file, _| docx(&[("next.zip", &file)]));
        assert!(refused("a.zip", &nested).contains("too deeply"));
        let mail = b"Subject: x\r\nContent-Type: text/plain; name=q.txt\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8g\r\nd29ybGQ=\r\n--b--\r\n";
        assert!(text("a.eml", mail).contains("hello world"));
        let soft = b"Content-Transfer-Encoding: quoted-printable\r\n\r\ncard 4111 1111 =\r\n1111 1111\r\n";
        assert!(text("a.eml", soft).contains("card 4111 1111 1111 1111"));
    }

    #[test]
    fn keeps_a_spreadsheet_row_together() {
        let sheet = docx(&[
            ("[Content_Types].xml", br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>"#),
            ("_rels/.rels", br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#),
            ("xl/workbook.xml", br#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Pay" sheetId="1" r:id="r1"/></sheets></workbook>"#),
            ("xl/_rels/workbook.xml.rels", br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="r2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/></Relationships>"#),
            ("xl/sharedStrings.xml", br#"<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>Name</t></si><si><t>Salary</t></si><si><t>Ravi</t></si></sst>"#),
            ("xl/worksheets/sheet1.xml", br#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row r="2"><c r="A2" t="s"><v>2</v></c><c r="B2"><v>1200000</v></c></row></sheetData><headerFooter><oddHeader>Internal use only</oddHeader></headerFooter></worksheet>"#),
        ]);
        let read = text("pay.xlsx", &sheet);
        assert!(read.starts_with("Sheet: Pay\nName | Salary\nRavi | 1200000\n"), "{read}");
        assert!(read.contains("Internal use only"));
    }

    #[test]
    fn reads_text_encodings() {
        assert_eq!(text("a.txt", b"\xff\xfeh\0i\0"), "hi");
        assert_eq!(text("a.csv", b"caf\xe9,1"), "caf\u{e9},1");
    }
}
