//! Turns a document into the text a reader would see. Whatever cannot be read is an error, and
//! the caller blocks it: a file nobody could check must not leave.
use std::io::{Cursor, Read};

const MAX_FILE: usize = 64 * 1024 * 1024;
const MAX_EXPANDED: u64 = 128 * 1024 * 1024;
const MAX_IMAGES: usize = 60;

pub fn extract(name: &str, bytes: &[u8]) -> Result<String, String> {
    if bytes.is_empty() {
        return Ok(String::new());
    }
    if bytes.len() > MAX_FILE {
        return Err("it is larger than 64 MB".into());
    }
    if bytes.starts_with(b"%PDF") {
        return pdf(bytes);
    }
    if bytes.starts_with(b"PK\x03\x04") {
        return office(bytes);
    }
    if is_image(bytes) {
        return ocr_image(bytes);
    }
    decode_text(bytes).ok_or_else(|| {
        let kind = name.rsplit_once('.').map_or("this type of", |(_, ext)| ext);
        format!("{kind} files cannot be read")
    })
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

fn office(bytes: &[u8]) -> Result<String, String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| "the file is damaged or encrypted")?;
    let names: Vec<String> = archive.file_names().map(str::to_owned).collect();
    let known = names.iter().any(|n| n == "[Content_Types].xml" || n == "content.xml");
    if !known {
        return Err("zip archives cannot be read; attach the files themselves".into());
    }
    let mut out = String::new();
    let mut expanded = 0u64;
    let mut images = 0;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|_| "the file is damaged or encrypted")?;
        let name = entry.name().to_ascii_lowercase();
        if entry.is_dir() {
            continue;
        }
        let mut data = Vec::new();
        entry.by_ref().take(MAX_EXPANDED + 1).read_to_end(&mut data).map_err(|_| "the file is damaged")?;
        expanded += data.len() as u64;
        if expanded > MAX_EXPANDED {
            return Err("it expands past the size limit".into());
        }
        if name.ends_with(".xml") || name.ends_with(".rels") {
            let layout = ["styles.xml", "numbering.xml", "fonttable.xml", "websettings.xml", "[content_types].xml", "docprops/app.xml"];
            if !name.contains("/theme/") && !layout.iter().any(|part| name.ends_with(part)) {
                xml_text(&data, &mut out)?;
            }
        } else if is_image(&data) {
            images += 1;
            if images > MAX_IMAGES {
                return Err(format!("it holds more than {MAX_IMAGES} pictures"));
            }
            out.push_str(&ocr_image(&data)?);
            out.push('\n');
        } else if name.contains("/embeddings/") || name.ends_with("vbaproject.bin") {
            return Err("it has another file embedded in it".into());
        }
    }
    Ok(out.lines().map(str::trim).filter(|line| !line.is_empty()).collect::<Vec<_>>().join("\n"))
}

fn xml_text(data: &[u8], out: &mut String) -> Result<(), String> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_reader(data);
    let mut buffer = Vec::new();
    loop {
        match reader.read_event_into(&mut buffer).map_err(|_| "its contents are damaged")? {
            Event::Eof => break,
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
                b"p" | b"si" | b"row" | b"tr" | b"h" => out.push('\n'),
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
            _ => {}
        }
        buffer.clear();
    }
    out.push('\n');
    Ok(())
}

fn pdf(bytes: &[u8]) -> Result<String, String> {
    let owned = bytes.to_vec();
    // The parser panics on some malformed files.
    let parsed = std::panic::catch_unwind(move || {
        let document = pdf_extract::Document::load_mem(&owned).map_err(|_| ())?;
        if document.is_encrypted() {
            return Err(());
        }
        let pictures = document.objects.values().any(|object| {
            object.as_stream().is_ok_and(|s| s.dict.get(b"Subtype").and_then(|t| t.as_name()).is_ok_and(|n| n == b"Image"))
        });
        let text = pdf_extract::extract_text_from_mem(&owned).map_err(|_| ())?;
        Ok((text, pictures))
    });
    match parsed {
        // Vector-outlined text has neither pictures nor extractable characters.
        Ok(Ok((text, false))) if !text.trim().is_empty() => Ok(text),
        Ok(Ok((text, _))) => Ok(format!("{text}\n{}", ocr_pdf(bytes)?)),
        _ => ocr_pdf(bytes),
    }
}

#[cfg(windows)]
mod ocr {
    use super::MAX_IMAGES;
    use windows::{
        Data::Pdf::PdfDocument,
        Graphics::Imaging::{BitmapAlphaMode, BitmapDecoder, BitmapInterpolationMode, BitmapPixelFormat, BitmapTransform, ColorManagementMode, ExifOrientationMode},
        Media::Ocr::OcrEngine,
        Storage::Streams::{DataWriter, IRandomAccessStream, InMemoryRandomAccessStream},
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

    fn read(stream: &IRandomAccessStream) -> Result<String> {
        let decoder = BitmapDecoder::CreateAsync(stream)?.join()?;
        let (width, height) = (decoder.OrientedPixelWidth()?, decoder.OrientedPixelHeight()?);
        let (raw_width, raw_height) = (decoder.PixelWidth()?, decoder.PixelHeight()?);
        let engine = OcrEngine::TryCreateFromUserProfileLanguages()?;
        // The engine drops different lines at different sizes and refuses anything over its limit.
        let limit = f64::from(OcrEngine::MaxImageDimension()?);
        let longest = f64::from(width.max(height).max(1));
        let mut lines: Vec<String> = Vec::new();
        for scale in if longest < 1600.0 { [2.0, 3.0] } else { [1.0, 1.5] } {
            let scale = f64::min(scale, limit / longest);
            let scaled = |size: u32| ((f64::from(size) * scale) as u32).max(40);
            let transform = BitmapTransform::new()?;
            transform.SetScaledWidth(scaled(raw_width))?;
            transform.SetScaledHeight(scaled(raw_height))?;
            transform.SetInterpolationMode(BitmapInterpolationMode::Fant)?;
            let bitmap = decoder
                .GetSoftwareBitmapTransformedAsync(
                    BitmapPixelFormat::Bgra8,
                    BitmapAlphaMode::Premultiplied,
                    &transform,
                    ExifOrientationMode::RespectExifOrientation,
                    ColorManagementMode::DoNotColorManage,
                )?
                .join()?;
            for line in engine.RecognizeAsync(&bitmap)?.join()?.Lines()? {
                let line = line.Text()?.to_string();
                if !lines.contains(&line) {
                    lines.push(line);
                }
            }
        }
        Ok(lines.join("\n"))
    }

    pub fn image(bytes: &[u8]) -> std::result::Result<String, String> {
        stream(bytes)
            .and_then(|s| read(&windows::core::Interface::cast::<IRandomAccessStream>(&s)?))
            .map_err(|e| format!("the picture could not be read ({})", e.message()))
    }

    pub fn pdf(bytes: &[u8]) -> std::result::Result<String, String> {
        let failed = |e: windows::core::Error| format!("the PDF could not be read ({})", e.message());
        let source = stream(bytes).map_err(failed)?;
        let document = PdfDocument::LoadFromStreamAsync(&source).and_then(|op| op.join()).map_err(failed)?;
        let pages = document.PageCount().map_err(failed)?;
        if pages as usize > MAX_IMAGES {
            return Err(format!("it is a scanned PDF with more than {MAX_IMAGES} pages"));
        }
        let mut out = String::new();
        for index in 0..pages {
            let text = (|| {
                let page = document.GetPage(index)?;
                let rendered = InMemoryRandomAccessStream::new()?;
                page.RenderToStreamAsync(&rendered)?.join()?;
                read(&windows::core::Interface::cast::<IRandomAccessStream>(&rendered)?)
            })()
            .map_err(failed)?;
            out.push_str(&text);
            out.push('\n');
        }
        Ok(out)
    }
}

#[cfg(windows)]
fn ocr_image(bytes: &[u8]) -> Result<String, String> {
    ocr::image(bytes)
}
#[cfg(windows)]
fn ocr_pdf(bytes: &[u8]) -> Result<String, String> {
    ocr::pdf(bytes)
}
#[cfg(not(windows))]
fn ocr_image(_: &[u8]) -> Result<String, String> {
    Err("pictures cannot be read on this system".into())
}
#[cfg(not(windows))]
fn ocr_pdf(_: &[u8]) -> Result<String, String> {
    Err("scanned PDFs cannot be read on this system".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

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
        assert!(extract("a.docx", &bytes).unwrap().contains("4111 1111 1111 1111"));
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        assert!(extract("a.doc", b"\xd0\xcf\x11\xe0\0\0\0\0").is_err());
        assert!(extract("notes.txt", b"hi\0\0\0binary").is_err());
        assert!(extract("a.zip", &docx(&[("secret.txt", b"x")])).is_err());
        let embedded = docx(&[("[Content_Types].xml", b"<Types/>"), ("word/embeddings/o.bin", b"\x01\x02")]);
        assert!(extract("a.docx", &embedded).is_err());
    }

    #[test]
    fn reads_text_encodings() {
        assert_eq!(extract("a.txt", b"\xff\xfeh\0i\0").unwrap(), "hi");
        assert_eq!(extract("a.csv", b"caf\xe9,1").unwrap(), "café,1");
    }
}
