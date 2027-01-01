use super::{binary, Report};
use std::io::{Cursor, Read};

pub(super) const MAGIC: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize)
}

fn utf16(data: &[u8]) -> String {
    encoding_rs::UTF_16LE.decode(data).0.into_owned()
}

fn ansi(data: &[u8]) -> String {
    encoding_rs::WINDOWS_1252.decode(data).0.into_owned()
}

pub(super) fn read(report: &mut Report, bytes: &[u8]) -> Result<(), &'static str> {
    let mut ole = cfb::CompoundFile::open_strict(Cursor::new(bytes)).map_err(|_| "invalid_ole")?;
    let mut streams = Vec::new();
    for (index, entry) in ole.walk().enumerate() {
        if entry.path().to_string_lossy().len() > 512 || index >= 1024 {
            return Err("ole_entry_limit");
        }
        if entry.is_stream() {streams.push(entry.path().to_owned());}
    }
    let mut main = None;
    for (name, format) in [("/WordDocument", "doc"), ("/Workbook", "xls"), ("/Book", "xls"), ("/PowerPoint Document", "ppt")] {
        if ole.is_stream(name) {
            if main.is_some() {return Err("ambiguous_ole");}
            main = Some(format);
        }
    }
    report.format = main.unwrap_or("ole");
    if ole.is_stream("/EncryptedPackage") || ole.is_stream("/EncryptionInfo") {
        report.protected("OLE EncryptedPackage/EncryptionInfo");
        return Ok(());
    }
    // Inspect protection headers before recording any text or metadata.
    for path in &streams {
        let name = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
        if !matches!(name.as_str(), "/worddocument" | "/workbook" | "/book" | "/current user") {continue;}
        let mut stream = ole.open_stream(path).map_err(|_| "invalid_ole_stream")?;
        let mut data = Vec::new();
        let limit = if matches!(name.as_str(), "/book" | "/workbook") {super::MAX_EXPANDED} else {16};
        stream.by_ref().take(limit as u64 + 1).read_to_end(&mut data).map_err(|_| "invalid_ole_stream")?;
        if limit > 16 && data.len() > limit {return Err("expansion_limit");}
        let protected = match name.as_str() {
            "/worddocument" => u16_at(&data, 10).is_some_and(|flags| flags & 0x8100 != 0),
            "/current user" => u32_at(&data, 12) == Some(0xf3d1c4df),
            _ => has_filepass(&data)?,
        };
        if protected {
            report.protected(&name);
            return Ok(());
        }
    }
    report.limitations.insert("legacy_partial_extraction");
    let mut word = None;
    let mut tables = [None, None];
    for path in streams {
        let name = path.to_string_lossy().replace('\\', "/");
        let lower = name.to_ascii_lowercase();
        let mut stream = ole.open_stream(&path).map_err(|_| "invalid_ole_stream")?;
        let mut data = Vec::new();
        stream.by_ref().take(report.remaining as u64 + 1).read_to_end(&mut data).map_err(|_| "invalid_ole_stream")?;
        report.charge(data.len())?;
        report.part(&name, &data, binary::kind(&data))?;
        if lower.contains("/vba/") || lower.contains("macros") || lower.contains("objectpool") || lower.contains("ole10native") {
            report.flag(&name, "active_or_embedded_content");
        }
        if lower.contains("/vba/") || lower.contains("/macros/") {
            report.flag(&name, "macro_container");
        }
        match lower.as_str() {
            "/worddocument" => word = Some(data),
            "/0table" | "/1table" => {
                binary::strings(report, &name, &data);
                tables[usize::from(lower == "/1table")] = Some(data);
            }
            "/workbook" | "/book" => workbook(report, &name, &data)?,
            "/powerpoint document" => presentation(report, &name, &data)?,
            _ if lower.ends_with("summaryinformation") => {
                if properties(report, &name, &data).is_none() {
                    report.limitations.insert("ole_property_encoding");
                }
                binary::strings(report, &name, &data);
            }
            _ => binary::inspect(report, &name, &data)?,
        }
    }
    if let Some(data) = word {
        let index = usize::from(u16_at(&data, 10).unwrap_or_default() & 0x0200 != 0);
        if tables[index].as_ref().and_then(|table| word_text(report, &data, table)).is_none() {
            report.limitations.insert("doc_piece_table_unavailable");
        }
        binary::strings(report, "/WordDocument", &data);
    }
    Ok(())
}

fn has_filepass(mut data: &[u8]) -> Result<bool, &'static str> {
    while data.len() >= 4 {
        if u16_at(data, 0) == Some(0x2f) {return Ok(true);}
        let len = usize::from(u16_at(data, 2).unwrap_or_default());
        data = data.get(4 + len..).ok_or("invalid_biff")?;
    }
    Ok(false)
}

fn properties(report: &mut Report, name: &str, data: &[u8]) -> Option<()> {
    if u16_at(data, 0)? != 0xfffe {return None;}
    let sections = u32_at(data, 24)?;
    let mut remaining = super::MAX_TEXT;
    if sections > 2 {return None;}
    for section in 0..sections {
        let at = u32_at(data, 44 + section * 20)?;
        let body = data.get(at..)?;
        let count = u32_at(body, 4)?;
        if count > 256 {return None;}
        for i in 0..count {
            let id = u32_at(body, 8 + i * 8)?;
            let value = body.get(u32_at(body, 12 + i * 8)?..)?;
            let text = match u32_at(value, 0)? {
                30 | 31 => {
                    let width = if u32_at(value, 0)? == 31 {2} else {1};
                    let len = u32_at(value, 4)?.checked_mul(width)?;
                    remaining = remaining.checked_sub(len)?;
                    let bytes = value.get(8..8usize.checked_add(len)?)?;
                    if width == 2 {utf16(bytes)} else {ansi(bytes)}
                }
                2 => u16_at(value, 4)?.to_string(),
                3 => u32_at(value, 4)?.to_string(),
                64 => u64::from_le_bytes(value.get(4..12)?.try_into().ok()?).to_string(),
                _ => continue,
            };
            report.add(&format!("{name}#{section}:{id}"), text.trim_end_matches('\0'), true);
        }
    }
    Some(())
}

// Word 97+ CLX piece table. Character offsets are independent of file offsets.
fn word_text(report: &mut Report, word: &[u8], table: &[u8]) -> Option<()> {
    if u16_at(word, 0)? != 0xa5ec {return None;}
    let offset = u32_at(word, 0x1a2)?;
    let len = u32_at(word, 0x1a6)?;
    let mut clx = table.get(offset..offset.checked_add(len)?)?;
    while clx.first() == Some(&1) {
        clx = clx.get(3 + usize::from(u16_at(clx, 1)?)..)?;
    }
    if clx.first() != Some(&2) {return None;}
    let size = u32_at(clx, 1)?;
    if size < 4 || (size - 4) % 12 != 0 {return None;}
    let pieces = (size - 4) / 12;
    if pieces > 65536 {return None;}
    let plc = clx.get(5..5usize.checked_add(size)?)?;
    let mut text = String::new();
    for i in 0..pieces {
        let count = u32_at(plc, i * 4 + 4)?.checked_sub(u32_at(plc, i * 4)?)?;
        let fc = u32_at(plc, (pieces + 1) * 4 + i * 8 + 2)?;
        let compressed = fc & 0x40000000 != 0;
        let start = (fc & 0x3fffffff) / if compressed {2} else {1};
        let size = count.checked_mul(if compressed {1} else {2})?;
        if size > super::MAX_TEXT || text.len() > super::MAX_TEXT {return None;}
        let part = word.get(start..start.checked_add(size)?)?;
        text.push_str(&if compressed {ansi(part)} else {utf16(part)});
    }
    report.add("/WordDocument#text", &text.replace('\r', "\n"), false);
    Some(())
}

fn presentation(report: &mut Report, name: &str, mut data: &[u8]) -> Result<(), &'static str> {
    let raw = data;
    let mut count = 0;
    while data.len() >= 8 {
        count += 1;
        if count > 100000 {return Err("ppt_record_limit");}
        let kind = u16_at(data, 2).unwrap_or_default();
        let size = u32_at(data, 4).unwrap_or_default();
        if size > data.len() - 8 {return Err("invalid_ppt_record");}
        if data[0] & 15 == 15 {
            data = &data[8..];
            continue;
        }
        let body = &data[8..8 + size];
        match kind {
            4000 | 4026 => report.add(name, &utf16(body), false),
            4008 => report.add(name, &ansi(body), false),
            4113 => report.flag(name, "active_or_embedded_content"),
            _ => {}
        }
        data = &data[8 + size..];
    }
    binary::strings(report, name, raw);
    Ok(())
}

fn workbook(report: &mut Report, name: &str, mut data: &[u8]) -> Result<(), &'static str> {
    let mut records = 0;
    let mut strings = Vec::new();
    let mut cells = Vec::new();
    while data.len() >= 4 {
        records += 1;
        if records > 100000 {return Err("xls_record_limit");}
        let kind = u16_at(data, 0).unwrap_or_default();
        let len = usize::from(u16_at(data, 2).unwrap_or_default());
        if len > data.len() - 4 {return Err("invalid_biff");}
        let body = &data[4..4 + len];
        match kind {
            0x85 if body.len() >= 8 => {
                if body[4] & 3 != 0 {report.flag(name, "hidden_or_deleted");}
                if body[5] == 1 {report.flag(name, "macro_sheet");}
                let title = if body[7] & 1 != 0 {utf16(&body[8..])} else {ansi(&body[8..])};
                report.add(name, &title, true);
            }
            0x06 | 0x221 | 0x4bc => {
                report.limitations.insert("biff_formula_indicators_only");
                binary::strings(report, name, body);
            }
            0x17 | 0x1ae | 0x1b8 => report.flag(name, "external_reference"),
            0xfc if body.len() >= 8 => {
                let mut rest = &body[8..];
                while rest.len() >= 3 && strings.len() < 16384 {
                    let count = usize::from(u16_at(rest, 0).unwrap_or_default());
                    let flags = rest[2];
                    let len = count * if flags & 1 == 1 {2} else {1};
                    if flags & 12 != 0 || len > rest.len() - 3 {
                        report.limitations.insert("xls_complex_shared_strings");
                        break;
                    }
                    let raw = &rest[3..3 + len];
                    let value = if flags & 1 == 1 {utf16(raw)} else {ansi(raw)};
                    report.add(name, &value, false);
                    strings.push(value);
                    rest = &rest[3 + len..];
                }
            }
            0xfd if body.len() >= 10 => {
                let index = u32_at(body, 6).unwrap_or_default();
                if strings.get(index).is_some() {
                    cells.push((u16_at(body, 0).unwrap_or_default(), u16_at(body, 2).unwrap_or_default(), index));
                } else {report.limitations.insert("xls_missing_shared_string");}
            }
            0x3c => {
                report.limitations.insert("xls_continuation");
                binary::strings(report, name, body);
            }
            _ => binary::strings(report, name, body),
        }
        data = &data[4 + len..];
    }
    for (row, col, index) in cells {
        report.add(&format!("{name}#R{}C{}", u32::from(row)+1, u32::from(col)+1), &strings[index], false);
    }
    Ok(())
}
