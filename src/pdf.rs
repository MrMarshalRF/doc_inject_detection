use super::{binary, Report};
use lopdf::{Document, Object, ObjectId, Stream, content::Content};
use std::{collections::BTreeSet, io::Read};

fn string(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xfe, 0xff]) {
        return encoding_rs::UTF_16BE.decode(rest).0.into_owned();
    }
    if let Some(rest) = bytes.strip_prefix(&[0xff, 0xfe]) {
        return encoding_rs::UTF_16LE.decode(rest).0.into_owned();
    }
    if let Ok(s) = std::str::from_utf8(bytes) { return s.to_owned(); }
    encoding_rs::WINDOWS_1252.decode(bytes).0.into_owned()
}

fn inspect_object(
    report: &mut Report, source: &str, object: &Object,
    attachments: &mut BTreeSet<ObjectId>, depth: u8,
) {
    if depth > 24 {
        report.limitations.insert("pdf_depth_limit");
        return;
    }
    match object {
        Object::String(data, _) => report.add(source, &string(data), true),
        Object::Array(items) => {
            for item in items { inspect_object(report, source, item, attachments, depth + 1); }
        }
        Object::Dictionary(dict) | Object::Stream(Stream {dict, ..}) => {
            for (key, value) in dict.iter() {
                let key = key.as_slice();
                if key == b"Contents" && dict.has(b"ByteRange") &&
                    dict.get(b"Type").and_then(Object::as_name).is_ok_and(|v| matches!(v, b"Sig"|b"DocTimeStamp")) {continue;}
                if matches!(key, b"JS"|b"JavaScript"|b"OpenAction"|b"Launch"|b"AA"|b"EmbeddedFiles"|b"URI"|b"SubmitForm"|b"GoToR"|b"RichMedia"|b"XFA"|b"EF")
                    || value.as_name().is_ok_and(|v| matches!(v, b"JavaScript"|b"Launch"|b"SubmitForm"|b"GoToR"|b"RichMedia"|b"EmbeddedFile")) {
                    report.flag(source, "pdf_action_or_reference");
                }
                if key == b"EF" {
                    if let Ok(files) = value.as_dict() {
                        for (_, file) in files.iter() {
                            if let Ok(id) = file.as_reference() { attachments.insert(id); }
                        }
                    } else if let Ok(id) = value.as_reference() {
                        attachments.insert(id);
                    }
                }
                if key == b"F" && value.as_i64().is_ok_and(|v| v & 35 != 0) {
                    report.flag(source, "pdf_hidden_annotation");
                }
                inspect_object(report, source, value, attachments, depth + 1);
            }
        }
        _ => {}
    }
}

fn stream_bytes(report: &mut Report, stream: &Stream) -> Result<Vec<u8>, &'static str> {
    let mut data = Vec::new();
    if !stream.dict.has(b"Filter") {
        report.charge(stream.content.len())?;
        return Ok(stream.content.clone());
    }
    let filters = stream.filters().map_err(|_| "invalid_pdf_filter")?;
    if filters.as_slice() != [b"FlateDecode".as_slice()] || stream.dict.has(b"DecodeParms") {
        return Err("unsupported_pdf_filter");
    }
    flate2::read::ZlibDecoder::new(stream.content.as_slice())
        .take(report.remaining as u64 + 1).read_to_end(&mut data).map_err(|_| "pdf_inflate_error")?;
    report.charge(data.len())?;
    Ok(data)
}

fn inspect_content(report: &mut Report, source: &str, bytes: &[u8]) {
    let Ok(content) = Content::decode(bytes) else {
        report.limitations.insert("unparsed_pdf_stream");
        return;
    };
    let mut text = String::new();
    for op in content.operations {
        let last = op.operands.last();
        match op.operator.as_str() {
            "Tr" if last.and_then(|v| v.as_i64().ok()).is_some_and(|v| matches!(v, 3 | 7)) => {
                report.flag(source, "pdf_invisible_text");
            }
            "Tf" if last.and_then(|v| v.as_float().ok()).is_some_and(|v| v.abs() <= 2.0) => {
                report.flag(source, "tiny_text");
            }
            "Tj" | "TJ" | "'" | "\"" => {
                if let Some(value) = last {
                    let pieces = value.as_array().map(Vec::as_slice).unwrap_or_else(|_| std::slice::from_ref(value));
                    for item in pieces {
                        if let Ok(raw) = item.as_str() { text.push_str(&string(raw)); }
                    }
                }
            }
            "ET" | "Td" | "TD" | "T*" => text.push('\n'),
            _ => {}
        }
    }
    if !text.trim().is_empty() {report.add(source, &text, false);}
}

pub(super) fn read(report: &mut Report, bytes: &[u8]) -> Result<(), &'static str> {
    report.format = "pdf";
    // lopdf may try an empty password at load time. Stop before loading on
    // any matching raw or hex-escaped PDF name, even in an ambiguous file.
    if super::indicators::pdf_encryption_marker(bytes) {
        report.protected("PDF /Encrypt");
        return Ok(());
    }
    let doc = Document::load_mem(bytes).map_err(|_| "invalid_pdf")?;
    if doc.is_encrypted() {
        report.protected("PDF /Encrypt");
        return Ok(());
    }
    inspect_document(report, bytes, &doc)
}

pub(super) fn inspect_document(report: &mut Report, bytes: &[u8], doc: &Document) -> Result<(), &'static str> {
    let first_finding = report.findings.len();
    if doc.objects.len() > 10000 {return Err("object_limit");}
    report.limitations.insert("pdf_text_layer_only");
    if bytes.windows(5).filter(|w| *w == b"%%EOF").take(2).count() > 1 {
        report.flag("file", "pdf_multiple_revisions");
        report.limitations.insert("pdf_prior_revisions_unverified");
    }
    let mut attachments = BTreeSet::new();
    for (id, object) in &doc.objects {
        inspect_object(report, &format!("object {}", id.0), object, &mut attachments, 0);
    }
    for id in attachments.clone() {
        if let Ok(dict) = doc.get_dictionary(id) {
            for (_, value) in dict.iter() {
                if let Ok(target) = value.as_reference() {attachments.insert(target);}
            }
        }
    }
    let pages = doc.get_pages();
    if pages.len() > 256 {return Err("page_limit");}
    let mut page_streams = BTreeSet::new();
    let mut page_count = 0usize;
    for &id in pages.values() {
        for stream in doc.get_page_contents(id) {
            page_count += 1;
            if page_count > 4096 {return Err("pdf_stream_limit");}
            let resolved = doc.dereference(&Object::Reference(stream)).ok().and_then(|(id, _)| id).unwrap_or(stream);
            if !page_streams.insert(resolved) {
                report.limitations.insert("pdf_repeated_content");
            }
        }
    }
    let mut safe_page_decode = !report.limitations.contains("pdf_repeated_content");
    for (id, object) in &doc.objects {
        let Ok(stream) = object.as_stream() else {continue};
        let source = format!("object {}", id.0);
        let kind = stream.dict.get(b"Type").and_then(Object::as_name).unwrap_or_default();
        let subtype = stream.dict.get(b"Subtype").and_then(Object::as_name).unwrap_or_default();
        let embedded = attachments.contains(id) || kind == b"EmbeddedFile";
        if embedded {report.flag(&source, "active_or_embedded_content");}
        let data = match stream_bytes(report, stream) {
            Ok(data) => data,
            Err("expansion_limit") => return Err("expansion_limit"),
            Err(_) => {
                report.limitations.insert("unreadable_pdf_stream");
                safe_page_decode = false;
                report.part(&source, &stream.content, "encoded_pdf_stream")?;
                binary::strings(report, &source, &stream.content);
                continue;
            }
        };
        report.part(&source, &data, binary::kind(&data))?;
        if embedded {
            binary::inspect(report, &source, &data)?;
        } else if page_streams.contains(id) || subtype == b"Form" {
            inspect_content(report, &source, &data);
        } else if kind == b"Metadata" {
            if let Ok(text) = std::str::from_utf8(&data) {
                report.add(&source, text, true);
            } else {report.limitations.insert("pdf_metadata_encoding");}
        } else if !matches!(kind, b"XRef"|b"ObjStm") {
            binary::inspect(report, &source, &data)?;
        }
    }
    if safe_page_decode {
        for page in pages.keys() {
            let text = doc.extract_text(&[*page]).map_err(|_| "pdf_text_error")?;
            if text.trim().is_empty() {report.limitations.insert("empty_pdf_text_layer");}
            report.add(&format!("page {page}"), &text, false);
        }
    } else {
        report.limitations.insert("pdf_page_decode_skipped");
    }
    if report.compare_revisions {
        super::coverage::pdf(report, bytes, doc, first_finding)?;
    }
    Ok(())
}
