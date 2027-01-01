use super::{binary, Report};
use lopdf::{Document, Object, ObjectId, Stream, content::Content};
use std::collections::{BTreeMap, BTreeSet};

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
                if key == b"Contents" && dict.has(b"ByteRange") && value.as_str().is_ok()
                    && (dict.has_type(b"Sig") || dict.has_type(b"DocTimeStamp") || dict.has(b"SubFilter")) {continue;}
                if matches!(key, b"JS" | b"Launch" | b"F" | b"URI") {
                    if let Ok(data) = value.as_str() {
                        super::indicators::active(report, source, &string(data));
                    }
                }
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

fn inspect_content(report: &mut Report, source: &str, bytes: &[u8]) -> Vec<Vec<u8>> {
    let Ok(content) = Content::decode(bytes) else {
        report.limitations.insert("unparsed_pdf_stream");
        report.flag(source, "pdf_unreadable_stream");
        return Vec::new();
    };
    let mut draws = Vec::new();
    let mut text = String::new();
    for op in content.operations {
        let last = op.operands.last();
        match op.operator.as_str() {
            "Do" => {
                if let Some(name) = last.and_then(|v| v.as_name().ok()) {
                    if name.len() <= 256 && draws.len() < 1024 {draws.push(name.to_owned());}
                    else {report.limitations.insert("pdf_link_limit");}
                }
            }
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
    draws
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
        inspect_object(report, &super::pdf_map::label(*id), object, &mut attachments, 0);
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
    let mut page_sources = BTreeMap::new();
    let mut font_streams = BTreeSet::new();
    let mut font_maps = BTreeSet::new();
    for object in doc.objects.values() {
        let Ok(dict) = object.as_dict() else {continue};
        if let Ok((Some(id), _)) = dict.get(b"ToUnicode").and_then(|o| doc.dereference(o)) {
            font_maps.insert(id);
        }
        if !dict.has_type(b"FontDescriptor") {continue;}
        for key in [b"FontFile".as_slice(), b"FontFile2", b"FontFile3"] {
            if let Ok((Some(id), _)) = dict.get(key).and_then(|o| doc.dereference(o)) {
                font_streams.insert(id);
            }
        }
    }
    let mut page_count = 0usize;
    for (&page, &id) in &pages {
        let mut sources = Vec::new();
        for stream in doc.get_page_contents(id) {
            page_count += 1;
            if page_count > 4096 {return Err("pdf_stream_limit");}
            let resolved = doc.dereference(&Object::Reference(stream)).ok().and_then(|(id, _)| id).unwrap_or(stream);
            if !page_streams.insert(resolved) {
                report.limitations.insert("pdf_repeated_content");
            }
            sources.push(resolved);
        }
        page_sources.insert(page, sources);
    }
    let mut decoded = BTreeMap::new();
    let mut draws = BTreeMap::new();
    let structural = super::pdf_map::xrefs(doc, bytes);
    let mut unavailable = BTreeSet::new();
    for (id, object) in &doc.objects {
        let Ok(stream) = object.as_stream() else {continue};
        let source = super::pdf_map::label(*id);
        let kind = stream.dict.get(b"Type").and_then(Object::as_name).unwrap_or_default();
        let subtype = stream.dict.get(b"Subtype").and_then(Object::as_name).unwrap_or_default();
        let embedded = attachments.contains(id) || kind == b"EmbeddedFile";
        if structural.contains(id) && !embedded && !page_streams.contains(id) && subtype != b"Form" {
            report.part(&source, &stream.content, "pdf_xref")?;
            continue;
        }
        if embedded {report.flag(&source, "active_or_embedded_content");}
        let data = match super::pdf_filters::decode(report, stream) {
            Ok(data) => data,
            Err("expansion_limit") => return Err("expansion_limit"),
            Err(_) => {
                report.limitations.insert("unreadable_pdf_stream");
                report.flag(&source, "pdf_unreadable_stream");
                unavailable.insert(*id);
                report.part(&source, &stream.content, "encoded_pdf_stream")?;
                continue;
            }
        };
        let font = (font_streams.contains(id) || font_maps.contains(id)) && !embedded && !page_streams.contains(id) && subtype != b"Form";
        report.part(&source, &data, if font {"pdf_font"} else {binary::kind(&data)})?;
        if font_maps.contains(id) {
            decoded.insert(*id, data.clone());
        }
        if embedded {
            binary::inspect(report, &source, &data)?;
        } else if page_streams.contains(id) || subtype == b"Form" {
            let names = inspect_content(report, &source, &data);
            if !names.is_empty() {draws.insert(*id, names);}
            if page_streams.contains(id) {decoded.insert(*id, data);}
        } else if kind == b"Metadata" {
            if let Ok(text) = std::str::from_utf8(&data) {
                report.add(&source, text, true);
            } else {report.limitations.insert("pdf_metadata_encoding");}
        } else if !font && !(kind == b"ObjStm" && doc.reference_table.entries.values().any(|entry|
            matches!(entry, lopdf::xref::XrefEntry::Compressed {container, ..} if *container == id.0))) {
            binary::inspect(report, &source, &data)?;
        }
    }
    // Extract only from streams already decoded within budget. Do not let the
    // library retry an unsupported filter or read a page stream twice from raw data.
    let mut text_doc = doc.clone();
    for (id, object) in &mut text_doc.objects {
        if let Object::Stream(stream) = object {
            if decoded.contains_key(id) {continue;}
            stream.set_plain_content(Vec::new());
        }
    }
    for (id, data) in decoded {
        if let Some(Object::Stream(stream)) = text_doc.objects.get_mut(&id) {
            stream.set_plain_content(data);
        }
    }
    let mut remaining_page_bytes = super::MAX_EXPANDED;
    for (&page, streams) in &page_sources {
        let source = format!("page {page}");
        let mut length = 0usize;
        for id in streams {
            if unavailable.contains(id) {continue;}
            if let Some(Object::Stream(stream)) = text_doc.objects.get(id) {
                length = length.saturating_add(stream.content.len());
            }
        }
        if length > remaining_page_bytes || streams.iter().any(|id| unavailable.contains(id) || !page_streams.contains(id)
            || !matches!(text_doc.objects.get(id), Some(Object::Stream(_)))) {
            report.limitations.insert("pdf_page_decode_skipped");
            continue;
        }
        remaining_page_bytes -= length;
        let mut text = String::new();
        for chunk in text_doc.extract_text_chunks(&[page]) {
            match chunk {
                Ok(value) if text.len() + value.len() <= super::MAX_TEXT => text.push_str(&value),
                _ => {report.limitations.insert("pdf_page_decode_partial");}
            }
        }
        if text.trim().is_empty() {report.limitations.insert("empty_pdf_text_layer");}
        report.add(&source, &text, false);
    }
    super::pdf_map::build(report, doc, &page_sources, &draws, &structural);
    if report.compare_revisions {
        super::coverage::pdf(report, bytes, doc, first_finding)?;
    }
    Ok(())
}
