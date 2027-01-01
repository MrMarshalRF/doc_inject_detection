//! Text projection of selected XML parts. The raw scan remains available in Report.text.
use super::Report;
use quick_xml::{Reader, events::Event};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Package {
    shared: Vec<String>,
    sheets: Vec<(String, Vec<Cell>)>,
    slides: BTreeMap<String, String>,
    order: Vec<String>,
    relationships: BTreeMap<String, String>,
    paragraphs: String,
    incomplete: bool,
    total_cells: usize,
}

#[derive(Default)]
struct Cell {
    address: String,
    shared: bool,
    value: String,
    formula: String,
}

impl Package {
    pub fn collect(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str> {
        let worksheet = name.starts_with("xl/worksheets/") && name.ends_with(".xml");
        let shared = name == "xl/sharedStrings.xml";
        let slide = name.starts_with("ppt/slides/slide") && name.ends_with(".xml");
        let order = name == "ppt/presentation.xml";
        let relationships = name == "ppt/_rels/presentation.xml.rels";
        let document = name == "word/document.xml" || name == "content.xml";
        if !(worksheet || shared || slide || order || relationships || document) {return Ok(());}
        let mut reader = Reader::from_reader(data);
        reader.config_mut().expand_empty_elements = true;
        let mut cells = Vec::new();
        let mut cell = Cell::default();
        let mut content = String::new();
        let mut tag = Vec::new();
        let mut in_cell = false;
        loop {
            match reader.read_event().map_err(|_| "invalid_xml")? {
                Event::Eof => break,
                Event::Start(e) => {
                    tag = e.local_name().as_ref().to_vec();
                    if worksheet && tag == b"c" {
                        cell = Cell::default();
                        in_cell = true;
                    }
                    if document && tag == b"tab" {content.push('\t');}
                    if document && matches!(tag.as_slice(), b"br" | b"line-break") {content.push('\n');}
                    let mut rel_id = String::new();
                    let mut target = String::new();
                    for attr in e.attributes() {
                        let attr = attr.map_err(|_| "invalid_attribute")?;
                        let value = attr.unescape_value().map_err(|_| "invalid_attribute")?;
                        match (tag.as_slice(), attr.key.as_ref()) {
                            (b"c", b"r") => cell.address = value.into_owned(),
                            (b"c", b"t") => cell.shared = value == "s",
                            (b"sldId", b"r:id") if order => self.order.push(value.into_owned()),
                            (b"Relationship", b"Id") => rel_id = value.into_owned(),
                            (b"Relationship", b"Target") => target = value.into_owned(),
                            _ => {}
                        }
                    }
                    if relationships && !rel_id.is_empty() {
                        let path = if target.starts_with('/') {target.trim_start_matches('/').to_owned()} else {format!("ppt/{target}")};
                        if self.relationships.insert(rel_id, path).is_some() {self.incomplete = true;}
                    }
                }
                Event::Text(t) => {
                    let value = t.decode().map_err(|_| "xml_encoding")?;
                    if worksheet && in_cell {
                        match tag.as_slice() {
                            b"v" | b"t" => cell.value.push_str(&value),
                            b"f" => cell.formula.push_str(&value),
                            _ => {}
                        }
                    } else if (shared && tag == b"t") || slide || document {
                        content.push_str(&value);
                    }
                }
                Event::CData(t) => {
                    let value = t.decode().map_err(|_| "xml_encoding")?;
                    if worksheet && in_cell {
                        if tag == b"f" {cell.formula.push_str(&value);} else {cell.value.push_str(&value);}
                    } else if (shared && tag == b"t") || slide || document {
                        content.push_str(&value);
                    }
                }
                Event::GeneralRef(r) => {
                    let entity = format!("&{};", r.decode().map_err(|_| "xml_encoding")?);
                    let value = quick_xml::escape::unescape(&entity).map_err(|_| "invalid_reference")?;
                    if worksheet && in_cell {
                        if tag == b"f" {cell.formula.push_str(&value);} else {cell.value.push_str(&value);}
                    } else {content.push_str(&value);}
                }
                Event::End(e) => {
                    match e.local_name().as_ref() {
                        b"si" if shared => {
                            if self.shared.len() >= 65536 {return Err("shared_string_limit");}
                            self.shared.push(std::mem::take(&mut content));
                        }
                        b"c" if worksheet => {
                            self.total_cells += 1;
                            if self.total_cells > 65536 {return Err("cell_limit");}
                            cells.push(std::mem::take(&mut cell));
                            in_cell = false;
                        }
                        b"p" | b"row" | b"tr" | b"table-row" if document || slide => content.push('\n'),
                        b"tc" | b"table-cell" if document => content.push('\t'),
                        _ => {}
                    }
                    tag.clear();
                }
                _ => {}
            }
        }
        if worksheet { self.sheets.push((name.to_owned(), cells)); }
        if slide { self.slides.insert(name.to_owned(), content.clone()); }
        if document {self.paragraphs.push_str(&content);}
        Ok(())
    }

    pub fn finish(mut self, report: &mut Report) -> Result<(), &'static str> {
        if !self.paragraphs.is_empty() {
            report.add("body#paragraphs", &self.paragraphs, false);
        }
        for (name, cells) in self.sheets {
            for cell in cells {
                if cell.address.len() > 32 {return Err("cell_address_limit");}
                let source = format!("{name}#{}", cell.address);
                if !cell.formula.is_empty() {
                    super::indicators::active(report, &source, &cell.formula);
                    report.add(&source, &cell.formula, false);
                }
                if cell.shared {
                    if let Some(value) = cell.value.trim().parse::<usize>().ok().and_then(|i| self.shared.get(i)) {
                        report.add(&source, value, false);
                    } else {self.incomplete = true;}
                } else {report.add(&source, &cell.value, false);}
            }
        }
        for id in self.order {
            if let Some(path) = self.relationships.get(&id) {
                if let Some(text) = self.slides.remove(path) {
                    report.add(path, &text, false);
                    continue;
                }
            }
            self.incomplete = true;
        }
        if !self.slides.is_empty() {self.incomplete = true;}
        for (name, text) in self.slides {report.add(&name, &text, false);}
        if self.incomplete {report.limitations.insert("unresolved_layout_reference");}
        Ok(())
    }
}
