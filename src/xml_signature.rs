//! Restricted XMLDSig profile. Unsupported canonicalization is never guessed.
use super::signature::{self, Signer};
use base64::{engine::general_purpose::STANDARD, Engine};
use der::Decode;
use roxmltree::{Document, Node, ParsingOptions};
use x509_cert::Certificate;

pub(super) const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub(super) const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
pub(super) const EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

fn element<'a, 'i>(parent: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    let mut children = parent.children().filter(|n| n.has_tag_name((DS, name)));
    let node = children.next()?;
    if children.next().is_some() {return None;}
    Some(node)
}

fn value(node: Node<'_, '_>) -> Option<Vec<u8>> {
    if node.children().any(|n| !n.is_text()) {return None;}
    let encoded = node.children().filter_map(|n| n.text()).flat_map(str::split_ascii_whitespace).collect::<String>();
    if encoded.len() > 128 * 1024 {return None;}
    STANDARD.decode(encoded).ok()
}

pub(super) fn escape(out: &mut String, text: &str, attr: bool) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' if !attr => out.push_str("&gt;"),
            '"' if attr => out.push_str("&quot;"),
            '\r' => out.push_str("&#xD;"),
            '\t' if attr => out.push_str("&#x9;"),
            '\n' if attr => out.push_str("&#xA;"),
            _ => out.push(ch),
        }
    }
}

// Only XMLDSig elements with a stable namespace binding and unqualified
// attributes are supported. Prefixes are preserved, not synthesized.
pub(super) fn canonical(info: Node<'_, '_>, xml: &str, exclusive: bool) -> Option<Vec<u8>> {
    let mut result = String::new();
    let namespaces = |n: Node<'_, '_>| {
        let mut ns = n.namespaces().map(|v| (v.name().unwrap_or_default().to_owned(), v.uri().to_owned())).collect::<Vec<_>>();
        ns.sort();
        ns
    };
    let bindings = namespaces(info);
    if bindings.len() > 32 || info.ancestors().filter(|n| n.is_element()).any(|n| n.attributes().any(|a| a.namespace() == Some("http://www.w3.org/XML/1998/namespace"))) {
        return None;
    }
    let namespace = info.tag_name().namespace();
    let prefix = namespace.and_then(|ns| info.lookup_prefix(ns)).unwrap_or_default();
    if namespace.is_some_and(|ns| bindings.iter().filter(|(_, uri)| uri == ns).count() != 1) {return None;}
    for event in info.descendants() {
        if event.is_element() && (event.tag_name().namespace() != namespace
            || event.namespaces().count() != bindings.len()
            || bindings.iter().any(|(name, uri)| event.lookup_namespace_uri((!name.is_empty()).then_some(name.as_str())) != Some(uri.as_str()))
            || event.attributes().any(|attr| attr.namespace().is_some())) {return None;}
        if event.is_pi() || event.is_comment() {return None;}
    }
    fn write_node(node: Node<'_, '_>, xml: &str, out: &mut String, declarations: &[(String,String)], prefix: &str, depth: usize) -> Option<()> {
        if depth > 64 || out.len() > 1024 * 1024 {return None;}
        if node.is_text() {
            escape(out, node.text()?, false);
            return Some(());
        }
        if !node.is_element() {return None;}
        let raw = xml.get(node.range())?.strip_prefix('<')?;
        let name = raw.split(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>').next()?;
        let expected = if prefix.is_empty() {node.tag_name().name().to_owned()} else {format!("{prefix}:{}", node.tag_name().name())};
        if name != expected {return None;}
        out.push('<');
        out.push_str(name);
        if depth == 0 {
            for (name, uri) in declarations {
                if name == "xml" || uri.is_empty() {continue;}
                out.push_str(" xmlns");
                if !name.is_empty() {out.push(':'); out.push_str(name);}
                out.push_str("=\"");
                escape(out, uri, true);
                out.push('"');
            }
        }
        let mut attrs = node.attributes().collect::<Vec<_>>();
        attrs.sort_by_key(|a| a.name());
        for attr in attrs {
            out.push(' ');
            out.push_str(attr.name());
            out.push_str("=\"");
            escape(out, attr.value(), true);
            out.push('"');
        }
        out.push('>');
        for child in node.children() {write_node(child, xml, out, declarations, prefix, depth + 1)?;}
        out.push_str("</");
        out.push_str(name);
        out.push('>');
        Some(())
    }
    let declarations = bindings.into_iter().filter(|(name, _)| !exclusive || namespace.is_some() && name == prefix).collect::<Vec<_>>();
    write_node(info, xml, &mut result, &declarations, prefix, 0)?;
    Some(result.into_bytes())
}

fn verify_one(node: Node<'_, '_>, xml: &str) -> Option<Signer> {
    if !node.has_tag_name((DS, "Signature")) {return None;}
    let info = element(node, "SignedInfo")?;
    if node.descendants().filter(|n| n.is_element() && n.tag_name().name() == "SignedInfo").count() != 1 {
        return None;
    }
    if info.descendants().any(|n| n.is_element() && n.tag_name().name() == "Reference" && n.parent() != Some(info)) {
        return None;
    }
    let method = element(info, "SignatureMethod")?;
    let canon = element(info, "CanonicalizationMethod")?;
    let mut children = info.children().filter(|n| n.is_element());
    if children.next()? != canon || children.next()? != method || !children.next()?.has_tag_name((DS, "Reference"))
        || children.any(|n| !n.has_tag_name((DS, "Reference"))) {return None;}
    if [method, canon].iter().any(|n| n.children().any(|v| !v.is_text() || !v.text().unwrap_or_default().trim().is_empty())) {
        return Some(Signer::unavailable("unsupported_canonicalization"));
    }
    let exclusive = match canon.attribute("Algorithm")? {
        C14N => false,
        EXCLUSIVE => true,
        _ => return Some(Signer::unavailable("unsupported_canonicalization")),
    };
    let algorithm = match method.attribute("Algorithm")? {
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" => "rsa-sha256",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" => "rsa-sha384",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" => "rsa-sha512",
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" => "ecdsa-sha256-xml",
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384" => "ecdsa-sha384-xml",
        _ => return Some(Signer::unavailable("unsupported_algorithm")),
    };
    let signature = value(element(node, "SignatureValue")?)?;
    let Some(key_info) = element(node, "KeyInfo") else {return Some(Signer::unavailable("certificate_missing"));};
    let Some(x509) = element(key_info, "X509Data") else {return Some(Signer::unavailable("certificate_missing"));};
    let mut certs = x509.children().filter(|n| n.has_tag_name((DS, "X509Certificate")));
    let Some(cert) = certs.next() else {return Some(Signer::unavailable("certificate_missing"));};
    if certs.next().is_some() {return Some(Signer::unavailable("ambiguous_certificate"));}
    let certificate = value(cert)?;
    let Ok(cert) = Certificate::from_der(&certificate) else {return Some(Signer::unavailable("invalid_certificate"));};
    if der::Encode::to_der(&cert).ok()? != certificate {return Some(Signer::unavailable("invalid_certificate"));}
    let Some(bytes) = canonical(info, xml, exclusive) else {return Some(Signer::unavailable("unsupported_canonicalization"));};
    Some(signature::verify(&cert, algorithm, &bytes, &signature))
}

pub(super) fn verify(data: &[u8]) -> Vec<Signer> {
    let Ok(xml) = std::str::from_utf8(data) else {return Vec::new()};
    if xml.matches("xmlns").take(129).count() > 128 {return Vec::new();}
    let options = ParsingOptions { nodes_limit: 16384, ..Default::default() };
    let Ok(doc) = Document::parse_with_options(xml, options) else {return Vec::new()};
    doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == "Signature")
        .take(16).map(|node| verify_one(node, xml).unwrap_or_else(|| Signer::unavailable("invalid_xml_signature"))).collect()
}
