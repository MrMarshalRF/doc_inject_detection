//! Bounded PDF stream decoding. Every intermediate result uses the shared
//! expansion budget, including streams in earlier revisions and attachments.
use super::Report;
use lopdf::{Object, Stream};
use std::io::Read;

const LIMIT: &str = "expansion_limit";
const INVALID: &str = "invalid_pdf_stream";

fn space(byte: u8) -> bool {
    matches!(byte, 0 | 9 | 10 | 12 | 13 | 32)
}

fn append(output: &mut Vec<u8>, data: &[u8], limit: usize) -> Result<(), &'static str> {
    if data.len() > limit.saturating_sub(output.len()) {return Err(LIMIT);}
    output.extend_from_slice(data);
    Ok(())
}

fn ascii85(data: &[u8], limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut output = Vec::new();
    let mut input = data.iter().copied().filter(|b| !space(*b));
    let mut value = 0u64;
    let mut count = 0usize;
    loop {
        let ch = input.next().ok_or(INVALID)?;
        match ch {
            b'~' => {
                if input.next() != Some(b'>') || input.next().is_some() || count == 1 {
                    return Err(INVALID);
                }
                if count > 1 {
                    for _ in count..5 {value = value * 85 + 84;}
                    let bytes = u32::try_from(value).map_err(|_| INVALID)?.to_be_bytes();
                    append(&mut output, &bytes[..count-1], limit)?;
                }
                return Ok(output);
            }
            b'z' if count == 0 => append(&mut output, &[0;4], limit)?,
            b'!'..=b'u' => {
                value = value * 85 + u64::from(ch - b'!');
                count += 1;
                if count == 5 {
                    append(&mut output, &u32::try_from(value).map_err(|_| INVALID)?.to_be_bytes(), limit)?;
                    count = 0;
                    value = 0;
                }
            }
            _ => return Err(INVALID),
        }
    }
}

fn ascii_hex(data: &[u8], limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut output = Vec::new();
    let mut high = None;
    let mut input = data.iter().copied().filter(|b| !space(*b));
    while let Some(ch) = input.next() {
        if ch == b'>' {
            if input.next().is_some() {return Err(INVALID);}
            if let Some(n) = high {append(&mut output, &[n << 4], limit)?;}
            return Ok(output);
        }
        let digit = char::from(ch).to_digit(16).ok_or(INVALID)? as u8;
        if let Some(n) = high.take() {append(&mut output, &[n << 4 | digit], limit)?;}
        else {high = Some(digit);}
    }
    Err(INVALID)
}

fn run_length(mut data: &[u8], limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut output = Vec::new();
    while let Some((&head, rest)) = data.split_first() {
        data = rest;
        match head {
            128 if data.is_empty() => return Ok(output),
            128 => return Err(INVALID),
            0..=127 => {
                let len = usize::from(head) + 1;
                append(&mut output, data.get(..len).ok_or(INVALID)?, limit)?;
                data = &data[len..];
            }
            _ => {
                let len = 257 - usize::from(head);
                if len > limit.saturating_sub(output.len()) {return Err(LIMIT);}
                let byte = *data.first().ok_or(INVALID)?;
                output.resize(output.len() + len, byte);
                data = &data[1..];
            }
        }
    }
    Err(INVALID)
}

pub(super) fn decode(report: &mut Report, stream: &Stream) -> Result<Vec<u8>, &'static str> {
    if !stream.dict.has(b"Filter") {
        report.charge(stream.content.len())?;
        return Ok(stream.content.clone());
    }
    let filters = stream.filters().map_err(|_| INVALID)?;
    if filters.is_empty() || filters.len() > 4 {return Err(INVALID);}
    if let Ok(params) = stream.dict.get(b"DecodeParms") {
        let empty = match params {
            Object::Null => true,
            Object::Array(items) => items.len() == filters.len() && items.iter().all(|x| matches!(x, Object::Null)),
            _ => false,
        };
        if !empty {return Err("unsupported_pdf_parameters");}
    }
    let mut stage: Option<Vec<u8>> = None;
    for filter in filters {
        let bytes = stage.as_deref().unwrap_or(stream.content.as_slice());
        let decoded = match filter {
            b"ASCII85Decode" | b"A85" => ascii85(bytes, report.remaining),
            b"ASCIIHexDecode" | b"AHx" => ascii_hex(bytes, report.remaining),
            b"RunLengthDecode" | b"RL" => run_length(bytes, report.remaining),
            b"FlateDecode" | b"Fl" => {
                let mut data = Vec::new();
                let result = flate2::read::ZlibDecoder::new(bytes).take(report.remaining as u64 + 1)
                    .read_to_end(&mut data);
                if result.is_err() {
                    report.charge(data.len())?;
                    return Err(INVALID);
                }
                Ok(data)
            }
            _ => return Err("unsupported_pdf_filter"),
        };
        let decoded = match decoded {
            Ok(data) => data,
            Err(LIMIT) => return Err(LIMIT),
            Err(err) => {
                // Bound discarded output on malformed streams as well.
                let estimate = if matches!(filter, b"RunLengthDecode" | b"RL") {
                    bytes.len().saturating_mul(64)
                } else {bytes.len()};
                report.charge(estimate.min(report.remaining))?;
                return Err(err);
            }
        };
        report.charge(decoded.len())?;
        stage = Some(decoded);
    }
    stage.ok_or(INVALID)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ascii85_boundaries() {
        assert_eq!(ascii85(b"z 87cURD_*#TDfTZ)+T~>", 32).unwrap(), b"\0\0\0\0Hello, world!");
        assert_eq!(ascii85(b"z~>", 3), Err(LIMIT));
        for bad in [b"u~>".as_slice(), b"uuuuu~>", b"!z~>", b"z", b"z~>other"] {
            assert!(ascii85(bad, 128).is_err());
        }
        assert_eq!(ascii_hex(b"41 42 4>", 3).unwrap(), b"AB@");
        assert_eq!(run_length(&[254, b'a', 128], 3).unwrap(), b"aaa");
        assert_eq!(run_length(&[254, b'a', 128], 2), Err(LIMIT));
    }
}
