use super::{binary, Report};
use std::io::Read;

fn split_zero(bytes: &[u8]) -> Result<(&[u8], &[u8]), &'static str> {
    let at = bytes.iter().position(|b| *b == 0).ok_or("invalid_png_text")?;
    Ok((&bytes[..at], &bytes[at + 1..]))
}

pub(super) fn read(report: &mut Report, source: &str, data: &[u8]) -> Result<(), &'static str> {
    report.limitations.insert("image_metadata_only");
    if binary::kind(data) == "png" {
        let mut rest = &data[8..];
        let mut count = 0;
        while rest.len() >= 12 {
            count += 1;
            if count > 4096 {return Err("image_chunk_limit");}
            let size = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            let end = size.checked_add(12).ok_or("invalid_png")?;
            if end > rest.len() {return Err("invalid_png");}
            let payload = &rest[8..8 + size];
            match &rest[4..8] {
                b"tEXt" => report.add(source, &encoding_rs::WINDOWS_1252.decode(payload).0.replace('\0', ": "), true),
                b"iTXt" | b"zTXt" => {
                    let (key, raw) = split_zero(&payload)?;
                    report.add(source, &String::from_utf8_lossy(key), true);
                    let (compressed, value) = if &rest[4..8] == b"iTXt" {
                        let flag = *raw.first().ok_or("invalid_png_text")?;
                        if flag > 1 || raw.get(1) != Some(&0) {return Err("invalid_png_text");}
                        let (_, rest) = split_zero(&raw[2..])?;
                        let (_, value) = split_zero(&rest)?;
                        (flag == 1, value)
                    } else {
                        if raw.first() != Some(&0) {return Err("invalid_png_text");}
                        (true, &raw[1..])
                    };
                    if compressed {
                        let mut buffer = Vec::new();
                        flate2::read::ZlibDecoder::new(value).take(report.remaining as u64 + 1)
                            .read_to_end(&mut buffer).map_err(|_| "invalid_png_text")?;
                        report.charge(buffer.len())?;
                        report.add(source, &String::from_utf8_lossy(&buffer), true);
                    } else {report.add(source, &String::from_utf8_lossy(value), true);}
                }
                b"eXIf" => binary::strings(report, source, payload),
                b"IEND" => {
                    if end != rest.len() {
                        report.flag(source, "trailing_image_data");
                        binary::strings(report, source, &rest[end..]);
                    }
                    return Ok(());
                }
                _ => {}
            }
            rest = &rest[end..];
        }
        return Err("invalid_png");
    }
    let mut rest = &data[2..];
    for _ in 0..4096 {
        if rest.first() != Some(&0xff) {return Err("invalid_jpeg");}
        while rest.first() == Some(&0xff) {rest = &rest[1..];}
        let marker = *rest.first().ok_or("invalid_jpeg")?;
        if matches!(marker, 0xd9 | 0xda) {return Ok(());}
        let size = usize::from(u16::from_be_bytes(rest.get(1..3).ok_or("invalid_jpeg")?.try_into().unwrap()));
        if size < 2 || rest.len() < size + 1 {return Err("invalid_jpeg");}
        let payload = &rest[3..size+1];
        if marker == 0xfe {
            report.add(source, &String::from_utf8_lossy(payload), true);
        } else if (0xe1..=0xef).contains(&marker) {
            binary::strings(report, source, payload);
        }
        rest = &rest[size + 1..];
    }
    Err("image_chunk_limit")
}
