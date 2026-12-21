//! Minimal RFC 6455 WebSocket binary-frame carrier for Cloudflare-fronted WSS.
//!
//! When a firewall blocks the VPS IP/ASN directly on port 443, a Cloudflare-proxied
//! domain (e.g. `edge.kellersystems.dev`) terminates outer TLS at Cloudflare's edge
//! and forwards HTTP/1.1 `Upgrade: websocket` to the VPS origin. Inside those binary
//! WebSocket frames, Vantablack carries ordinary end-to-end encrypted GTF datagrams.

use anyhow::{anyhow, Context, Result};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::front::FRONT_FRAME_MAX;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_HEADER: usize = 8192;

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn accept_key(client_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(client_key.trim().as_bytes());
    hasher.update(WS_GUID.as_bytes());
    base64_encode(&hasher.finalize())
}

async fn read_http_head<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String> {
    let mut buf = Vec::with_capacity(512);
    let mut b = [0u8; 1];
    while buf.len() < MAX_HTTP_HEADER {
        let n = reader.read(&mut b).await.context("ws http head read")?;
        if n == 0 {
            return Err(anyhow!("ws http head closed early"));
        }
        buf.push(b[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return String::from_utf8(buf).context("ws http head not utf-8");
        }
    }
    Err(anyhow!("ws http head exceeded {MAX_HTTP_HEADER} bytes"))
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim());
            }
        }
    }
    None
}

fn query_token(target: &str) -> Option<&str> {
    let (_, query) = target.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "token" {
                return Some(v);
            }
        }
    }
    None
}

/// Server-side RFC 6455 HTTP/1.1 upgrade check.
/// Returns `Ok(true)` when the client upgraded with the matching path and token,
/// or `Ok(false)` after responding with a benign `200 OK` / `404 Not Found`.
pub async fn accept_upgrade<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    expected_path: &str,
    expected_token: &str,
) -> Result<bool> {
    let head = read_http_head(stream).await?;
    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or(target);

    let upgrade = header_value(&head, "Upgrade").unwrap_or("");
    let key = header_value(&head, "Sec-WebSocket-Key");
    let token = header_value(&head, "X-Vanta-Token").or_else(|| query_token(target));

    let valid_upgrade = method.eq_ignore_ascii_case("GET")
        && upgrade.eq_ignore_ascii_case("websocket")
        && key.is_some();
    let valid_auth = path == expected_path && token == Some(expected_token);

    if !valid_upgrade || !valid_auth {
        let resp = if valid_upgrade {
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        } else {
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        };
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.flush().await;
        return Ok(false);
    }

    let accept = accept_key(key.unwrap());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(true)
}

/// Client-side RFC 6455 HTTP/1.1 upgrade over an already-connected TLS stream.
pub async fn client_upgrade<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    path_with_query: &str,
) -> Result<()> {
    let mut key_bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut key_bytes);
    let key = base64_encode(&key_bytes);
    let expected = accept_key(&key);
    let req = format!(
        "GET {path_with_query} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let head = read_http_head(stream).await?;
    let status = head.lines().next().unwrap_or("");
    if !status.contains(" 101 ") {
        return Err(anyhow!("ws upgrade rejected: {status}"));
    }
    match header_value(&head, "Sec-WebSocket-Accept") {
        Some(got) if got == expected => Ok(()),
        Some(got) => Err(anyhow!("ws accept mismatch: {got}")),
        None => Err(anyhow!("ws upgrade missing Sec-WebSocket-Accept")),
    }
}

/// Write a single RFC 6455 binary frame (opcode `0x02`).
/// Clients must pass `mask = true`; servers must pass `mask = false`.
pub async fn write_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    mask: bool,
) -> Result<()> {
    if payload.len() > FRONT_FRAME_MAX {
        return Err(anyhow!("ws frame too large: {} bytes", payload.len()));
    }
    let mut hdr = Vec::with_capacity(14);
    hdr.push(0x82); // FIN=1, opcode=binary
    let mask_bit = if mask { 0x80 } else { 0x00 };
    if payload.len() <= 125 {
        hdr.push(mask_bit | payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        hdr.push(mask_bit | 126);
        hdr.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        hdr.push(mask_bit | 127);
        hdr.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if mask {
        let mut mask_key = [0u8; 4];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut mask_key);
        hdr.extend_from_slice(&mask_key);
        writer.write_all(&hdr).await?;
        let mut masked = payload.to_vec();
        for (i, b) in masked.iter_mut().enumerate() {
            *b ^= mask_key[i & 3];
        }
        writer.write_all(&masked).await?;
    } else {
        writer.write_all(&hdr).await?;
        writer.write_all(payload).await?;
    }
    writer.flush().await?;
    Ok(())
}

/// Read the next RFC 6455 binary message.
/// Handles Ping (skipped), Close (`Ok(None)`), and unmasks masked frames.
pub async fn read_message<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    loop {
        let mut h = [0u8; 2];
        match reader.read_exact(&mut h).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e).context("ws header"),
        }
        let opcode = h[0] & 0x0f;
        let masked = (h[1] & 0x80) != 0;
        let len_code = (h[1] & 0x7f) as usize;
        let len = match len_code {
            0..=125 => len_code,
            126 => {
                let mut ext = [0u8; 2];
                reader.read_exact(&mut ext).await?;
                u16::from_be_bytes(ext) as usize
            }
            _ => {
                let mut ext = [0u8; 8];
                reader.read_exact(&mut ext).await?;
                u64::from_be_bytes(ext) as usize
            }
        };
        if len > FRONT_FRAME_MAX {
            return Err(anyhow!("ws frame length out of range: {len}"));
        }
        let mask_key = if masked {
            let mut k = [0u8; 4];
            reader.read_exact(&mut k).await?;
            Some(k)
        } else {
            None
        };
        let mut data = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut data).await?;
        }
        if let Some(k) = mask_key {
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= k[i & 3];
            }
        }
        match opcode {
            0x08 => return Ok(None), // Close
            0x09 | 0x0a => continue, // Ping / Pong
            0x00..=0x02 => {
                if data.is_empty() {
                    continue;
                }
                return Ok(Some(data));
            }
            _ => continue,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_key_vector() {
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn binary_frame_roundtrip_masked_and_unmasked() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let msg = b"hello-vantablack-wss".to_vec();
        write_message(&mut a, &msg, true).await.unwrap();
        assert_eq!(read_message(&mut b).await.unwrap(), Some(msg.clone()));

        write_message(&mut b, &msg, false).await.unwrap();
        assert_eq!(read_message(&mut a).await.unwrap(), Some(msg));
    }
}
