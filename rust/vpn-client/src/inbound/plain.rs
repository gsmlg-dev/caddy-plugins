//! Send exactly one origin-form HTTP request inside a TCP tunnel. Copying
//! until local EOF would also copy later proxy headers on a pipelined socket.
use crate::transport::Stream;
use anyhow::{Result, bail, ensure};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
};

pub(super) enum Body {
    Length(u64),
    Chunked,
}

pub(super) fn headers(headers: &[httparse::Header<'_>], out: &mut Vec<u8>) -> Result<Body> {
    let mut nominated = Vec::new();
    for header in headers {
        if header.name.eq_ignore_ascii_case("connection")
            || header.name.eq_ignore_ascii_case("proxy-connection")
        {
            nominated.extend(std::str::from_utf8(header.value)?.split(',').map(str::trim));
        }
    }
    let mut body = None;
    for header in headers {
        let name = header.name.to_ascii_lowercase();
        match name.as_str() {
            "content-length" => {
                ensure!(
                    body.is_none() && header.value.iter().all(u8::is_ascii_digit),
                    "invalid HTTP body length"
                );
                body = Some(Body::Length(std::str::from_utf8(header.value)?.parse()?));
            }
            "transfer-encoding" => {
                ensure!(
                    body.is_none() && header.value.eq_ignore_ascii_case(b"chunked"),
                    "invalid HTTP transfer encoding"
                );
                body = Some(Body::Chunked);
            }
            "host" | "connection" | "keep-alive" | "te" | "trailer" | "upgrade" => continue,
            _ if name.starts_with("proxy-")
                || nominated.iter().any(|s| s.eq_ignore_ascii_case(&name)) =>
            {
                continue;
            }
            _ => {}
        }
        out.extend_from_slice(header.name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(header.value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    Ok(body.unwrap_or(Body::Length(0)))
}

pub(super) async fn relay(local: TcpStream, remote: Stream, body: Body) -> Result<()> {
    let (mut source, mut client) = local.into_split();
    let (mut origin, mut dest) = tokio::io::split(remote);
    let upload = async {
        match body {
            Body::Length(n) => copy_exact(&mut source, &mut dest, n).await?,
            Body::Chunked => copy_chunks(&mut source, &mut dest).await?,
        }
        dest.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let download = async {
        tokio::io::copy(&mut origin, &mut client).await?;
        client.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::pin!(download);
    tokio::select! {
        result = &mut download => result,
        result = upload => { result?; download.await }
    }
}

async fn copy_exact(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    n: u64,
) -> Result<()> {
    ensure!(
        tokio::io::copy(&mut reader.take(n), writer).await? == n,
        "short HTTP body"
    );
    Ok(())
}

async fn copy_chunks(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
) -> Result<()> {
    let mut reader = BufReader::new(reader);
    let mut line = Vec::new();
    loop {
        line.clear();
        (&mut reader)
            .take(4096)
            .read_until(b'\n', &mut line)
            .await?;
        let Ok(httparse::Status::Complete((used, n))) = httparse::parse_chunk_size(&line) else {
            bail!("invalid HTTP chunk size");
        };
        ensure!(used == line.len(), "invalid HTTP chunk header");
        if n == 0 {
            // Do not forward unvalidated trailers or a subsequent request.
            writer.write_all(b"0\r\n\r\n").await?;
            return Ok(());
        }
        writer.write_all(format!("{n:x}\r\n").as_bytes()).await?;
        copy_exact(&mut reader, writer, n).await?;
        let mut end = [0; 2];
        reader.read_exact(&mut end).await?;
        ensure!(&end == b"\r\n", "invalid HTTP chunk terminator");
        writer.write_all(&end).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_ambiguous_or_unsupported_http_bodies() {
        let length = httparse::Header {
            name: "Content-Length",
            value: b"2",
        };
        let encoding = httparse::Header {
            name: "Transfer-Encoding",
            value: b"chunked",
        };
        for fields in [
            [length, encoding],
            [encoding, length],
            [length, length],
            [encoding, encoding],
        ] {
            assert!(headers(&fields, &mut vec![]).is_err());
        }
        for invalid in [
            httparse::Header {
                value: b"+2",
                ..length
            },
            httparse::Header {
                value: b"gzip",
                ..encoding
            },
        ] {
            assert!(headers(&[invalid], &mut vec![]).is_err());
        }
    }

    #[tokio::test]
    async fn forwards_one_chunked_body_without_extensions_trailers_or_next_request() {
        let mut input = &b"3;key=value\r\nabc\r\n1\r\nd\r\n0\r\nProxy-Authorization: private\r\n\r\nGET / HTTP/1.1\r\n\r\n"[..];
        let mut output = vec![];
        copy_chunks(&mut input, &mut output).await.unwrap();
        assert_eq!(output, b"3\r\nabc\r\n1\r\nd\r\n0\r\n\r\n");
        for invalid in ["3\r\nab", "1\r\na--", "g\r\n", "0"] {
            assert!(
                copy_chunks(&mut invalid.as_bytes(), &mut vec![])
                    .await
                    .is_err()
            );
        }
    }
}
