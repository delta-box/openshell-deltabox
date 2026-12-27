// SPDX-License-Identifier: Apache-2.0

//! In-sandbox loopback HTTP/CONNECT capture proxy.
//!
//! Because `OpenShell` does not start a supervisor CONNECT listener for registered
//! external isolation backends, the backend runs a loopback capture proxy that
//! Seatbelt permits as the sole network exit, resolves hostnames via the
//! supervisor's `Mediate` DNS stream, and hands each connection to the
//! supervisor over `SandboxProtocol.Exchange` (`AcceptNetwork`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, warn};

use crate::proto::openshell::sandbox::protocol::v1::{
    BinaryIdentity, DnsQuery, DnsResponse, DnsTransport, dns_response,
};

/// A pending outbound TCP connection waiting for a supervisor `AcceptNetwork`
/// stream to pick it up, evaluate policy, and relay traffic.
pub struct PendingNetworkConnection {
    pub destination: String,
    pub identity: BinaryIdentity,
    pub decision_tx: oneshot::Sender<Result<RelayChannels, String>>,
}

/// Bidirectional byte relay pipes between the capture proxy and an
/// `AcceptNetwork` gRPC stream.
pub struct RelayChannels {
    pub to_supervisor: mpsc::Sender<Vec<u8>>,
    pub from_supervisor: mpsc::Receiver<Vec<u8>>,
}

/// Pending DNS query sent over the `Mediate` stream to the supervisor.
pub struct PendingDnsQuery {
    pub query: DnsQuery,
    pub reply_tx: oneshot::Sender<DnsResponse>,
}

/// Dial a TCP stream and disable Nagle's algorithm (`TCP_NODELAY`), matching
/// `OpenShell`'s `connect_tcp_nodelay_best_effort` convention.
#[allow(clippy::disallowed_methods)]
pub async fn connect_tcp_nodelay_best_effort(addr: &str) -> std::io::Result<TcpStream> {
    let stream = TcpStream::connect(addr).await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Handle to a running loopback capture proxy for one boundary.
pub struct CaptureProxy {
    pub port: u16,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl Drop for CaptureProxy {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl CaptureProxy {
    pub async fn start(
        network_tx: mpsc::Sender<PendingNetworkConnection>,
        dns_tx: mpsc::Sender<PendingDnsQuery>,
        identity_fn: Arc<dyn Fn(SocketAddr) -> BinaryIdentity + Send + Sync>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let next_dns_id = Arc::new(AtomicU64::new(1));

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let _ = stream.set_nodelay(true);
                                let net_tx = network_tx.clone();
                                let dns_tx = dns_tx.clone();
                                let id_fn = Arc::clone(&identity_fn);
                                let dns_id = Arc::clone(&next_dns_id);
                                tokio::spawn(async move {
                                    if let Err(err) = handle_client(stream, peer, net_tx, dns_tx, id_fn, dns_id).await {
                                        debug!("capture proxy connection ended: {err}");
                                    }
                                });
                            }
                            Err(err) => {
                                warn!("capture proxy accept error: {err}");
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            port,
            shutdown_tx: Some(shutdown_tx),
        })
    }
}

async fn handle_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    network_tx: mpsc::Sender<PendingNetworkConnection>,
    dns_tx: mpsc::Sender<PendingDnsQuery>,
    identity_fn: Arc<dyn Fn(SocketAddr) -> BinaryIdentity + Send + Sync>,
    next_dns_id: Arc<AtomicU64>,
) -> Result<(), String> {
    let mut header_buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let split = loop {
        if header_buf.len() > 64 * 1024 {
            return Err("proxy headers exceed 64 KiB".into());
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("read proxy header: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        header_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let head_str = std::str::from_utf8(&header_buf[..split])
        .map_err(|_| "proxy headers not UTF-8".to_string())?;
    let first_line = head_str
        .lines()
        .next()
        .ok_or_else(|| "empty proxy request".to_string())?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();

    let is_connect = method.eq_ignore_ascii_case("CONNECT");
    let (host, port, initial_payload) = if is_connect {
        let (h, p) = split_host_port(target, 443)?;
        let trailing = header_buf[split..].to_vec();
        (h, p, trailing)
    } else {
        let (h, p, rewritten) = rewrite_http_request(head_str, &header_buf[split..])?;
        (h, p, rewritten)
    };

    let identity = identity_fn(peer);

    // Resolve hostnames through supervisor Mediate DNS to get synthetic IP.
    let dest_ip = if let Ok(ip) = host.parse::<IpAddr>() {
        ip
    } else {
        let query_id = next_dns_id.fetch_add(1, Ordering::Relaxed);
        resolve_via_mediate(&dns_tx, query_id, &host, identity.clone()).await?
    };

    let destination = SocketAddr::new(dest_ip, port).to_string();
    let (decision_tx, decision_rx) = oneshot::channel();
    network_tx
        .send(PendingNetworkConnection {
            destination,
            identity,
            decision_tx,
        })
        .await
        .map_err(|_| "network mediation queue closed".to_string())?;

    let relay = match decision_rx.await {
        Ok(Ok(relay)) => relay,
        Ok(Err(reason)) => {
            let _ = stream
                .write_all(
                    format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\n\r\n{}",
                        reason.len(),
                        reason
                    )
                    .as_bytes(),
                )
                .await;
            return Ok(());
        }
        Err(_) => {
            let _ = stream
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        }
    };

    if is_connect {
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| format!("write 200: {e}"))?;
    }

    if !initial_payload.is_empty() && relay.to_supervisor.send(initial_payload).await.is_err() {
        return Ok(());
    }

    let (mut rd, mut wr) = stream.into_split();
    let to_sup = relay.to_supervisor;
    let mut from_sup = relay.from_supervisor;

    let upload = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if to_sup.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let download = tokio::spawn(async move {
        while let Some(chunk) = from_sup.recv().await {
            if chunk.is_empty() {
                continue;
            }
            if wr.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });

    let _ = tokio::join!(upload, download);
    Ok(())
}

async fn resolve_via_mediate(
    dns_tx: &mpsc::Sender<PendingDnsQuery>,
    stream_id: u64,
    host: &str,
    identity: BinaryIdentity,
) -> Result<IpAddr, String> {
    let request_wire = encode_dns_a_query((stream_id & 0xffff) as u16, host)?;
    let (reply_tx, reply_rx) = oneshot::channel();
    dns_tx
        .send(PendingDnsQuery {
            query: DnsQuery {
                stream_id,
                request: request_wire,
                transport: DnsTransport::Udp as i32,
                identity: Some(identity),
                timing: None,
            },
            reply_tx,
        })
        .await
        .map_err(|_| "DNS mediation channel closed".to_string())?;

    let resp = tokio::time::timeout(std::time::Duration::from_secs(10), reply_rx)
        .await
        .map_err(|_| format!("DNS mediation timed out for {host}"))?
        .map_err(|_| format!("DNS mediation dropped for {host}"))?;

    match resp.result {
        Some(dns_response::Result::Response(bytes)) => decode_first_a_record(&bytes)
            .ok_or_else(|| format!("no A record in mediated DNS response for {host}")),
        Some(dns_response::Result::Error(err)) => Err(format!("DNS denied for {host}: {err}")),
        None => Err(format!("empty DNS response for {host}")),
    }
}

fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((host, port_str)) = rest.split_once("]:") {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port in {authority}"))?;
            return Ok((host.to_string(), port));
        }
        if let Some(host) = rest.strip_suffix(']') {
            return Ok((host.to_string(), default_port));
        }
        return Err(format!("invalid IPv6 authority {authority}"));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port in {authority}"))?;
        return Ok((host.to_string(), port));
    }
    Ok((authority.to_string(), default_port))
}

fn rewrite_http_request(head: &str, trailing: &[u8]) -> Result<(String, u16, Vec<u8>), String> {
    let mut lines = head.lines();
    let first = lines
        .next()
        .ok_or_else(|| "empty HTTP request".to_string())?;
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or("HTTP/1.1");

    let rest = target
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported proxy target: {target}"))?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = split_host_port(authority, 80)?;

    let mut out = format!("{method} {path} {version}\r\n");
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, _)) = line.split_once(':')
            && (k.eq_ignore_ascii_case("proxy-connection")
                || k.eq_ignore_ascii_case("proxy-authorization"))
        {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(trailing);
    Ok((host, port, bytes))
}

/// Build a minimal RFC 1035 DNS A query packet.
fn encode_dns_a_query(tx_id: u16, host: &str) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&tx_id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label in {host}"));
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0); // root label
    buf.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(buf)
}

/// Extract the first IPv4 A record from a standard DNS response wire message.
fn decode_first_a_record(packet: &[u8]) -> Option<IpAddr> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut offset = 12;

    for _ in 0..qdcount {
        offset = skip_dns_name(packet, offset)?;
        offset = offset.checked_add(4)?; // QTYPE + QCLASS
        if offset > packet.len() {
            return None;
        }
    }

    for _ in 0..ancount {
        offset = skip_dns_name(packet, offset)?;
        if offset + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > packet.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlength == 4 {
            return Some(IpAddr::V4(Ipv4Addr::new(
                packet[offset],
                packet[offset + 1],
                packet[offset + 2],
                packet[offset + 3],
            )));
        }
        offset += rdlength;
    }
    None
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0;
    loop {
        if offset >= packet.len() || jumps > 16 {
            return None;
        }
        let len = packet[offset];
        if len == 0 {
            return Some(offset + 1);
        }
        if (len & 0xc0) == 0xc0 {
            // Compression pointer (2 bytes).
            return offset.checked_add(2).filter(|&o| o <= packet.len());
        }
        offset = offset.checked_add(1 + len as usize)?;
        jumps += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_a_query_and_response_roundtrip() {
        let q = encode_dns_a_query(0x1234, "api.openai.com").unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);

        // Append a synthetic A answer for 198.18.0.42 using compression pointer 0xc00c.
        let mut resp = q;
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1
        resp[7] = 1; // ANCOUNT=1
        resp.extend_from_slice(&[0xc0, 0x0c]); // pointer to QNAME at offset 12
        resp.extend_from_slice(&1u16.to_be_bytes()); // A
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        resp.extend_from_slice(&[198, 18, 0, 42]);

        let ip = decode_first_a_record(&resp).unwrap();
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(198, 18, 0, 42)));
    }
}
