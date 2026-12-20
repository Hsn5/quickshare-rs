use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use rand::Rng;
use tokio::fs::{self, File};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::session::{make_progress, TransferProgress};

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_TEXT_BYTES: usize = 1024 * 1024;

pub struct QrDropServer {
    stop_tx: watch::Sender<bool>,
    pub local_addr: SocketAddr,
}

impl QrDropServer {
    pub async fn start<F>(
        out_dir: PathBuf,
        display_ip: IpAddr,
        shared_files: Arc<Mutex<Vec<PathBuf>>>,
        on_event: F,
    ) -> Result<(Self, String)>
    where
        F: Fn(String) + Send + Sync + 'static,
    {
        Self::start_with_progress(out_dir, display_ip, shared_files, on_event, |_| {}).await
    }

    pub async fn start_with_progress<F, P>(
        out_dir: PathBuf,
        display_ip: IpAddr,
        shared_files: Arc<Mutex<Vec<PathBuf>>>,
        on_event: F,
        on_progress: P,
    ) -> Result<(Self, String)>
    where
        F: Fn(String) + Send + Sync + 'static,
        P: Fn(Option<TransferProgress>) + Send + Sync + 'static,
    {
        fs::create_dir_all(&out_dir).await?;
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
            .await
            .context("bind QR Drop HTTP listener")?;
        let local_addr = listener.local_addr()?;
        let token: String = rand::thread_rng()
            .sample_iter(&rand::distributions::Alphanumeric)
            .take(12)
            .map(char::from)
            .collect();
        let url = format!("http://{display_ip}:{}/?t={token}", local_addr.port());

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let cb = Arc::new(on_event);
        let prog_cb = Arc::new(on_progress);
        let token_arc = Arc::new(token);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else { break };
                        let out = out_dir.clone();
                        let tok = token_arc.clone();
                        let shared = shared_files.clone();
                        let cb_c = cb.clone();
                        let prog_c = prog_cb.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_http(
                                stream,
                                &out,
                                &tok,
                                &shared,
                                cb_c.as_ref(),
                                prog_c.as_ref(),
                            )
                            .await
                            {
                                warn!("QR Drop request error: {e:#}");
                                prog_c(None);
                            }
                        });
                    }
                }
            }
        });

        Ok((Self { stop_tx, local_addr }, url))
    }

    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }
}

impl Drop for QrDropServer {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn handle_http(
    mut stream: TcpStream,
    out_dir: &Path,
    expected_token: &str,
    shared_files: &Arc<Mutex<Vec<PathBuf>>>,
    on_event: &(dyn Fn(String) + Send + Sync),
    on_progress: &(dyn Fn(Option<TransferProgress>) + Send + Sync),
) -> Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let header_end = loop {
        if let Some(pos) = find_double_crlf(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            write_response(&mut stream, "431 Request Header Fields Too Large", "text/plain", b"Headers too large").await?;
            return Ok(());
        }
        let mut tmp = [0u8; 2048];
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let leftover = &buf[header_end + 4..];

    let mut lines = header_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");

    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let token = query_param(query, "t").unwrap_or_default();
    if token != expected_token {
        write_response(&mut stream, "403 Forbidden", "text/plain", b"Invalid or missing token").await?;
        return Ok(());
    }

    let mut content_length: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }

    match (method, path) {
        ("GET", "/") => {
            let files_snapshot: Vec<String> = shared_files
                .lock()
                .unwrap()
                .iter()
                .map(|p| {
                    p.file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_else(|| "file.bin".to_string())
                })
                .collect();
            let html = build_upload_html(expected_token, &files_snapshot);
            write_response(&mut stream, "200 OK", "text/html; charset=utf-8", html.as_bytes()).await?;
        }
        ("GET", "/download") => {
            let idx = query_param(query, "i")
                .and_then(|s| s.parse::<usize>().ok());
            let file_path = idx.and_then(|i| shared_files.lock().unwrap().get(i).cloned());
            let Some(path) = file_path else {
                write_response(&mut stream, "404 Not Found", "text/plain", b"File not found").await?;
                return Ok(());
            };
            let meta = fs::metadata(&path).await?;
            let fname = path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "download.bin".to_string())
                .replace('"', "_");
            let total = meta.len();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"{fname}\"\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(head.as_bytes()).await?;
            let mut f = File::open(&path).await?;
            let mut chunk = vec![0u8; 64 * 1024];
            let started = Instant::now();
            let mut last_emit = Instant::now() - Duration::from_secs(1);
            let mut sent: u64 = 0;
            loop {
                let n = f.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                stream.write_all(&chunk[..n]).await?;
                sent += n as u64;
                if total > 0 && (last_emit.elapsed() >= Duration::from_millis(100) || sent >= total)
                {
                    on_progress(Some(make_progress(
                        "send",
                        &fname,
                        "QR Drop",
                        sent,
                        total,
                        started,
                    )));
                    last_emit = Instant::now();
                }
            }
            stream.flush().await?;
            on_progress(None);
            on_event(format!("QR Drop sent file to phone: {fname} ({total} bytes)"));
        }
        ("POST", "/upload") => {
            let raw_name = query_param(query, "name").unwrap_or_else(|| "upload.bin".to_string());
            let decoded_name = percent_decode(&raw_name);
            let safe_name = Path::new(&decoded_name)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "upload.bin".to_string());
            let dest = unique_path(out_dir.join(&safe_name));
            let mut file = File::create(&dest).await?;

            let total = content_length as u64;
            let started = Instant::now();
            let mut last_emit = Instant::now() - Duration::from_secs(1);
            let mut received: u64 = 0;

            let mut remaining = content_length;
            let pre = leftover.len().min(remaining);
            if pre > 0 {
                file.write_all(&leftover[..pre]).await?;
                remaining -= pre;
                received += pre as u64;
            }
            let mut chunk = vec![0u8; 64 * 1024];
            while remaining > 0 {
                let to_read = remaining.min(chunk.len());
                let n = stream.read(&mut chunk[..to_read]).await?;
                if n == 0 {
                    on_progress(None);
                    return Err(anyhow!("Unexpected EOF during QR upload"));
                }
                file.write_all(&chunk[..n]).await?;
                remaining -= n;
                received += n as u64;
                if total > 0
                    && (last_emit.elapsed() >= Duration::from_millis(100) || received >= total)
                {
                    on_progress(Some(make_progress(
                        "receive",
                        &safe_name,
                        "QR Drop",
                        received,
                        total,
                        started,
                    )));
                    last_emit = Instant::now();
                }
            }
            file.flush().await?;
            on_progress(None);
            info!("QR Drop saved {} ({content_length} bytes)", dest.display());
            on_event(format!("QR Drop received file: {} ({content_length} bytes)", dest.display()));
            write_response(&mut stream, "200 OK", "text/plain", b"OK").await?;
        }
        ("POST", "/text") => {
            if content_length > MAX_TEXT_BYTES {
                write_response(&mut stream, "413 Payload Too Large", "text/plain", b"Text too large").await?;
                return Ok(());
            }
            let mut body = Vec::with_capacity(content_length);
            let pre = leftover.len().min(content_length);
            body.extend_from_slice(&leftover[..pre]);
            let mut remaining = content_length - pre;
            while remaining > 0 {
                let mut tmp = vec![0u8; remaining.min(8192)];
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Err(anyhow!("Unexpected EOF during QR text"));
                }
                body.extend_from_slice(&tmp[..n]);
                remaining -= n;
            }
            let text = String::from_utf8_lossy(&body).to_string();
            info!("QR Drop received text ({} chars)", text.len());
            on_event(format!("QR Drop received text: {text}"));
            write_response(&mut stream, "200 OK", "text/plain", b"OK").await?;
        }
        _ => {
            write_response(&mut stream, "404 Not Found", "text/plain", b"Not Found").await?;
        }
    }
    Ok(())
}

async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn unique_path(path: PathBuf) -> PathBuf {
    if !path.exists() {
        return path;
    }
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let ext = path.extension().map(|e| e.to_string_lossy().to_string());
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    for i in 1..10_000 {
        let name = match &ext {
            Some(e) => format!("{stem} ({i}).{e}"),
            None => format!("{stem} ({i})"),
        };
        let cand = parent.join(name);
        if !cand.exists() {
            return cand;
        }
    }
    path
}

fn build_upload_html(token: &str, shared_files: &[String]) -> String {
    let download_block = if shared_files.is_empty() {
        String::new()
    } else {
        let mut items = String::new();
        for (i, name) in shared_files.iter().enumerate() {
            let esc = name
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            items.push_str(&format!(
                r#"<a class="dl-item" href="/download?t={token}&i={i}"><span>{esc}</span><span class="dl-tag">Download</span></a>"#
            ));
        }
        format!(
            r#"<hr style="border:0;border-top:1px solid #233044;margin:18px 0;"><div style="font-weight:700;margin-bottom:8px;color:#34d399;">Download from PC</div>{items}"#
        )
    };
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>QuickShare RS — QR Drop</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background:#0b0f17; color:#e6edf3; margin:0; padding:20px; }}
  .card {{ max-width:460px; margin:0 auto; background:#131a26; border:1px solid #233044; border-radius:16px; padding:22px; box-shadow:0 12px 32px rgba(0,0,0,0.45); }}
  h2 {{ margin:0 0 4px; color:#2dd4bf; font-size:22px; }}
  .sub {{ color:#8b949e; font-size:13px; margin:0 0 16px; }}
  input[type=file], textarea {{ width:100%; box-sizing:border-box; margin:10px 0; padding:12px; border-radius:10px; border:1px solid #233044; background:#0b0f17; color:#e6edf3; font-size:14px; }}
  button {{ width:100%; padding:13px; border:0; border-radius:10px; background:#2dd4bf; color:#042f2e; font-weight:700; font-size:15px; cursor:pointer; margin-top:6px; }}
  button:disabled {{ opacity:0.5; }}
  .dl-item {{ display:flex; justify-content:space-between; align-items:center; padding:11px 12px; margin:6px 0; border-radius:10px; background:#0b0f17; border:1px solid #233044; color:#e6edf3; text-decoration:none; font-size:14px; }}
  .dl-tag {{ background:#064e3b; color:#34d399; font-weight:700; font-size:12px; padding:4px 9px; border-radius:999px; }}
  .prog-wrap {{ width:100%; height:10px; background:#0b0f17; border-radius:999px; overflow:hidden; margin-top:14px; border:1px solid #233044; display:none; }}
  .prog-bar {{ height:100%; width:0%; background:linear-gradient(90deg, #2dd4bf, #34d399); transition:width 0.1s linear; }}
  .status {{ margin-top:10px; font-size:13px; color:#94a3b8; white-space:pre-wrap; }}
</style>
</head>
<body>
<div class="card">
  <h2>QuickShare RS</h2>
  <p class="sub">Direct local Wi-Fi drop — no account, no cloud.</p>
  <input id="files" type="file" multiple>
  <button id="sendBtn" onclick="sendFiles()">Send Files to PC</button>
  <div id="progWrap" class="prog-wrap"><div id="progBar" class="prog-bar"></div></div>
  <hr style="border:0;border-top:1px solid #233044;margin:18px 0;">
  <textarea id="txt" rows="3" placeholder="Or paste text / URL to send..."></textarea>
  <button onclick="sendText()">Send Text to PC</button>
  {download_block}
  <div id="status" class="status"></div>
</div>
<script>
const TOKEN = "{token}";
const st = document.getElementById('status');
const progWrap = document.getElementById('progWrap');
const progBar = document.getElementById('progBar');

function uploadOne(file, idx, total) {{
  return new Promise((resolve, reject) => {{
    const xhr = new XMLHttpRequest();
    xhr.open('POST', `/upload?t=${{TOKEN}}&name=${{encodeURIComponent(file.name)}}`);
    xhr.upload.onprogress = (e) => {{
      if (e.lengthComputable) {{
        const pct = Math.round((e.loaded / e.total) * 100);
        progBar.style.width = pct + '%';
        const mbDone = (e.loaded / (1024*1024)).toFixed(1);
        const mbTot = (e.total / (1024*1024)).toFixed(1);
        st.textContent = `Uploading (${{idx+1}}/${{total}}): ${{file.name}} — ${{pct}}% (${{mbDone}} / ${{mbTot}} MB)`;
      }}
    }};
    xhr.onload = () => (xhr.status >= 200 && xhr.status < 300) ? resolve() : reject(new Error(xhr.responseText || xhr.statusText));
    xhr.onerror = () => reject(new Error('Network error'));
    xhr.send(file);
  }});
}}

async function sendFiles() {{
  const input = document.getElementById('files');
  if (!input.files.length) {{ st.textContent = 'Pick at least one file.'; return; }}
  const btn = document.getElementById('sendBtn');
  btn.disabled = true;
  progWrap.style.display = 'block';
  progBar.style.width = '0%';
  try {{
    for (let i = 0; i < input.files.length; i++) {{
      await uploadOne(input.files[i], i, input.files.length);
    }}
    progBar.style.width = '100%';
    st.textContent = `Done! Sent ${{input.files.length}} file(s) to PC.`;
    input.value = '';
  }} catch (e) {{
    st.textContent = 'Error: ' + e.message;
  }} finally {{
    btn.disabled = false;
  }}
}}

async function sendText() {{
  const t = document.getElementById('txt').value;
  if (!t) return;
  const res = await fetch(`/text?t=${{TOKEN}}`, {{ method:'POST', body:t }});
  st.textContent = res.ok ? 'Text sent to PC!' : ('Error: ' + await res.text());
  if (res.ok) document.getElementById('txt').value = '';
}}
</script>
</body>
</html>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[tokio::test]
    async fn qr_drop_upload_and_auth_test() {
        let tmp = std::env::temp_dir().join("quickshare_rs_qr_drop_test");
        let _ = std::fs::remove_dir_all(&tmp);
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev_c = events.clone();

        let shared = Arc::new(Mutex::new(Vec::new()));
        let (srv, url) = QrDropServer::start(
            tmp.clone(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            shared.clone(),
            move |msg| ev_c.lock().unwrap().push(msg),
        )
        .await
        .unwrap();

        let token = url.split("t=").nth(1).unwrap().to_string();
        let test_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), srv.local_addr.port());

        // Bad token -> 403
        let mut s_bad = TcpStream::connect(test_addr).await.unwrap();
        s_bad
            .write_all(b"GET /?t=wrong HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp_bad = String::new();
        s_bad.read_to_string(&mut resp_bad).await.unwrap();
        assert!(resp_bad.starts_with("HTTP/1.1 403"));

        // Valid upload -> 200 and exact bytes saved
        let payload = b"hello-from-samsung-camera-qr-drop";
        let req = format!(
            "POST /upload?t={token}&name=photo%201.bin HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            payload.len()
        );
        let mut s_ok = TcpStream::connect(test_addr).await.unwrap();
        s_ok.write_all(req.as_bytes()).await.unwrap();
        s_ok.write_all(payload).await.unwrap();
        let mut resp_ok = String::new();
        s_ok.read_to_string(&mut resp_ok).await.unwrap();
        assert!(resp_ok.starts_with("HTTP/1.1 200"));

        let saved = std::fs::read(tmp.join("photo 1.bin")).unwrap();
        assert_eq!(saved, payload);
        assert_eq!(events.lock().unwrap().len(), 1);

        srv.stop();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
