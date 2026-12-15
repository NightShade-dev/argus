use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

struct Shipper(Child, std::path::PathBuf);

impl Drop for Shipper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = fs::remove_dir_all(&self.1);
    }
}

fn request(
    server: &TcpListener,
    deadline: Instant,
    state: &std::path::Path,
    old: &str,
) -> (TcpStream, String, Vec<u8>) {
    let stream = loop {
        match server.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert_eq!(
                    fs::read_to_string(state).unwrap(),
                    old,
                    "premature checkpoint"
                );
                assert!(Instant::now() < deadline, "timed out waiting for insert");
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("accept: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut reader = BufReader::new(&stream);
    let mut headers = String::new();
    while !headers.ends_with("\r\n\r\n") {
        assert!(reader.read_line(&mut headers).unwrap() > 0);
    }
    let n: usize = headers
        .to_ascii_lowercase()
        .lines()
        .find_map(|s| s.strip_prefix("content-length: "))
        .unwrap()
        .parse()
        .unwrap();
    let mut body = vec![0; n];
    reader.read_exact(&mut body).unwrap();
    (stream, headers, body)
}

fn check_retry(bad_response: &str) {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let addr = server.local_addr().unwrap();
    let dir = std::env::temp_dir().join(format!(
        "shipper-ack-{}-{}",
        std::process::id(),
        addr.port()
    ));
    fs::create_dir(&dir).unwrap();
    let alerts = dir.join("alerts.json");
    let state = dir.join("state.json");
    let row = "{\"timestamp\":\"2026-01-01T00:00:00Z\"}\n";
    fs::write(&alerts, row).unwrap();
    let old = r#"{"inode":0,"offset":0}"#;
    fs::write(&state, old).unwrap();
    let _shipper = Shipper(
        Command::new(env!("CARGO_BIN_EXE_wazuh-shipper"))
            .env_clear()
            .env("ALERTS_FILE", &alerts)
            .env("STATE_FILE", &state)
            .env("CLICKHOUSE_URL", format!("http://{addr}"))
            .env("HEALTH_ADDR", "")
            .env("BATCH_SIZE", "1")
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
        dir,
    );
    let deadline = Instant::now() + Duration::from_secs(8);
    let (mut stream, headers, body) = request(&server, deadline, &state, old);
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nConnection: close\r\n{bad_response}"
    )
    .unwrap();
    drop(stream);
    // Дожидаемся повтора, даже если отказ пришёл после успешного статуса.
    let (mut retry, retry_headers, retry_body) = request(&server, deadline, &state, old);
    assert_eq!(fs::read_to_string(&state).unwrap(), old);
    assert_eq!(body, retry_body);
    assert!(headers.contains("wait_end_of_query=1"));
    assert_eq!(headers.lines().next(), retry_headers.lines().next());
    retry.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nX-ClickHouse-Exception-Code: 0\r\nContent-Length: 0\r\n\r\n").unwrap();
    while fs::read_to_string(&state).unwrap() == old {
        assert!(Instant::now() < deadline, "missing checkpoint after retry");
        thread::sleep(Duration::from_millis(10));
    }
    let checkpoint: serde_json::Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    assert_eq!(checkpoint["offset"], row.len());
}

#[test]
fn exception_header() {
    check_retry("X-ClickHouse-Exception-Code: 241\r\nContent-Length: 0\r\n\r\n");
}

#[test]
fn exception_body() {
    check_retry("Content-Length: 24\r\n\r\nCode: 241. DB::Exception");
}

#[test]
fn truncated_body() {
    check_retry("Content-Length: 100\r\n\r\n ");
}

#[test]
fn oversized_body() {
    check_retry(&format!("Content-Length: 4097\r\n\r\n{}", " ".repeat(4097)));
}
