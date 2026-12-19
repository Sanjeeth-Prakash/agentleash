#![allow(dead_code)]
use serde_json::Value;
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

/// Path to the compiled `fake_server` example (built by `cargo test`).
pub fn fake_server() -> String {
    // The test binary's location varies by cargo version, so walk up until `examples/fake_server` exists.
    let name = if cfg!(windows) {
        "fake_server.exe"
    } else {
        "fake_server"
    };
    let exe = std::env::current_exe().unwrap();
    for dir in exe.ancestors().skip(1) {
        let p: PathBuf = dir.join("examples").join(name);
        if p.exists() {
            return p.to_string_lossy().into_owned();
        }
    }
    panic!("fake_server example not found above {exe:?}; run `cargo build --examples`");
}

/// Test-side handle on the "client" end of the gateway.
pub struct Client {
    pub reader: BufReader<tokio::io::ReadHalf<DuplexStream>>,
    pub writer: tokio::io::WriteHalf<DuplexStream>,
}

impl Client {
    pub async fn send(&mut self, v: Value) {
        self.writer
            .write_all(format!("{v}\n").as_bytes())
            .await
            .unwrap();
        self.writer.flush().await.unwrap();
    }
    pub async fn recv(&mut self) -> Value {
        let mut line = String::new();
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            self.reader.read_line(&mut line),
        )
        .await
        .expect("timed out waiting for gateway")
        .unwrap();
        assert!(n > 0, "gateway closed the stream");
        serde_json::from_str(&line).unwrap()
    }
}

/// Builds a duplex pair: returns (test-side Client, gateway-side reader, gateway-side writer).
pub fn pair() -> (
    Client,
    BufReader<tokio::io::ReadHalf<DuplexStream>>,
    tokio::io::WriteHalf<DuplexStream>,
) {
    let (test_side, gw_side) = tokio::io::duplex(1 << 20);
    let (tr, tw) = tokio::io::split(test_side);
    let (gr, gw) = tokio::io::split(gw_side);
    (
        Client {
            reader: BufReader::new(tr),
            writer: tw,
        },
        BufReader::new(gr),
        gw,
    )
}
