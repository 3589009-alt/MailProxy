use super::*;
pub fn allowed(c: &Config, ip: IpAddr, port: u16) -> bool {
    ip.is_loopback()
        || c.peers.contains(&ip)
        || match port {
            25 => c.public_25,
            465 => c.public_465,
            587 => c.public_587,
            _ => false,
        }
}
fn tls_required(c: &Config, ip: IpAddr, mode: Mode) -> bool {
    mode == Mode::Submission
        || (!ip.is_loopback() && !(mode == Mode::Mx && c.public_25 && !c.require_tls_25))
}
pub(crate) fn local(c: &Config, s: &str) -> bool {
    s.rsplit_once('@')
        .is_some_and(|(_, d)| c.domains.iter().any(|a| d.eq_ignore_ascii_case(a)))
}
fn mailbox(line: &str, empty: bool) -> Option<String> {
    let s = line.split_once(':')?.1.trim().strip_prefix('<')?;
    let (a, tail) = s.split_once('>')?;
    if !tail.is_empty() && !tail.starts_with(' ') {
        return None;
    }
    if a.is_empty() && empty {
        return Some(String::new());
    }
    if !a.is_ascii()
        || a.len() > 254
        || a.contains(['<', '>', ' ', ':', '\t'])
        || a.parse::<lettre::Address>().is_err()
    {
        return None;
    }
    Some(a.to_string())
}
fn line<R: BufRead>(r: &mut R) -> Result<Vec<u8>> {
    let mut b = vec![];
    r.take(8194).read_until(b'\n', &mut b)?;
    ensure!(
        b.ends_with(b"\r\n") && !b[..b.len() - 2].contains(&13),
        "invalid line"
    );
    b.truncate(b.len() - 2);
    Ok(b)
}
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Plain,
    Mx,
    Submission,
    Implicit,
    Upgraded,
}
fn talk<S: Read + Write>(stream: S, c: &Config, ip: IpAddr, mode: Mode) -> Result<Option<S>> {
    let secure = matches!(mode, Mode::Implicit | Mode::Upgraded);
    let mut io = BufReader::new(stream);
    let mut from = None;
    let mut to = vec![];
    let mut hello = false;
    let mut helo = String::new();
    let begin = std::time::Instant::now();
    macro_rules! reply {
        ($s:expr) => {{
            let out = io.get_mut();
            write!(out, "{}\r\n", $s)?;
            out.flush()?;
        }};
    }
    if mode != Mode::Upgraded {
        reply!(format!("220 {} ESMTP MailProxy", c.host))
    }
    for _ in 0..250 {
        ensure!(begin.elapsed().as_secs() < 600, "timeout");
        let b = line(&mut io)?;
        let cmd = std::str::from_utf8(&b)?;
        let up = cmd.to_ascii_uppercase();
        if up.starts_with("EHLO ") || up.starts_with("HELO ") {
            hello = true;
            helo = cmd
                .split_ascii_whitespace()
                .nth(1)
                .unwrap_or("")
                .chars()
                .take(253)
                .collect();
            from = None;
            to.clear();
            reply!(format!(
                "250-{}\r\n250-SIZE {}\r\n{}250 8BITMIME",
                c.host,
                c.limit,
                if secure { "" } else { "250-STARTTLS\r\n" }
            ))
        } else if up == "STARTTLS" && !secure && hello && from.is_none() {
            ensure!(io.buffer().is_empty());
            reply!("220 Start TLS");
            return Ok(Some(io.into_inner()));
        } else if up == "QUIT" {
            reply!("221 Bye");
            return Ok(None);
        } else if up == "AUTH" || up.starts_with("AUTH ") {
            reply!("502 5.5.1 AUTH disabled")
        } else if up == "NOOP" {
            reply!("250 OK")
        } else if up == "RSET" {
            to.clear();
            from = None;
            reply!("250 Reset")
        } else if !hello {
            reply!("503 EHLO required")
        } else if up.starts_with("MAIL FROM:") && !secure && tls_required(c, ip, mode) {
            reply!("530 5.7.0 STARTTLS required")
        } else if up.starts_with("MAIL FROM:") && from.is_none() {
            if let Some(a) = mailbox(cmd, true) {
                from = Some(a);
                reply!("250 Sender OK")
            } else {
                reply!("501 Invalid sender")
            }
        } else if up.starts_with("RCPT TO:") && from.is_some() {
            let Some(a) = mailbox(cmd, false).map(|s| s.to_ascii_lowercase()) else {
                reply!("501 Invalid address");
                continue;
            };
            if !local(c, &a) {
                reply!("550 5.7.1 Relay denied");
                continue;
            }
            if to.len() >= 50 {
                reply!("452 Too many recipients");
                continue;
            }
            match directory() {
                Ok(d) if d.contains_key(&a) => {
                    if !to.contains(&a) {
                        to.push(a)
                    }
                    reply!("250 Recipient OK")
                }
                Ok(_) => reply!("550 5.1.1 Unknown recipient"),
                Err(_) => reply!("451 Directory unavailable"),
            }
        } else if up == "DATA" && !to.is_empty() {
            reply!("354 End with CRLF.CRLF");
            let mut raw = Vec::new();
            loop {
                ensure!(begin.elapsed().as_secs() < 600);
                let b = line(&mut io)?;
                if b == b"." {
                    break;
                }
                raw.extend_from_slice(b.strip_prefix(b".").unwrap_or(&b));
                raw.extend_from_slice(b"\r\n");
                if raw.len() > c.limit {
                    reply!("552 Message too large");
                    return Ok(None);
                }
            }
            let j = Job {
                id: uuid::Uuid::new_v4().to_string(),
                created: now(),
                ip: ip.to_string(),
                helo: helo.clone(),
                from: from.take().unwrap(),
                to: std::mem::take(&mut to),
                ..Default::default()
            };
            match submit(c, j, &raw) {
                Ok(id) => reply!(format!("250 2.0.0 Stored {id}")),
                Err(e) => {
                    log(format!("intake {e:#}"));
                    reply!("451 4.3.0 Scan or storage unavailable")
                }
            }
        } else {
            reply!("503 Bad sequence or unsupported command")
        }
    }
    reply!("421 Command limit");
    Ok(None)
}
pub fn session(s: TcpStream, c: &Config, tls: &TlsAcceptor) -> Result<()> {
    s.set_nonblocking(false)?;
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    s.set_write_timeout(Some(Duration::from_secs(60)))?;
    let ip = s.peer_addr()?.ip();
    let mode = match s.local_addr()?.port() {
        25 => Mode::Mx,
        465 => Mode::Implicit,
        587 => Mode::Submission,
        _ => Mode::Plain,
    };
    if mode == Mode::Implicit {
        let encrypted = tls
            .accept(s)
            .map_err(|_| anyhow::anyhow!("TLS handshake on 465 failed"))?;
        talk(encrypted, c, ip, mode)?;
    } else if let Some(s) = talk(s, c, ip, mode)? {
        let s = tls.accept(s).map_err(|_| anyhow::anyhow!("TLS failed"))?;
        talk(s, c, ip, Mode::Upgraded)?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mx_isolation() {
        let mut c: Config = serde_json::from_str(include_str!("../config.json")).unwrap();
        let ip = "203.0.113.47".parse().unwrap();
        assert!(!allowed(&c, ip, 25));
        assert!(tls_required(&c, ip, Mode::Mx));
        c.public_25 = true;
        assert!(allowed(&c, ip, 25));
        assert!(!tls_required(&c, ip, Mode::Mx));
        for p in [465, 587, 2526] {
            assert!(!allowed(&c, ip, p));
        }
        assert!(tls_required(&c, ip, Mode::Submission));
        assert!(tls_required(&c, ip, Mode::Plain));
        c.public_465 = true;
        assert!(allowed(&c, ip, 465));
        assert!(!allowed(&c, ip, 587));
        c.public_587 = true;
        assert!(allowed(&c, ip, 587));
        assert!(!allowed(&c, ip, 2526));
        c.require_tls_25 = true;
        assert!(tls_required(&c, ip, Mode::Mx));
    }
    #[test]
    fn addresses() {
        assert_eq!(mailbox("MAIL FROM:<>", true).as_deref(), Some(""));
        assert!(mailbox("RCPT TO:<>", false).is_none());
        assert!(mailbox("RCPT TO:<a@b.ru>", false).is_some());
        assert!(mailbox("RCPT TO:<user@foo.ru>@ext", false).is_none());
    }
    #[test]
    fn crlf() {
        assert!(line(&mut &b"x\n"[..]).is_err());
        assert!(line(&mut &b"x\r.\r\n"[..]).is_err());
        assert_eq!(line(&mut &b"abc\r\n"[..]).unwrap(), b"abc")
    }
    #[test]
    fn safe_html() {
        assert_eq!(escape("<a&>"), "&lt;a&amp;&gt;")
    }
    #[test]
    fn domain() {
        let c: Config = serde_json::from_str(include_str!("../config.json")).unwrap();
        assert!(local(&c, "a@example.org"));
        assert!(!local(&c, "a@notexample.org"));
        assert!(!local(&c, "a@example.org.example"));
        let mut j = Job::default();
        grade(&c, &mut j, "GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL", false);
        assert!(j.score >= c.threshold)
    }
}
