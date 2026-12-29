use anyhow::{Context, Result, bail, ensure};
use chrono::Utc;
use lettre::{
    SmtpTransport, Transport,
    address::Envelope,
    transport::smtp::client::{Tls, TlsParameters},
};
use mail_parser::{MessageParser, MimeHeaders};
use native_tls::{Identity, TlsAcceptor};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::*},
    },
    thread,
    time::Duration,
};
use windows_service::{
    define_windows_service,
    service::*,
    service_control_handler::{self, ServiceControlHandlerResult as Resp},
    service_dispatcher,
};
mod auth;
mod dashboard;
mod learning;
mod settings;
mod smtp;
static STOP: AtomicBool = AtomicBool::new(false);
static LOG: Mutex<()> = Mutex::new(());
const ROOT: &str = r"C:\MailProxy";
#[derive(Deserialize)]
struct Config {
    listen: String,
    #[serde(default)]
    private_listen: Option<std::net::SocketAddr>,
    #[serde(default)]
    peers: Vec<IpAddr>,
    #[serde(default)]
    extra_ports: Vec<u16>,
    #[serde(default)]
    public_25: bool,
    #[serde(default)]
    require_tls_25: bool,
    #[serde(default)]
    public_465: bool,
    #[serde(default)]
    public_587: bool,
    #[serde(default)]
    learning: bool,
    #[serde(default)]
    learning_apply: bool,
    host: String,
    relay: String,
    relay_name: String,
    port: u16,
    stage: bool,
    domains: Vec<String>,
    limit: usize,
    threshold: u32,
    #[serde(skip)]
    revision: String,
    deny: Vec<String>,
    allow: Vec<String>,
    phrases: Vec<String>,
}
#[derive(Serialize, Deserialize, Clone, Default)]
struct Job {
    id: String,
    created: i64,
    ip: String,
    #[serde(default)]
    helo: String,
    #[serde(default)]
    auth: String,
    from: String,
    to: Vec<String>,
    subject: String,
    score: u32,
    reasons: Vec<String>,
    status: String,
    tries: u32,
    next: i64,
    detail: String,
    #[serde(default)]
    released: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sample: Option<learning::Sample>,
}
type Directory = HashMap<String, String>;
fn now() -> i64 {
    Utc::now().timestamp()
}
fn log(s: impl AsRef<str>) {
    let _g = LOG.lock().unwrap_or_else(|e| e.into_inner());
    if let Ok(mut f) = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(format!("data/{}.log", Utc::now().format("%F")))
    {
        let _ = writeln!(
            f,
            "{} {}",
            Utc::now().to_rfc3339(),
            s.as_ref().replace(['\r', '\n'], " ")
        );
    }
}
fn save(p: &Path, b: &[u8]) -> Result<()> {
    let tmp = p.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    let mut f = fs::File::create_new(&tmp)?;
    f.write_all(b)?;
    f.sync_all()?;
    drop(f);
    fs::rename(tmp, p)?;
    Ok(())
}
fn fresh(p: &str, secs: u64) -> Result<()> {
    ensure!(
        fs::metadata(p)?
            .modified()?
            .elapsed()
            .unwrap_or_default()
            .as_secs()
            < secs,
        "stale {}",
        p
    );
    Ok(())
}
fn directory() -> Result<Directory> {
    fresh("rules/users.json", 86400)?;
    Ok(serde_json::from_slice(&fs::read("rules/users.json")?)?)
}
fn cfg() -> Result<Config> {
    let mut c: Config = serde_json::from_slice(&fs::read("config.json")?)?;
    c.revision = "base".into();
    if let Some(record) = settings::read()? {
        c.revision = record.revision;
        let v = record.values;
        c.host = v.host;
        c.domains = v.domains;
        c.listen = v.listen.to_string();
        c.private_listen = v.private_listen;
        c.extra_ports = v.extra_ports;
        c.public_25 = v.public_25;
        c.require_tls_25 = v.require_tls_25;
        c.public_465 = v.public_465;
        c.public_587 = v.public_587;
        c.learning = v.learning;
        c.learning_apply = v.learning_apply;
        c.stage = v.stage;
        c.relay = v.relay.to_string();
        c.relay_name = v.relay_name;
        c.port = v.port;
        c.limit = v.limit;
        c.threshold = v.threshold;
        c.allow = v.allow;
        c.deny = v.deny;
        c.phrases = v.phrases;
        c.peers = v.peers;
    }
    Ok(c)
}
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
fn jobs() -> Result<Vec<Job>> {
    let mut v = vec![];
    for e in fs::read_dir("data/jobs")? {
        let p = e?.path();
        if p.extension().is_some_and(|x| x == "json") {
            match serde_json::from_slice::<Job>(&fs::read(&p)?) {
                Ok(j) => v.push(j),
                Err(e) => log(format!("invalid metadata {p:?} {e}")),
            }
        }
    }
    Ok(v)
}
fn reports() -> Result<()> {
    let dir = directory()?;
    let mut per: HashMap<String, Vec<String>> = HashMap::new();
    let mut all = jobs()?;
    all.sort_by_key(|j| std::cmp::Reverse(j.created));
    for j in all {
        for rcpt in &j.to {
            let Some(sid) = dir.get(rcpt) else { continue };
            if !sid.starts_with("S-1-")
                || !sid
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
            {
                continue;
            }
            let v = per.entry(sid.clone()).or_default();
            if v.len() >= 500 {
                continue;
            }
            let (state, cl) = match j.status.as_str() {
                "delivered" => ("Передано Exchange", "ok"),
                "held" => ("Карантин", "warn"),
                "stage" => ("Тестовый приём", ""),
                "failed" => ("Не доставлено", "warn"),
                "blocked" => ("Защита вложений", "warn"),
                _ => ("В очереди", ""),
            };
            let time = chrono::DateTime::from_timestamp(j.created, 0)
                .unwrap()
                .with_timezone(&chrono::Local)
                .format("%d.%m.%Y %H:%M")
                .to_string();
            v.push(format!("<article class='{cl}'><header><b>{state}</b><time>{time}</time></header><h2>{}</h2><p>{} → {}</p><p>{}</p><small>SCL MailProxy {} · № {}</small></article>",escape(&j.subject),escape(&j.from),escape(rcpt),escape(&j.reasons.join(" · ")),j.score,j.id));
        }
    }
    for e in fs::read_dir("reports")? {
        let p = e?.path();
        if p.extension().is_some_and(|x| x == "html")
            && !per.contains_key(p.file_stem().unwrap().to_str().unwrap_or(""))
        {
            fs::remove_file(p)?
        }
    }
    for (sid, rows) in per {
        let p = PathBuf::from(format!("reports/{sid}.html"));
        let body = rows.concat();
        if fs::read_to_string(&p).ok().as_ref() != Some(&body) {
            save(&p, body.as_bytes())?
        }
    }
    Ok(())
}
impl Job {
    fn path(&self, ext: &str) -> PathBuf {
        PathBuf::from(format!("data/jobs/{}.{}", self.id, ext))
    }
    fn store(&self) -> Result<()> {
        save(&self.path("json"), &serde_json::to_vec(self)?)?;
        log(format!(
            "{} {} score={} {}",
            self.id, self.status, self.score, self.detail
        ));
        Ok(())
    }
    fn flag(&mut self, n: u32, r: &str) {
        self.score += n;
        self.reasons.push(r.to_string())
    }
}
fn listed(ip: IpAddr) -> Result<bool> {
    fresh("rules/drop.json", 259200)?;
    let mut count = 0;
    let mut hit = false;
    for l in fs::read_to_string("rules/drop.json")?.lines() {
        let r: serde_json::Value = serde_json::from_str(l)?;
        if let Some((addr, n)) = r["cidr"].as_str().and_then(|s| s.split_once('/')) {
            let bits: u32 = n.parse()?;
            ensure!((1..=32).contains(&bits));
            let net = addr.parse::<std::net::Ipv4Addr>()?;
            count += 1;
            if let IpAddr::V4(a) = ip {
                hit |= (u32::from(a) ^ u32::from(net)) >> (32 - bits) == 0
            }
        }
    }
    ensure!(count > 100, "incomplete DROP");
    Ok(hit)
}
fn grade(c: &Config, j: &mut Job, body: &str, drop_hit: bool) {
    let sender = j.from.to_ascii_lowercase();
    let text = format!("{}\n{}", j.subject, body).to_lowercase();
    if drop_hit {
        j.flag(10, "Сеть из Spamhaus DROP")
    }
    if text.contains("gtube-standard-anti-ube-test-email") {
        j.flag(20, "Тест GTUBE")
    }
    if c.deny.contains(&sender) {
        j.flag(10, "Список блокировки")
    }
    if !(c.allow.contains(&sender)
        && j.auth.contains("dmarc=pass")
        && j.auth.starts_with("spf=pass;"))
    {
        if let Some((_, domain)) = sender.rsplit_once('@') {
            if let Ok(list) = fs::read_to_string("rules/disposable.txt") {
                if list.lines().any(|d| {
                    d == domain || domain.strip_suffix(d).is_some_and(|s| s.ends_with('.'))
                }) {
                    j.flag(3, "Домен временной почты")
                }
            }
        }
        for phrase in &c.phrases {
            if text.contains(&phrase.to_lowercase()) {
                j.flag(3, &format!("Правило: {phrase}"))
            }
        }
        if text.matches("http").count() > 15 {
            j.flag(2, "Много ссылок")
        }
        if ["bit.ly/", "tinyurl.com/", "t.co/", "xn--"]
            .iter()
            .any(|s| text.contains(s))
        {
            j.flag(2, "Сокращённая ссылка или IDN")
        }
        if text.contains("password") && text.contains("verify") && text.contains("http") {
            j.flag(4, "Запрос проверки пароля")
        }
        if text.contains("подтвердите") && text.contains("парол") && text.contains("http")
        {
            j.flag(4, "Запрос проверки пароля")
        }
    }
}
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn inspect(c: &Config, j: &mut Job, raw: &[u8]) -> Result<()> {
    fresh("rules/av.ok", 3600)?;
    let dir = Scratch(format!("data/scan/{}", uuid::Uuid::new_v4()).into());
    fs::create_dir(&dir.0)?;
    fs::write(dir.0.join("mail.eml"), raw)?;
    let m = MessageParser::default()
        .parse(raw)
        .context("invalid MIME")?;
    ensure!(m.parts.len() <= 256, "too many parts");
    j.subject = m
        .subject()
        .unwrap_or("(без темы)")
        .chars()
        .filter(|x| !x.is_control())
        .take(200)
        .collect();
    let mut total = 0;
    for (i, part) in m.parts.iter().enumerate() {
        let data = part.contents();
        total += data.len();
        ensure!(total <= c.limit * 3, "expanded MIME");
        let name = part
            .attachment_name()
            .unwrap_or("")
            .trim_end_matches([' ', '.'])
            .to_ascii_lowercase();
        let ext = name
            .rsplit_once('.')
            .map(|x| x.1)
            .filter(|x| x.len() < 12 && x.bytes().all(|b| b.is_ascii_alphanumeric()))
            .unwrap_or("bin");
        if matches!(
            ext,
            "exe"
                | "vbs"
                | "scr"
                | "js"
                | "bat"
                | "cmd"
                | "ps1"
                | "hta"
                | "lnk"
                | "msi"
                | "iso"
                | "com"
                | "jar"
                | "docm"
                | "xlsm"
                | "img"
                | "reg"
        ) || data.starts_with(b"MZ")
        {
            j.flag(20, "Опасный тип вложения")
        }
        if data.starts_with(b"PK\x03\x04") && data.get(6).is_some_and(|n| n & 1 != 0) {
            j.flag(20, "Зашифрованный ZIP")
        }
        if !data.is_empty() {
            fs::write(dir.0.join(format!("part{i}.{ext}")), data)?
        }
    }
    let body = m.body_text(0).unwrap_or_default();
    grade(c, j, &body, listed(j.ip.parse()?)?);
    if dashboard::denied()?.contains(&j.from.to_ascii_lowercase()) {
        j.flag(c.threshold, "Адрес заблокирован в панели")
    }
    let mut proc = Command::new(
        r"C:\ProgramData\Microsoft\Windows Defender\Platform\CurrentVersion\MpCmdRun.exe",
    );
    let result = proc
        .args(["-Scan", "-ScanType", "3", "-File"])
        .arg(
            fs::canonicalize(&dir.0)?
                .to_string_lossy()
                .trim_start_matches(r"\\?\"),
        )
        .arg("-DisableRemediation")
        .output()?;
    match result.status.code() {
        Some(0) => {}
        Some(2) => {
            j.status = "blocked".into();
            j.flag(20, "Defender: угроза или невозможность проверки");
            return Ok(());
        }
        x => bail!(
            "Defender {x:?} {}",
            String::from_utf8_lossy(&result.stdout)
                .chars()
                .take(250)
                .collect::<String>()
        ),
    }
    ensure!(dir.0.join("mail.eml").exists(), "file removed during scan");
    if let Err(e) = learning::analyze(c, j, m.message_id(), &body) {
        log(format!("text analysis skipped {e}"))
    }
    j.status = if j.score >= c.threshold {
        "held"
    } else if c.stage {
        "stage"
    } else {
        "queued"
    }
    .into();
    Ok(())
}
fn submit(c: &Config, mut j: Job, raw: &[u8]) -> Result<String> {
    auth::verify(c, &mut j, raw)?;
    inspect(c, &mut j, raw)?;
    if j.status != "blocked" {
        save(&j.path("eml"), raw)?
    }
    j.store()?;
    Ok(j.id)
}
fn send(c: &Config, j: &mut Job) -> Result<()> {
    ensure!(!c.stage);
    let dir = directory()?;
    ensure!(
        j.to.iter()
            .all(|s| dir.contains_key(s) && smtp::local(c, s)),
        "recipient changed"
    );
    let env = Envelope::new(
        if j.from.is_empty() {
            None
        } else {
            Some(j.from.parse()?)
        },
        j.to.iter()
            .map(|s| s.parse())
            .collect::<std::result::Result<Vec<_>, _>>()?,
    )?;
    let raw = fs::read(j.path("eml"))?;
    forward(c, j, env, raw, TlsParameters::new(c.relay_name.clone())?)
}
fn forward(
    c: &Config,
    j: &mut Job,
    env: Envelope,
    raw: Vec<u8>,
    params: TlsParameters,
) -> Result<()> {
    let smtp = SmtpTransport::builder_dangerous(&c.relay)
        .port(c.port)
        .timeout(Some(Duration::from_secs(60)))
        .tls(Tls::Required(params))
        .build();
    let mut payload = format!(
        "Received: from [{}] by {} with ESMTP id {}; {}\r\nAuthentication-Results: {}; {}\r\n",
        j.ip,
        c.host,
        j.id,
        Utc::now().to_rfc2822(),
        c.host,
        j.auth.split("; policy=").next().unwrap_or("none")
    )
    .into_bytes();
    payload.extend(raw);
    match smtp.send_raw(&env, &payload) {
        Ok(_) => {
            j.status = "delivered".into();
            j.detail.clear()
        }
        Err(e) if e.is_permanent() => {
            j.status = "failed".into();
            j.detail = e.to_string();
            j.reasons.push("Сервер отклонил письмо".into())
        }
        Err(e) => return Err(e.into()),
    };
    Ok(())
}
fn cycle(c: &Config) -> Result<()> {
    if let Err(e) = dashboard::commands() {
        log(format!("commands {e:#}"))
    }
    for mut j in jobs()? {
        if STOP.load(Relaxed) {
            break;
        }
        let age = now() - j.created;
        if j.status == "queued" && j.next <= now() && !c.stage {
            j.tries += 1;
            if let Err(e) = send(c, &mut j) {
                j.detail = e.to_string();
                j.next = now() + (30i64 << j.tries.min(7));
                if age > 432000 {
                    j.status = "failed".into();
                    j.reasons.push("Срок повторов истёк".into())
                }
            }
            j.store()?
        }
        if j.status == "delivered" || age > 14 * 86400 {
            if j.path("eml").exists() {
                fs::remove_file(j.path("eml"))?
            }
        }
        if age > 30 * 86400 {
            fs::remove_file(j.path("json"))?
        }
    }
    dashboard::snapshot(c)?;
    reports()?;
    Ok(())
}
fn admin(action: &str, id: &str) -> Result<()> {
    let id = uuid::Uuid::parse_str(id)?.to_string();
    let mut j: Job = serde_json::from_slice(&fs::read(format!("data/jobs/{id}.json"))?)?;
    ensure!(matches!(j.status.as_str(), "held" | "failed" | "stage"));
    if action == "discard" {
        fs::remove_file(j.path("eml"))?;
        j.status = "blocked".into();
        j.reasons.push("Удалено администратором".into())
    } else {
        let c = cfg()?;
        ensure!(!c.stage, "staging enabled");
        let mut checked = j.clone();
        checked.reasons.clear();
        checked.score = 0;
        inspect(&c, &mut checked, &fs::read(j.path("eml"))?)?;
        ensure!(
            checked.status != "blocked"
                && !checked
                    .reasons
                    .iter()
                    .any(|s| s.contains("вложения") || s.contains("ZIP")),
            "blocked"
        );
        j.status = "queued".into();
        j.next = 0;
        j.released = true;
        j.reasons.push("Выпущено администратором".into())
    }
    j.store()
}
fn bind_all(c: &Config, old: &[Arc<TcpListener>]) -> Result<Vec<Arc<TcpListener>>> {
    let local = c.listen.parse::<std::net::SocketAddr>()?;
    ensure!(
        local.ip().is_loopback() && local.port() != 0,
        "invalid loopback"
    );
    let mut endpoints = vec![local];
    if !c.stage {
        let network = settings::network(c.private_listen, &c.extra_ports)?;
        ensure!(
            network.is_empty() || !c.peers.is_empty(),
            "missing SMTP peers"
        );
        for addr in network {
            ensure!(
                addr.ip().to_string() != c.relay || addr.port() != c.port,
                "delivery loop"
            );
            endpoints.push(addr);
        }
    }
    endpoints
        .into_iter()
        .map(|addr| {
            if let Some(l) = old.iter().find(|l| l.local_addr().ok() == Some(addr)) {
                // Keep the original nonblocking socket across configuration reloads.
                return Ok(Arc::clone(l));
            }
            let l = TcpListener::bind(addr)?;
            l.set_nonblocking(true)?;
            Ok(Arc::new(l))
        })
        .collect()
}
#[test]
fn keep_listener_on_failure() {
    let mut c: Config = serde_json::from_str(include_str!("../config.json")).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    c.listen = l.local_addr().unwrap().to_string();
    l.set_nonblocking(true).unwrap();
    let old = vec![Arc::new(l)];
    let reused = bind_all(&c, &old).unwrap();
    assert!(Arc::ptr_eq(&old[0], &reused[0]));
    assert_eq!(
        reused[0].accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    c.listen = busy.local_addr().unwrap().to_string();
    assert!(bind_all(&c, &old).is_err());
    assert_eq!(
        old[0].local_addr().unwrap(),
        reused[0].local_addr().unwrap()
    );
}
fn run() -> Result<()> {
    let c = Arc::new(cfg()?);
    let mut listeners = bind_all(&c, &[])?;
    let active = Arc::new(std::sync::RwLock::new(c.clone()));
    let worker = active.clone();
    let tls = Arc::new(TlsAcceptor::new(Identity::from_pkcs12(
        &fs::read("rules/server.pfx")?,
        fs::read_to_string("rules/password")?.trim(),
    )?)?);
    log(format!("started {} stage={}", c.listen, c.stage));

    thread::spawn(move || {
        while !STOP.load(Relaxed) {
            if let Err(e) = cycle(&worker.read().unwrap().clone()) {
                log(format!("worker {e:#}"))
            }
            thread::sleep(Duration::from_secs(10))
        }
    });
    let n = Arc::new(AtomicUsize::new(0));
    let sources = Arc::new(Mutex::new(HashMap::<IpAddr, usize>::new()));
    let mut last = std::time::Instant::now();
    let mut failed = false;
    while !STOP.load(Relaxed) {
        if last.elapsed() >= Duration::from_secs(1) {
            last = std::time::Instant::now();
            let update = (|| -> Result<()> {
                let next = cfg()?;
                if next.revision != active.read().unwrap().revision {
                    let ready = bind_all(&next, &listeners)?;
                    listeners = ready;
                    log(format!("applied {}", next.revision));
                    *active.write().unwrap() = Arc::new(next);
                }
                Ok(())
            })();
            match update {
                Ok(()) => failed = false,
                Err(e) => {
                    if !failed {
                        log(format!("reload failed {e:#}"));
                    }
                    failed = true;
                }
            }
        }
        for listener in &listeners {
            match listener.accept() {
                Ok((mut s, remote)) => {
                    let c = active.read().unwrap().clone();
                    let Ok(addr) = s.local_addr() else { continue };
                    if !smtp::allowed(&c, remote.ip(), addr.port()) {
                        continue;
                    }
                    let ip = remote.ip();
                    let mut counts = sources.lock().unwrap();
                    if n.load(Relaxed) >= 12 || counts.get(&ip).copied().unwrap_or_default() >= 4 {
                        if addr.port() == 465 {
                            continue;
                        }
                        let _ = s.write_all(b"421 Busy\r\n");
                        continue;
                    }
                    *counts.entry(ip).or_default() += 1;
                    drop(counts);
                    let sources = sources.clone();
                    let (c, t, n) = (c, tls.clone(), n.clone());
                    n.fetch_add(1, Relaxed);
                    thread::spawn(move || {
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            if let Err(e) = smtp::session(s, &c, &t) {
                                log(format!("smtp {e:#}"))
                            }
                        }));
                        let mut counts = sources.lock().unwrap();
                        if let Some(k) = counts.get_mut(&ip) {
                            *k -= 1;
                            if *k == 0 {
                                counts.remove(&ip);
                            }
                        }
                        n.fetch_sub(1, Relaxed);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        }
        thread::sleep(Duration::from_millis(25))
    }
    Ok(())
}
define_windows_service!(start, service);
fn service(_: Vec<std::ffi::OsString>) {
    if let Err(e) = service_run() {
        log(format!("service {e:#}"))
    }
}
fn service_run() -> Result<()> {
    let h = service_control_handler::register("MailProxy", |ctl| match ctl {
        ServiceControl::Stop => {
            STOP.store(true, Relaxed);
            Resp::NoError
        }
        ServiceControl::Interrogate => Resp::NoError,
        _ => Resp::NotImplemented,
    })?;
    let status = |state, code| {
        h.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        })
    };
    status(ServiceState::Running, 0)?;
    let r = run();
    if let Err(e) = &r {
        log(format!("fatal {e:#}"))
    }
    status(ServiceState::Stopped, if r.is_ok() { 0 } else { 1 })?;
    r
}
fn main() -> Result<()> {
    std::env::set_current_dir(ROOT)?;
    let a: Vec<_> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("loopback") => {
            let mut c = cfg()?;
            ensure!(
                c.stage && c.listen == "127.0.0.1:2525",
                "local staging only"
            );
            c.relay = "127.0.0.1".into();
            c.port = 2525;
            let cert = lettre::transport::smtp::client::Certificate::from_der(fs::read(
                "rules/server.cer",
            )?)?;
            let tls = TlsParameters::builder("localhost".into())
                .add_root_certificate(cert)
                .build_native()?;
            let env = Envelope::new(
                Some("check@example.org".parse()?),
                vec!["test@example.org".parse()?],
            )?;
            let mut j = Job {
                ip: "127.0.0.1".into(),
                id: uuid::Uuid::new_v4().to_string(),
                ..Default::default()
            };
            forward(&c,&mut j,env,b"From: check@example.org\r\nTo: test@example.org\r\nSubject: MailProxy loopback\r\nContent-Type: multipart/mixed; boundary=example\r\n\r\n--example\r\nContent-Type: text/plain\r\n\r\nLoopback\r\n--example\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=test.txt\r\nContent-Transfer-Encoding: base64\r\n\r\nVGVzdA==\r\n--example--\r\n".to_vec(),tls)?;
            ensure!(j.status == "delivered", "{}", j.detail);
            println!("STARTTLS loopback OK")
        }
        Some("auth-check") => auth::probe()?,
        Some("service") => service_dispatcher::start("MailProxy", start)?,
        Some("run") => run()?,
        Some("release" | "discard") => admin(&a[1], a.get(2).context("UUID required")?)?,
        Some("status") => {
            let c = cfg()?;
            println!(
                "stage={} aliases={} rules={} jobs={}",
                c.stage,
                directory()?.len(),
                listed("127.0.0.1".parse()?).is_ok(),
                jobs()?.len()
            );
            for j in jobs()? {
                println!("{} {} {} {}", j.id, j.status, j.score, j.detail)
            }
        }
        _ => bail!("service | run | status | release UUID | discard UUID"),
    };
    Ok(())
}
