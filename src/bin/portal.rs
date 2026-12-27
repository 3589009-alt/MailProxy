//! MailProxy Portal: Windows HTTP Server API v2. No password collection.
use anyhow::{Result, bail, ensure};
use std::{
    ffi::{CStr, OsString},
    fs,
    ptr::{null, null_mut},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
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
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, LocalFree},
    Networking::HttpServer::*,
    Security::{Authorization::ConvertSidToStringSidA, *},
};
const NAME: &str = "MailProxyWeb";
static STOP: AtomicBool = AtomicBool::new(false);
fn ok(n: u32) -> Result<()> {
    if n == 0 {
        Ok(())
    } else {
        Err(std::io::Error::from_raw_os_error(n as i32).into())
    }
}
fn log(s: &str) {
    use std::io::Write;
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("web-log/events.log")
    {
        let _ = writeln!(f, "{} {}", chrono::Utc::now(), s);
    }
}
struct User {
    sid: String,
    admin: bool,
}
struct Token(HANDLE);
impl Drop for Token {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
unsafe fn user(req: &HTTP_REQUEST_V2) -> Option<User> {
    unsafe {
        for i in 0..req.RequestInfoCount as usize {
            let info = &*req.pRequestInfo.add(i);
            if info.InfoType != HttpRequestInfoTypeAuth
                || info.pInfo.is_null()
                || info.InfoLength < std::mem::size_of::<HTTP_REQUEST_AUTH_INFO>() as u32
            {
                continue;
            }
            let a = &*(info.pInfo as *const HTTP_REQUEST_AUTH_INFO);
            if a.AuthStatus != HttpAuthStatusSuccess || a.AccessToken.is_null() {
                continue;
            }
            let tok = Token(a.AccessToken);
            let mut buf = [0u64; 256];
            let mut len = 0;
            if GetTokenInformation(tok.0, TokenUser, buf.as_mut_ptr().cast(), 2048, &mut len) == 0 {
                return None;
            }
            let sid = (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid;
            let mut p = null_mut();
            if ConvertSidToStringSidA(sid, &mut p) == 0 {
                return None;
            }
            let s = CStr::from_ptr(p.cast()).to_string_lossy().to_string();
            LocalFree(p.cast());
            let mut group = [0u32; 32];
            let mut size = 128;
            let mut member = 0;
            let admin = CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                null_mut(),
                group.as_mut_ptr().cast(),
                &mut size,
            ) != 0
                && CheckTokenMembership(tok.0, group.as_ptr() as _, &mut member) != 0
                && member != 0;
            if !s.starts_with("S-1-") || s == "S-1-5-7" {
                return None;
            }
            return Some(User { sid: s, admin });
        }
        None
    }
}
fn header(s: &str) -> HTTP_KNOWN_HEADER {
    HTTP_KNOWN_HEADER {
        RawValueLength: s.len() as u16,
        pRawValue: s.as_ptr(),
    }
}
fn extra(n: &str, v: &str) -> HTTP_UNKNOWN_HEADER {
    HTTP_UNKNOWN_HEADER {
        NameLength: n.len() as _,
        pName: n.as_ptr(),
        RawValueLength: v.len() as _,
        pRawValue: v.as_ptr(),
    }
}
unsafe fn respond(q: HANDLE, id: u64, status: u16, body: &str, mime: &str) -> Result<()> {
    unsafe {
        let mut r = HTTP_RESPONSE_V2::default();
        let b = &mut r.Base;
        b.Version.MajorVersion = 1;
        b.Version.MinorVersion = 1;
        b.StatusCode = status;
        let reason = match status {
            200 => "OK",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            _ => "Error",
        };
        b.pReason = reason.as_ptr();
        b.ReasonLength = reason.len() as _;
        let length = body.len().to_string();
        let h = &mut b.Headers.KnownHeaders;
        h[HttpHeaderContentLength as usize] = header(&length);
        h[HttpHeaderContentType as usize] = header(mime);
        h[HttpHeaderCacheControl as usize] = header("private, no-store");
        if status == 401 {
            h[HttpHeaderWwwAuthenticate as usize] = header("Negotiate")
        }
        let mut more = [
            extra("X-Content-Type-Options", "nosniff"),
            extra(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            ),
            extra("Referrer-Policy", "no-referrer"),
        ];
        b.Headers.UnknownHeaderCount = more.len() as _;
        b.Headers.pUnknownHeaders = more.as_mut_ptr();
        let mut chunk = HTTP_DATA_CHUNK::default();
        chunk.DataChunkType = HttpDataChunkFromMemory;
        chunk.Anonymous.FromMemory = HTTP_DATA_CHUNK_0_0 {
            pBuffer: body.as_ptr() as _,
            BufferLength: body.len() as _,
        };
        b.EntityChunkCount = 1;
        b.pEntityChunks = &mut chunk;
        let mut sent = 0;
        ok(HttpSendHttpResponse(
            q,
            id,
            0,
            &r,
            null(),
            &mut sent,
            null(),
            0,
            null_mut(),
            null(),
        ))
    }
}
const HTML: &str = "text/html; charset=utf-8";
fn home(u: &User) -> String {
    let content=fs::read_to_string(format!("reports/{}.html",u.sid)).unwrap_or_else(|_|"<article><b>Записей пока нет</b><p>Здесь появятся письма, принятые MailProxy.</p></article>".into());
    include_str!("../../web/home.html")
        .replace(
            "@ADMIN@",
            if u.admin {
                r#"<a href="/admin">Управление</a>"#
            } else {
                ""
            },
        )
        .replace("@CONTENT@", &content)
}
fn command(path: &str, u: &User) -> Result<()> {
    ensure!(u.admin);
    let mut it = path.split('/');
    ensure!(it.next() == Some("") && it.next() == Some("action"));
    let action = it.next().unwrap_or("");
    ensure!(matches!(
        action,
        "retry" | "release" | "discard" | "deny" | "unlist"
    ));
    let id = uuid::Uuid::parse_str(it.next().unwrap_or(""))?.to_string();
    ensure!(it.next().is_none());
    let p = format!("commands/{}", uuid::Uuid::new_v4());
    let tmp = format!("{p}.tmp");
    fs::write(
        &tmp,
        serde_json::to_vec(&serde_json::json!({"id":id,"action":action,"actor":u.sid}))?,
    )?;
    fs::rename(tmp, format!("{p}.cmd"))?;
    log(&format!("action {} {action} {id}", u.sid));
    Ok(())
}
unsafe fn handle(q: HANDLE, r: &HTTP_REQUEST_V2) -> Result<()> {
    unsafe {
        let b = &r.Base;
        let url = &b.CookedUrl;
        let path = String::from_utf16_lossy(std::slice::from_raw_parts(
            url.pAbsPath,
            url.AbsPathLength as usize / 2,
        ))
        .to_ascii_lowercase();
        let send = |code, text: &str, mime| respond(q, b.RequestId, code, text, mime);
        let Some(u) = user(r) else {
            return send(401, "Windows authentication required", HTML);
        };
        if b.Verb == HttpVerbGET && matches!(path.as_str(), "/" | "/default.aspx" | "/mail") {
            return send(200, &home(&u), HTML);
        }
        if !u.admin {
            log(&format!("403 {}", u.sid));
            return send(403, "Нужна учётная запись администратора R1.", HTML);
        }
        if b.Verb == HttpVerbGET {
            return match path.as_str() {
                "/admin" | "/admin.aspx" => send(200, include_str!("../../web/admin.html"), HTML),
                "/admin.js" => send(
                    200,
                    include_str!("../../web/admin.js"),
                    "text/javascript; charset=utf-8",
                ),
                "/snapshot" => match fs::read_to_string("reports/console.json") {
                    Ok(s) => send(200, &s, "application/json"),
                    _ => send(503, "Нет сводки", HTML),
                },
                _ => send(404, "Not found", HTML),
            };
        }
        if b.Verb == HttpVerbPOST && path.starts_with("/action/") {
            let mut marker = false;
            for i in 0..b.Headers.UnknownHeaderCount as usize {
                let h = &*b.Headers.pUnknownHeaders.add(i);
                if h.NameLength == 11
                    && h.RawValueLength == 1
                    && std::slice::from_raw_parts(h.pName, 11).eq_ignore_ascii_case(b"X-MailProxy")
                    && *h.pRawValue == b'1'
                {
                    marker = true
                }
            }
            if marker && command(&path, &u).is_ok() {
                return send(200, "OK", HTML);
            }
        }
        send(403, "Forbidden", HTML)
    }
}
unsafe fn receiver(q: HANDLE) {
    unsafe {
        let mut buffer = vec![0u64; 16384];
        loop {
            let mut bytes = 0;
            let code = HttpReceiveHttpRequest(
                q,
                0,
                0,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 8) as u32,
                &mut bytes,
                null_mut(),
            );
            if code != 0 {
                if code == 234 {
                    continue;
                }
                break;
            }
            let req = &*(buffer.as_ptr() as *const HTTP_REQUEST_V2);
            if let Err(e) = handle(q, req) {
                log(&format!("HTTP response {e}"))
            }
        }
    }
}
fn run() -> Result<()> {
    unsafe {
        let version = HTTPAPI_VERSION {
            HttpApiMajorVersion: 2,
            HttpApiMinorVersion: 0,
        };
        ok(HttpInitialize(version, HTTP_INITIALIZE_SERVER, null_mut()))?;
        let mut s = 0;
        let mut g = 0;
        let mut q = null_mut();
        ok(HttpCreateServerSession(version, &mut s, 0))?;
        ok(HttpCreateUrlGroup(s, &mut g, 0))?;
        ok(HttpCreateRequestQueue(version, null(), null(), 0, &mut q))?;
        let bind = HTTP_BINDING_INFO {
            Flags: HTTP_PROPERTY_FLAGS { _bitfield: 1 },
            RequestQueueHandle: q,
        };
        ok(HttpSetUrlGroupProperty(
            g,
            HttpServerBindingProperty,
            (&bind as *const HTTP_BINDING_INFO).cast(),
            size_of_val(&bind) as _,
        ))?;
        let mut auth: HTTP_SERVER_AUTHENTICATION_INFO = std::mem::zeroed();
        auth.Flags._bitfield = 1;
        auth.AuthSchemes = HTTP_AUTH_ENABLE_NEGOTIATE;
        ok(HttpSetUrlGroupProperty(
            g,
            HttpServerAuthenticationProperty,
            (&auth as *const HTTP_SERVER_AUTHENTICATION_INFO).cast(),
            size_of_val(&auth) as _,
        ))?;
        let binding = HTTP_CHANNEL_BIND_INFO {
            Hardening: HttpAuthenticationHardeningStrict,
            ..Default::default()
        };
        ok(HttpSetUrlGroupProperty(
            g,
            HttpServerChannelBindProperty,
            (&binding as *const HTTP_CHANNEL_BIND_INFO).cast(),
            size_of_val(&binding) as _,
        ))?;
        let port = fs::read_to_string("web.port")?.trim().parse::<u16>()?;
        ensure!(matches!(port, 8443 | 8444));
        let host = fs::read_to_string("web.host")?;
        let host = host.trim();
        ensure!(!host.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == 46 || b == 45));
        let url = format!("https://{host}:{port}/");
        let w: Vec<u16> = url.encode_utf16().chain([0]).collect();
        ok(HttpAddUrlToUrlGroup(g, w.as_ptr(), 0, 0))?;
        log(&format!("started {url}"));
        let raw = q as usize;
        let (tx, rx) = mpsc::channel();
        for _ in 0..4 {
            let tx = tx.clone();
            thread::spawn(move || {
                receiver(raw as _);
                let _ = tx.send(());
            });
        }
        while !STOP.load(Ordering::Relaxed) {
            if rx.recv_timeout(Duration::from_millis(300)).is_ok() {
                bail!("receiver exited")
            }
        }
        HttpShutdownRequestQueue(q);
        HttpCloseUrlGroup(g);
        HttpCloseServerSession(s);
        HttpCloseRequestQueue(q);
        Ok(())
    }
}
define_windows_service!(start, service);
fn service(_: Vec<OsString>) {
    let Ok(h) = service_control_handler::register(NAME, |c| match c {
        ServiceControl::Stop => {
            STOP.store(true, Ordering::Relaxed);
            Resp::NoError
        }
        ServiceControl::Interrogate => Resp::NoError,
        _ => Resp::NotImplemented,
    }) else {
        return;
    };
    let status = |state, code| {
        let _ = h.set_service_status(ServiceStatus {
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
        });
    };
    status(ServiceState::Running, 0);
    if let Err(e) = run() {
        log(&format!("error {e:#}"));
        status(ServiceState::Stopped, 1)
    } else {
        status(ServiceState::Stopped, 0)
    }
}
fn main() -> Result<()> {
    std::env::set_current_dir(r"C:\MailProxy")?;
    service_dispatcher::start(NAME, start)?;
    Ok(())
}
