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
    role: &'static str,
}
fn valid_role_sid(s: &str) -> bool {
    let Some(tail) = s.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let mut parts = tail.split('-');
    (0..4).all(|_| {
        parts
            .next()
            .is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u32>().is_ok())
    }) && parts.next().is_none()
}

fn directory_member(group: &str, user: &str, domain_admin: bool) -> bool {
    use windows_sys::Win32::Networking::Ldap::*;
    if !valid_role_sid(group) || !valid_role_sid(user) {
        return false;
    }
    let wide = |s: String| s.encode_utf16().chain([0]).collect::<Vec<_>>();
    let base = wide(format!("<SID={}>", if domain_admin { user } else { group }));
    let filter = if domain_admin {
        if !group.ends_with("-512")
            || group.rsplit_once('-').map(|x| x.0) != user.rsplit_once('-').map(|x| x.0)
        {
            return false;
        }
        wide(format!(
            "(&(objectClass=user)(|(primaryGroupID=512)(memberOf:1.2.840.113556.1.4.1941:=<SID={group}>)))"
        ))
    } else {
        wide(format!(
            "(&(objectClass=group)(groupType:1.2.840.113556.1.4.803:=2147483648)(member=<SID={user}>))"
        ))
    };
    let no_attrs = wide("1.1".into());
    let attrs = [no_attrs.as_ptr(), null()];
    // Winldap.h: LDAP_AUTH_NEGOTIATE, LDAP_OPT_ON. Use the service's own SSPI credentials.
    const NEGOTIATE: u32 = 0x486;
    unsafe {
        let ld = ldap_initW(null(), 389);
        if ld.is_null() {
            return false;
        }
        let mut msg = null_mut();
        let mut limit = LDAP_TIMEVAL {
            tv_sec: 3,
            tv_usec: 0,
        };
        let version = 3u32;
        let on = 1usize as *const std::ffi::c_void;
        let result = ldap_set_optionW(
            ld,
            LDAP_OPT_PROTOCOL_VERSION as _,
            (&version as *const u32).cast(),
        ) == 0
            && ldap_set_optionW(ld, LDAP_OPT_REFERRALS as _, null()) == 0
            && ldap_set_optionW(ld, LDAP_OPT_SIGN as _, on) == 0
            && ldap_set_optionW(ld, LDAP_OPT_ENCRYPT as _, on) == 0
            && ldap_connect(ld, &mut limit) == 0
            && ldap_bind_sW(ld, null(), null(), NEGOTIATE) == 0
            && ldap_search_stW(
                ld,
                base.as_ptr(),
                0,
                filter.as_ptr(),
                attrs.as_ptr(),
                0,
                &mut limit,
                &mut msg,
            ) == 0
            && !msg.is_null()
            && ldap_count_entries(ld, msg) == 1;
        if !msg.is_null() {
            ldap_msgfree(msg);
        }
        ldap_unbind(ld);
        result
    }
}
fn local_admin(user: &str) -> bool {
    use windows_sys::Win32::NetworkManagement::NetManagement::*;
    if !valid_role_sid(user) {
        return false;
    }
    unsafe {
        let mut builtin = [0u32; 32];
        let mut size = 128;
        if CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            null_mut(),
            builtin.as_mut_ptr().cast(),
            &mut size,
        ) == 0
        {
            return false;
        }
        let mut name = [0u16; 256];
        let mut domain = [0u16; 256];
        let (mut n, mut d, mut kind) = (256, 256, 0);
        if LookupAccountSidW(
            null(),
            builtin.as_mut_ptr().cast(),
            name.as_mut_ptr(),
            &mut n,
            domain.as_mut_ptr(),
            &mut d,
            &mut kind,
        ) == 0
        {
            return false;
        }
        let Ok(value) = std::ffi::CString::new(user) else {
            return false;
        };
        let mut sid = null_mut();
        if Authorization::ConvertStringSidToSidA(value.as_ptr().cast(), &mut sid) == 0 {
            return false;
        }
        let (mut buf, mut read, mut total) = (null_mut(), 0, 0);
        let rc = NetLocalGroupGetMembers(
            null(),
            name.as_ptr(),
            0,
            &mut buf,
            u32::MAX,
            &mut read,
            &mut total,
            null_mut(),
        );
        let mut matched = false;
        if !buf.is_null() {
            if rc == 0 {
                let members = std::slice::from_raw_parts(
                    buf.cast::<LOCALGROUP_MEMBERS_INFO_0>(),
                    read as usize,
                );
                matched = members
                    .iter()
                    .any(|m| !m.lgrmi0_sid.is_null() && EqualSid(m.lgrmi0_sid, sid) != 0);
            }
            NetApiBufferFree(buf.cast());
        }
        LocalFree(sid.cast());
        matched
    }
}
fn role_member(token: HANDLE, user: &str) -> bool {
    let Ok(data) = fs::read_to_string("admin.sid") else {
        return false;
    };
    let s = data.trim();
    if let Some(group) = s.strip_prefix("domain:") {
        return directory_member(group, user, false);
    }
    if !valid_role_sid(s) {
        return false;
    }
    let Ok(name) = std::ffi::CString::new(s) else {
        return false;
    };
    let mut sid = null_mut();
    let mut member = 0;
    unsafe {
        if Authorization::ConvertStringSidToSidA(name.as_ptr().cast(), &mut sid) == 0 {
            return false;
        }
        let result = CheckTokenMembership(token, sid, &mut member) != 0 && member != 0;
        LocalFree(sid.cast());
        result
    }
}
#[test]
fn role_sid_format() {
    assert!(valid_role_sid("S-1-5-21-1-2-3-1001"));
    for s in [
        "",
        "S-1-1-0",
        "S-1-5-32-544",
        "S-1-5-21-1-2-3",
        "S-1-5-21-1-2-3-99999999999",
        "S-1-5-21-1-2-3-4-5",
    ] {
        assert!(!valid_role_sid(s));
    }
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
            let role = if admin {
                "administrator"
            } else if role_member(tok.0, &s) {
                "mailproxy"
            } else if local_admin(&s) {
                "local-admin"
            } else if fs::read_to_string("domain.sid")
                .is_ok_and(|v| directory_member(v.trim(), &s, true))
            {
                "domain-admin"
            } else {
                ""
            };
            return Some(User {
                sid: s,
                admin: !role.is_empty(),
                role,
            });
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
            202 => "Accepted",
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
#[path = "../settings.rs"]
mod settings;
static WRITE_SETTINGS: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn current() -> Result<settings::Record> {
    if let Some(record) = settings::read()? {
        return Ok(record);
    }
    Ok(settings::Record {
        revision: "base".into(),
        values: serde_json::from_slice(&fs::read("config.json")?)?,
    })
}
fn config_json() -> Result<String> {
    let saved = current()?;
    let b = serde_json::to_value(&saved.values)?;
    let applied = fs::read("reports/console.json")
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
    Ok(serde_json::json!({"config":saved,"applied":applied.as_ref().and_then(|v|v.get("revision")),"status":applied.as_ref().map(|v|serde_json::json!({"av":v["av"],"aliases":v["aliases"],"drop":v["drop"],"at":v["at"],"learning":v["learning"]})),
 "host":b["host"],"domains":b["domains"],"listen":b["listen"],"private":b["private_listen"],"stage":b["stage"]}).to_string())
}
fn replace(name: &str, record: &impl serde::Serialize) -> Result<()> {
    let tmp = format!("settings/{}.tmp", uuid::Uuid::new_v4());
    let bytes = serde_json::to_vec_pretty(record)?;
    fs::write(&tmp, bytes)?;
    if let Err(e) = fs::rename(&tmp, format!("settings/{name}.json")) {
        let _ = fs::remove_file(tmp);
        return Err(e.into());
    }
    Ok(())
}
fn store_config(body: &[u8], sid: &str) -> Result<(u16, String)> {
    let Ok(mut next) = serde_json::from_slice::<settings::Record>(body) else {
        return Ok((400, "Проверьте IP-адреса, размер и порт.".into()));
    };
    let _lock = WRITE_SETTINGS
        .lock()
        .map_err(|_| anyhow::anyhow!("settings lock"))?;
    let old = current()?;
    if next.revision != old.revision {
        return Ok((409, "Настройки уже изменились. Обновите страницу.".into()));
    }
    next.values.host.make_ascii_lowercase();
    let mut seen = std::collections::HashSet::new();
    next.values.domains.retain_mut(|d| {
        d.make_ascii_lowercase();
        seen.insert(d.clone())
    });
    for address in next.values.allow.iter_mut().chain(&mut next.values.deny) {
        address.make_ascii_lowercase()
    }
    if let Err(e) = next.values.validate() {
        return Ok((400, e.to_string()));
    }
    let incoming: serde_json::Value = serde_json::from_slice(body)?;
    if [
        "public_25",
        "require_tls_25",
        "public_465",
        "public_587",
        "learning",
        "learning_apply",
    ]
    .iter()
    .any(|k| incoming["values"].get(*k).is_none())
    {
        return Ok((409, "Обновите страницу для настройки доступа SMTP.".into()));
    }
    if !old.values.peers.is_empty() && next.values.peers.is_empty() {
        return Ok((400, "Нельзя удалить все источники SMTP.".into()));
    }
    if old.values == next.values {
        return Ok((200, old.revision));
    }
    if !old.values.extra_ports.is_empty()
        && serde_json::from_slice::<serde_json::Value>(body)?["values"]
            .get("extra_ports")
            .is_none()
    {
        return Ok((409, "Обновите страницу для настройки портов.".into()));
    }
    let endpoints = |v: &settings::Options| -> Result<Vec<std::net::SocketAddr>> {
        let mut all = vec![v.listen];
        if !v.stage {
            all.extend(settings::network(v.private_listen, &v.extra_ports)?);
        }
        Ok(all)
    };
    let active = endpoints(&old.values)?;
    for ep in endpoints(&next.values)? {
        if !active.contains(&ep) && std::net::TcpListener::bind(ep).is_err() {
            return Ok((
                400,
                format!("Адрес {ep} недоступен или порт занят. Настройки не изменены."),
            ));
        }
    }
    next.revision = uuid::Uuid::new_v4().to_string();
    replace("previous", &old)?;
    replace("current", &next)?;
    log(&format!(
        "settings {sid} {} -> {}",
        old.revision, next.revision
    ));
    Ok((200, next.revision))
}
fn server_admin(u: &User) -> bool {
    matches!(u.role, "administrator" | "domain-admin" | "local-admin")
        || local_admin(&u.sid)
        || fs::read_to_string("domain.sid").is_ok_and(|s| directory_member(s.trim(), &u.sid, true))
}
fn job_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit())
}
fn submit_system(u: &User, bytes: &[u8]) -> Result<String> {
    use windows_sys::Win32::Security::Cryptography::*;
    let data: serde_json::Value = serde_json::from_slice(bytes)?;
    let op = data["op"].as_str().unwrap_or("");
    ensure!(matches!(
        op,
        "state" | "dns" | "smtp" | "https" | "import" | "confirm"
    ));
    ensure!(bytes.len() <= 16384 || op == "import");
    let id = uuid::Uuid::new_v4().simple().to_string();
    let mut payload = serde_json::to_vec(
        &serde_json::json!({"sid":u.sid,"id":id,"time":chrono::Utc::now().timestamp(),"data":data}),
    )?;
    let input = CRYPT_INTEGER_BLOB {
        cbData: payload.len() as _,
        pbData: payload.as_mut_ptr(),
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    let encrypted = unsafe {
        ensure!(
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &mut out
            ) != 0
        );
        let buf = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData.cast());
        buf
    };
    payload.fill(0);
    let tmp = format!("system-in/{id}.tmp");
    fs::write(&tmp, encrypted)?;
    fs::rename(tmp, format!("system-in/{id}.job"))?;
    log(&format!("system {} {op} {id}", u.sid));
    Ok(id)
}
#[test]
fn system_paths() {
    assert!(job_id("1234567890abcdef1234567890abcdef"));
    assert!(!job_id("../settings/current.json"));
    assert!(!job_id("1234567890abcdef1234567890abcde/"));
    assert!(!job_id(""));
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
        let feedback = path == "/feedback" && (b.Verb == HttpVerbPOST || b.Verb == HttpVerbGET);
        if feedback
            && (!fs::read_to_string("feedback.sid")
                .is_ok_and(|s| s.trim() == u.sid && s.trim().starts_with("S-1-5-21-"))
                || !current()?.values.learning
                || current()?.values.stage)
        {
            return send(403, "Disabled", HTML);
        }
        if feedback && b.Verb == HttpVerbGET {
            return send(
                200,
                &fs::read_to_string("reports/targets.json")?,
                "application/json",
            );
        }
        if !u.admin && !feedback {
            log(&format!("403 {}", u.sid));
            return send(
                403,
                "Для доступа нужна группа MailProxy Administrators или права администратора сервера либо домена.",
                HTML,
            );
        }
        let sys = path == "/system" || path.starts_with("/system/");
        if sys && !server_admin(&u) {
            return send(
                403,
                "Нужны права администратора сервера или домена.",
                "text/plain; charset=utf-8",
            );
        }
        if b.Verb == HttpVerbGET {
            if let Some(id) = path.strip_prefix("/system/") {
                if !job_id(id) {
                    return send(400, "Invalid id", HTML);
                }
                let mime = "application/json; charset=utf-8";
                let Ok(s) = fs::read_to_string(format!("system-out/{id}.json")) else {
                    return send(202, "{}", mime);
                };
                let v: serde_json::Value = serde_json::from_str(&s)?;
                if v["sid"].as_str() != Some(u.sid.as_str()) {
                    return send(403, "Forbidden", HTML);
                }
                return send(200, &s, mime);
            }
            return match path.as_str() {
                "/settings" => send(200, include_str!("../../web/settings.html"), HTML),
                "/settings.js" => send(
                    200,
                    include_str!("../../web/settings.js"),
                    "text/javascript; charset=utf-8",
                ),
                "/config" => match config_json() {
                    Ok(v) => send(200, &v, "application/json"),
                    Err(e) => {
                        log(&format!("read settings {e}"));
                        send(503, "Ошибка чтения настроек", HTML)
                    }
                },
                "/admin" | "/admin.aspx" => {
                    log(&format!("admin {} role={}", u.sid, u.role));
                    send(200, include_str!("../../web/admin.html"), HTML)
                }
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
        if b.Verb == HttpVerbPOST
            && (feedback || path.starts_with("/action/") || path == "/config" || path == "/system")
        {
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
            if marker && (feedback || path == "/config" || path == "/system") {
                let mime = "text/plain; charset=utf-8";
                let header = &b.Headers.KnownHeaders[HttpHeaderContentLength as usize];
                if header.pRawValue.is_null() {
                    return send(411, "Content-Length required", mime);
                }
                let len = std::str::from_utf8(std::slice::from_raw_parts(
                    header.pRawValue,
                    header.RawValueLength as usize,
                ))
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or_default();
                if sys && len > 1_500_000 {
                    return send(413, "До 1 МиБ на PFX.", mime);
                }
                if len == 0 || (feedback && len > 1_000_000) || (!sys && !feedback && len > 65536) {
                    return send(413, "Допустимо до 64 КБ.", mime);
                }
                let mut bytes = vec![0u8; len];
                let mut offset = 0;
                while offset < len {
                    let mut n = 0;
                    let code = HttpReceiveRequestEntityBody(
                        q,
                        b.RequestId,
                        0,
                        bytes[offset..].as_mut_ptr().cast(),
                        (len - offset) as u32,
                        &mut n,
                        null_mut(),
                    );
                    if code != 0 || n == 0 {
                        return send(400, "Ошибка чтения запроса", mime);
                    }
                    offset += n as usize;
                }
                if feedback {
                    let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                        return send(400, "format", mime);
                    };
                    if !v["labels"].as_object().is_some_and(|o| {
                        o.len() <= 10000
                            && o.iter().all(|(k, x)| {
                                k.len() == 64
                                    && k.bytes().all(|b| b.is_ascii_hexdigit())
                                    && matches!(
                                        x.as_str(),
                                        Some("inbox" | "junk" | "safe" | "blocked" | "reply")
                                    )
                            })
                    }) || ["observed", "folders", "errors"]
                        .iter()
                        .any(|k| v[*k].as_u64().is_none())
                    {
                        return send(400, "invalid feedback", mime);
                    }
                    v = serde_json::json!({"labels":v["labels"],"folders":v["folders"],"errors":v["errors"],"observed":v["observed"],"at":chrono::Utc::now().timestamp()});
                    replace("feedback", &v)?;
                    return send(200, "OK", mime);
                }
                if sys {
                    let result = submit_system(&u, &bytes);
                    bytes.fill(0);
                    return match result {
                        Ok(id) => send(202, &id, mime),
                        Err(_) => send(
                            400,
                            "Не удалось передать запрос. Проверьте параметры и службу управления.",
                            mime,
                        ),
                    };
                }
                return match store_config(&bytes, &u.sid) {
                    Ok((code, msg)) => send(code, &msg, mime),
                    Err(e) => {
                        log(&format!("write settings {e}"));
                        send(500, "Не удалось сохранить настройки.", mime)
                    }
                };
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
        ensure!(
            !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == 46 || b == 45)
        );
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
