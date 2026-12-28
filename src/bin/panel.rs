#![windows_subsystem = "windows"]
use std::{
    ptr::{null, null_mut},
    time::Duration,
};
use windows_service::{
    service::{ServiceAccess, ServiceState},
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Gdi::*,
    System::LibraryLoader::GetModuleHandleW,
    UI::{Shell::ShellExecuteW, WindowsAndMessaging::*},
};
fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn msg(t: &str) {
    unsafe {
        MessageBoxW(
            null_mut(),
            w(t).as_ptr(),
            w("MailProxy").as_ptr(),
            MB_ICONINFORMATION,
        );
    }
}
fn launch(op: &str, path: &str, args: &str) {
    unsafe {
        if ShellExecuteW(
            null_mut(),
            w(op).as_ptr(),
            w(path).as_ptr(),
            w(args).as_ptr(),
            null(),
            SW_SHOWNORMAL,
        ) as isize
            <= 32
        {
            msg("Не удалось открыть приложение / Launch cancelled or failed")
        }
    }
}
const SERVICES: [&str; 2] = ["MailProxy", "MailProxyWeb"];
fn service(
    i: usize,
    access: ServiceAccess,
) -> windows_service::Result<windows_service::service::Service> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?
        .open_service(SERVICES[i], access)
}
fn action(id: usize) -> anyhow::Result<()> {
    anyhow::ensure!((10..=15).contains(&id));
    let svc = service(
        (id - 10) / 3,
        ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP,
    )?;
    let op = (id - 10) % 3;
    if op != 0 && svc.query_status()?.current_state != ServiceState::Stopped {
        svc.stop()?;
        for _ in 0..60 {
            if svc.query_status()?.current_state == ServiceState::Stopped {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        anyhow::ensure!(
            svc.query_status()?.current_state == ServiceState::Stopped,
            "Stop timeout"
        );
    }
    if op != 1 && svc.query_status()?.current_state == ServiceState::Stopped {
        svc.start::<&str>(&[])?;
    }
    Ok(())
}
unsafe fn refresh(hwnd: HWND) {
    unsafe {
        for i in 0..2 {
            let state = match service(i, ServiceAccess::QUERY_STATUS).and_then(|s| s.query_status())
            {
                Ok(st) => match st.current_state {
                    ServiceState::Running => "Работает / Running",
                    ServiceState::Stopped => "Остановлена / Stopped",
                    _ => "Изменение / Pending",
                },
                Err(_) => "Недоступна / Unavailable",
            };
            let name = if i == 0 { "SMTP" } else { "HTTPS" };
            SetWindowTextW(
                GetDlgItem(hwnd, 30 + i as i32),
                w(&format!("{name}    ·    {state}")).as_ptr(),
            );
        }
    }
}
unsafe extern "system" fn proc(hwnd: HWND, m: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        match m {
            WM_TIMER => {
                refresh(hwnd);
                0
            }
            WM_COMMAND => {
                let id = wp & 0xffff;
                if (10..=15).contains(&id)
                    && let Ok(path) = std::env::current_exe()
                {
                    if (id - 10) % 3 == 0
                        || MessageBoxW(
                            hwnd,
                            w("Прервать работу службы? / Interrupt this service?").as_ptr(),
                            w(SERVICES[(id - 10) / 3]).as_ptr(),
                            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
                        ) == IDYES
                    {
                        launch("runas", &path.to_string_lossy(), &format!("--apply {id}"));
                    }
                }
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, m, wp, lp),
        }
    }
}
fn control() {
    unsafe {
        let h = GetModuleHandleW(null());
        let name = w("MailProxyPanel");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(proc),
            hInstance: h,
            lpszClassName: name.as_ptr(),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: (COLOR_WINDOW + 1) as HBRUSH,
            ..Default::default()
        };
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            0,
            name.as_ptr(),
            w("MailProxy   |   Управление службами  /  Services").as_ptr(),
            WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            580,
            305,
            null_mut(),
            null_mut(),
            h,
            null(),
        );
        if hwnd.is_null() {
            msg("Ошибка окна / Window error");
            return;
        }
        for i in 0..2 {
            let child = |kind: &str, title: &str, id: usize, x: i32, y: i32, width: i32| {
                let item = CreateWindowExW(
                    0,
                    w(kind).as_ptr(),
                    w(title).as_ptr(),
                    WS_VISIBLE | WS_CHILD | WS_TABSTOP,
                    x,
                    y,
                    width,
                    34,
                    hwnd,
                    id as HMENU,
                    h,
                    null(),
                );
                SendMessageW(
                    item,
                    WM_SETFONT,
                    GetStockObject(DEFAULT_GUI_FONT) as usize,
                    1,
                );
            };
            let y = 22 + 110 * i as i32;
            child("STATIC", "", 30 + i, 24, y, 510);
            for (j, t) in [
                "Запуск / Start",
                "Остановить / Stop",
                "Перезапустить / Restart",
            ]
            .iter()
            .enumerate()
            {
                child(
                    "BUTTON",
                    t,
                    10 + 3 * i + j,
                    24 + j as i32 * 174,
                    y + 32,
                    166,
                )
            }
        }
        refresh(hwnd);
        SetTimer(hwnd, 1, 2000, None);
        ShowWindow(hwnd, SW_SHOW);
        let mut m: MSG = std::mem::zeroed();
        while GetMessageW(&mut m, null_mut(), 0, 0) > 0 {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--apply") => {
            if let Err(e) = action(args.get(2).and_then(|x| x.parse().ok()).unwrap_or(0)) {
                msg(&e.to_string())
            }
        }
        Some("--service-control") => control(),
        Some("--infrastructure") => launch(
            "runas",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r#"-NoProfile -STA -WindowStyle Hidden -File "C:\MailProxy\Infrastructure.ps1""#,
        ),
        Some(mode @ ("--web" | "--mail")) => {
            let Some(dir) = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|x| x.to_owned()))
            else {
                return;
            };
            let host = std::fs::read_to_string(dir.join("portal.host")).unwrap_or_default();
            let host = host.trim();
            let port = std::fs::read_to_string(dir.join("portal.port")).unwrap_or_default();
            let port = port.trim();
            if host.is_empty()
                || !host
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
                || !matches!(port, "8443" | "8444")
            {
                msg("Сначала настройте портал / Configure the portal first");
                return;
            }
            let path = if mode == "--web" { "settings" } else { "" };
            launch("open", &format!("https://{host}:{port}/{path}"), "")
        }
        _ => control(),
    }
}
