# MailProxy 0.2.10 · Windows x64

[English](#english) · [Русский](#русский) · [Download / Скачать](https://github.com/3589009-alt/MailProxy/releases/tag/v0.2.10)

## English

MailProxy is a Rust SMTP gateway for Windows Server and Exchange. It checks recipients against Active Directory, scores incoming mail for spam, and scans attachments with Microsoft Defender. It queues messages for delivery over STARTTLS.

Users sign in with their Windows accounts to see their own mail history. Administrators can review quarantined messages and release them from a separate HTTP.sys web portal. The portal runs without IIS.

### Windows setup wizard

For a fresh installation, run **MailProxy-0.2.10-Setup.exe** as administrator. Enter the mail domain, gateway FQDN, relay IPv4, TLS certificate name, SMTP port and spam score threshold. Optionally configure HTTPS using an existing certificate. The gateway starts in local staging mode. The installation requirements below also apply to the wizard.

The installer is signed by KMV Admin using the kmadmin.ru certificate authority. Windows may show an unknown publisher on systems that do not trust this authority. Verify the SHA-256 checksum against the release. Setup does not install a root certificate. Uninstall through Windows Settings. The queue, configuration and logs remain in C:\MailProxy. Back them up before reinstalling.

### Manual installation from ZIP

Use a domain-joined Windows x64 server with Windows PowerShell 5.1, working DNS, access to Active Directory and outbound HTTPS. Microsoft Defender must be active with current signatures and `MpCmdRun.exe` under `Platform\CurrentVersion`. Review the terms for Spamhaus DROP and disposable-email-domains. The installer downloads these lists separately.

1. Download **MailProxy-0.2.10-win64.zip** and its SHA-256 file from the [release page](https://github.com/3589009-alt/MailProxy/releases/tag/v0.2.10). Verify the checksum, extract the archive to a separate directory, and open that directory in an elevated Windows PowerShell session. Check that your script policy allows the reviewed scripts. Substitute your domain and gateway host name.

   ```powershell
   .\Install.ps1 -Domain example.org -Gateway gateway.example.org
   ```

2. The installer creates `C:\MailProxy`, the MailProxy service, and a scheduled task called MailProxy-Refresh that runs as SYSTEM every 15 minutes. It stops if it detects an existing installation. **Staging mode listens only on 127.0.0.1:2525 (or the next available port through 2545), requires STARTTLS, and does not forward mail.** After the first update, check `rules\updates.log` and `rules\av.ok`, then run these commands.

   ```powershell
   Set-Location C:\MailProxy
   .\mailproxy.exe status
   ```

3. For the portal, configure DNS and install a trusted certificate with the exact DNS name and a private key in `LocalMachine\My`. Replace the sample IPv4 address and thumbprint with your own. Choose port 8443 or 8444.

   ```powershell
   .\Portal.ps1 -PortalHost gateway.example.org -Address 192.0.2.100 -Thumbprint '0123456789ABCDEF0123456789ABCDEF01234567' -Port 8443
   ```

MailProxyWeb serves the user journal at `https://gateway.example.org:8443/` and the admin panel at `/admin`. The script adds Start menu shortcuts for all users. Start menu shortcuts for all users open settings, personal mail history and service controls. Changing service state requires Windows administrator approval. Server administrators and Domain Admins retain portal access. The installer creates or reuses the security group **MailProxy Administrators**. An elevated Domain Admin creates the group in the computer's AD domain. Other installers use a local group. On domain controllers a domain administrator is required. Add operators explicitly after setup. For an AD group, the portal checks direct membership over signed and encrypted LDAP using the group SID recorded in `admin.sid`. For a local group, sign in again after membership changes. Uninstall preserves the group. Both installation scripts support `-WhatIf` and leave firewall rules unchanged.

### SMTP ports

In /settings, choose the network IPv4 address and ports. Public access is opt-in separately for TCP 25, 465 and 587. Private ports use the source IP list. Public port 25 offers STARTTLS with optional enforcement. Port 465 uses implicit TLS and 587 requires STARTTLS. No SMTP AUTH. Only known local recipients are accepted. Set firewall and NAT rules separately.

### Web settings

Open **Settings** at `/settings` from the admin panel. Delivery, allowed source IPs, message size and spam rules apply to new sessions and the next queue cycle. The portal stores these overrides in `settings/current.json` and backs up the previous values to `settings/previous.json`. The mail service reports the active revision. Edit the gateway FQDN, accepted domains, loopback and optional private SMTP endpoints and staging mode here. Server and domain administrators can import PFX files, assign SMTP and HTTPS certificates, change the HTTP.sys IPv4 binding (8443 or 8444) and query DNS directly at /settings. Confirm HTTPS changes from the new URL within 90 seconds to prevent rollback. SMTP requires an exportable key. DNS is read-only and shows selected lookups, not an entire zone transfer. The local MailProxy-Server task accepts only defined operations through a protected queue. Staging suspends network reception and forwarding. Allow one AD refresh for new domains.

### Enable forwarding

Back up the installation. Replace the test SMTP certificate in `rules\server.pfx` and its password in `rules\password` (UTF-8 without BOM). In `config.json`, set `relay` to the destination IP, `relay_name` to the DNS name on its certificate, and configure `port`, `domains`, and the allowed source addresses in `peers`. For a separate listener, set `private_listen` to a private IPv4 address and port.

Restrict inbound access at the firewall. Verify that the receive connector trusts only the gateway IP, supports STARTTLS, and presents a trusted certificate. Check recipient data and filter updates. Then set `stage` to `false`, restart MailProxy, and verify delivery with a test message. Messages received during staging are never forwarded automatically.

Monitor disk usage in `data`, `reports`, and `web-log`. These directories contain mail data. To shut down MailProxy, stop both services and disable MailProxy-Refresh. Back up the queue and configuration before removing services, HTTP.sys bindings, or files. Installation errors require manual cleanup.

### Build from source

On Windows x64 with stable Rust (edition 2024), run `cargo test --release --locked` and `cargo build --release --locked`. Copy `mailproxy.exe`, `portal.exe` and `panel.exe` from `target\release` into the directory containing `Install.ps1`. The included `config.json` is an example. Keep production settings and mail data outside the source tree.

---

## Русский

SMTP-шлюз на Rust с проверкой адресов по Active Directory, фильтрацией спама, проверкой вложений Microsoft Defender и очередью доставки через STARTTLS. В личном журнале видны записи текущего пользователя Windows. Администратор может управлять карантином через отдельную службу HTTP.sys. IIS не требуется.

### Мастер установки Windows

Для новой установки запустите **MailProxy-0.2.10-Setup.exe** от администратора. Укажите почтовый домен, DNS-имя шлюза, IPv4 получателя, имя из сертификата TLS, порт SMTP и порог спама. При желании настройте HTTPS с существующим сертификатом. Шлюз запустится в локальном тестовом режиме. Требования из следующего раздела действуют и для мастера.

Установщик подписан сертификатом KMV Admin от центра сертификации kmadmin.ru. Если компьютер не доверяет этому центру, Windows может показать предупреждение. Сверьте SHA-256 со значением на странице выпуска. Мастер не устанавливает корневой сертификат. Удаление выполняется через параметры Windows. Очередь, настройки и журналы сохраняются в C:\MailProxy. Перед переустановкой сделайте резервную копию.

### Ручная установка из ZIP

Нужны доменный сервер Windows x64, Windows PowerShell 5.1, активный Defender с актуальными базами и MpCmdRun.exe в Platform\CurrentVersion, доступ к AD, DNS и HTTPS. Проверьте условия использования Spamhaus DROP и списка disposable-email-domains. Базы в архив не входят.

1. Скачайте **MailProxy-0.2.10-win64.zip** и файл SHA-256 со [страницы выпуска](https://github.com/3589009-alt/MailProxy/releases/tag/v0.2.10). Сверьте SHA-256, распакуйте ZIP в отдельную папку, откройте её в Windows PowerShell от администратора. Убедитесь, что политика разрешает запуск проверенных сценариев. Подставьте свой домен и имя шлюза.

       .\Install.ps1 -Domain example.org -Gateway gateway.example.org

2. Установщик создаёт C:\MailProxy, службу MailProxy и задание MailProxy-Refresh от SYSTEM каждые 15 минут. Существующую установку не обновляет. Тестовый режим слушает только 127.0.0.1 на порту 2525, требует STARTTLS и не пересылает письма. Проверьте rules\updates.log, rules\av.ok и после первого обновления выполните следующие команды.

       cd C:\MailProxy
       .\mailproxy.exe status

3. Для портала подготовьте DNS и доверенный сертификат с точным DNS-именем и закрытым ключом в LocalMachine\My. Укажите свой локальный IPv4 и отпечаток сертификата вместо примеров. Допустимы порты 8443 и 8444.

       .\Portal.ps1 -PortalHost gateway.example.org -Address 192.0.2.100 -Thumbprint '0123456789ABCDEF0123456789ABCDEF01234567' -Port 8443

Служба MailProxyWeb создаёт интерфейс https://gateway.example.org:8443/ и /admin. Установщик добавляет ярлыки в общее меню «Пуск». Для входа используется проверка подлинности Windows. Общие ярлыки в меню «Пуск» открывают настройки, личный журнал и управление службами. Изменение состояния служб требует прав администратора Windows. Администраторы сервера и домена сохраняют доступ к панели. Мастер создаёт или использует группу безопасности **MailProxy Administrators**. Если установку запускает администратор домена с повышенными правами, группа создаётся в домене компьютера, иначе на самом сервере. На контроллере домена требуются права администратора домена. Добавьте операторов вручную. Для доменной группы портал проверяет прямое членство через LDAP с шифрованием и подписью по SID из файла admin.sid. После изменения локальной группы заново войдите в Windows. При удалении программы группа сохраняется. Оба установочных сценария поддерживают -WhatIf. Правила брандмауэра не меняются.

### Настройки в браузере

В админке выберите **Настройки шлюза** или откройте `/settings`. Параметры доставки, разрешённые IP, размер письма и правила спама действуют для новых подключений и при следующей обработке очереди. Сохранённые значения в `settings/current.json` имеют приоритет над config.json. Предыдущие значения сохраняются в `settings/previous.json`. Страница показывает подтверждение применения от службы SMTP. Здесь же меняются имя SMTP, почтовые домены, адреса и порты приёма, тестовый режим. Тестовый режим отключает сетевой приём и пересылку. Для новых доменов дождитесь обновления AD. В разделе «Сертификаты, HTTPS и DNS» администраторы сервера и домена управляют привязкой и сертификатами через HTTPS. Для SMTP нужен экспортируемый ключ. Переход на новый адрес (8443 или 8444) нужно подтвердить из браузера за 90 секунд. DNS доступен для чтения по именам в разрешённых зонах. Привилегированные операции выполняет локальная задача MailProxy-Server. Брандмауэр автоматически не меняется.

### Перед включением пересылки

Сделайте резервную копию. Замените тестовый сертификат SMTP в rules\server.pfx и его пароль в rules\password (UTF-8 без BOM) на собственные. В config.json задайте relay (IP сервера), relay_name (DNS-имя в его сертификате), port, domains и адреса разрешённых источников peers. Для отдельного входа задайте private_listen с частным IPv4 и портом. Ограничьте вход брандмауэром. Проверьте, что принимающий коннектор доверяет только IP шлюза, поддерживает STARTTLS и предъявляет доверенный сертификат. Проверьте адреса и доступность баз. Только после этого установите stage в false, перезапустите MailProxy и проверьте доставку тестового письма. Сообщения из тестового режима автоматически не отправляются.

Контролируйте рост папок data, reports и web-log. Они содержат почтовые данные. Для отключения остановите обе службы и отключите задание MailProxy-Refresh. Перед удалением служб, привязок HTTP.sys и файлов сохраните очередь и конфигурацию. Автоматического отката при ошибке установки нет.

### Сборка из исходников

На Windows x64 с Rust stable (edition 2024) выполните cargo test --release --locked и cargo build --release --locked. Для установки скопируйте mailproxy.exe, portal.exe и panel.exe из target\release в папку с Install.ps1. В комплекте используется пример config.json. Храните рабочие данные и настройки отдельно от исходного дерева.




### Порты SMTP

В разделе «Приём SMTP» задайте адрес и порты. Доступ со всех IP включается отдельно для 25, 465 и 587. Для остальных подключений действует список источников. Публичный порт 25 предлагает STARTTLS, требование шифрования настраивается. На 465 TLS начинается сразу, на 587 обязателен STARTTLS. SMTP AUTH отсутствует. Принимаются только известные адреса своих доменов. Настройте брандмауэр и NAT отдельно.

### Exchange feedback / Обучение по перемещениям

Optional on-premises collector ExchangeFeedback.ps1 runs on the Exchange host under SYSTEM. Windows authentication over HTTPS restricts /feedback to the computer SID provisioned by a local administrator in feedback.sid. Store connection.json with ews, gateway (ending in /feedback) and reader (mailbox alias) and the EWS credential in account.xml (Export-Clixml under the task identity) in an administrator-only directory with the collector. The collector grants the dedicated account Reviewer on Inbox and Junk Email only after verifying delivery. This role can read items. The EWS request selects identifiers only. Run every 15 minutes. Disable the task and revoke permissions listed in grants.txt when decommissioning.

Включите обучение в настройках. Вторая отметка разрешает добавлять до двух баллов. Первое расположение нейтрально. Смена папки должна сохраниться до следующей проверки. Автоматические правила также могут перемещать письма. Обучение персональное, по пяти примерам каждого класса, с пересчётом за 30 дней. Только новые письма с Message-ID и одним основным адресом. Тексты для обучения не сохраняются. Вектор хешей слов и пар слов хранится в защищённых метаданных письма. Данные сверки и список выданных разрешений остаются на серверах. Отключение обучения останавливает синхронизацию, права на папки снимаются отдельно.
