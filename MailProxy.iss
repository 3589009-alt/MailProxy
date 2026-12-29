[Setup]
AppId=MailProxyGateway
AppName=MailProxy
AppVersion=0.2.10
AppPublisher=KMV Admin
AppPublisherURL=https://kmadmin.ru/#mailproxy
DefaultDirName={autopf}\MailProxy Setup
DisableDirPage=yes
DisableProgramGroupPage=yes
UsePreviousAppDir=no
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
WizardSizePercent=115
DisableWelcomePage=no
OutputDir=out
OutputBaseFilename=MailProxy-0.2.10-Setup
Compression=lzma2
SolidCompression=yes
VersionInfoVersion=0.2.10.0
#ifdef SIGNED
SignTool=kmv
SignedUninstaller=yes
#endif
[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"
[Files]
Source: "mailproxy.exe"; DestDir: "{app}"
Source: "panel.exe"; DestDir: "{app}"
Source: "portal.exe"; DestDir: "{app}"
Source: "config.json"; DestDir: "{app}"
Source: "README.md"; DestDir: "{app}"
Source: "Wizard.ps1"; DestDir: "{app}"
Source: "Remove.ps1"; DestDir: "{app}"
Source: "Install.ps1"; DestDir: "{app}"
Source: "Update.ps1"; DestDir: "{app}"
Source: "Portal.ps1"; DestDir: "{app}"
Source: "Shortcuts.ps1"; DestDir: "{app}"
Source: "Server.ps1"; DestDir: "{app}"
Source: "SetupServer.ps1"; DestDir: "{app}"
[Icons]
Name: "{commonprograms}\MailProxy\MailProxy — README"; Filename: "{sys}\notepad.exe"; Parameters: """C:\MailProxy\README.md"""
[Code]
var
  Failed: Boolean;
  Mail, Relay, Web: TInputQueryWizardPage;
  Mode: TInputOptionWizardPage;
function T(R,E:String):String;
begin
  if ActiveLanguage='ru' then Result:=R else Result:=E;
end;
function ParamVal(N,D:String):String;
begin
  Result:=ExpandConstant('{param:'+N+'|'+D+'}');
end;
function InitializeSetup:Boolean;
begin
  Result:=not DirExists('C:\MailProxy') and not DirExists(ExpandConstant('{autopf}\MailProxy Setup')) and
    not RegKeyExists(HKLM,'SYSTEM\CurrentControlSet\Services\MailProxy') and
    not RegKeyExists(HKLM,'SYSTEM\CurrentControlSet\Services\MailProxyWeb');
  if not Result then SuppressibleMsgBox(T('Обнаружена прежняя установка или папка MailProxy. Файлы сохранены.','An existing MailProxy installation or directory was found. No files were changed.'),mbError,MB_OK,IDOK);
end;
procedure InitializeWizard;
begin
  Mail:=CreateInputQueryPage(wpWelcome,T('Почтовый шлюз','Mail gateway'),T('Шаг 1. Домен и имя сервера','Step 1. Domain and server name'),
    T('Для первого запуска MailProxy будет принимать почту только на 127.0.0.1:2525–2545. Пересылка отключена.','MailProxy starts on 127.0.0.1:2525–2545 with forwarding disabled.'));
  Mail.Add(T('Почтовый домен (example.org)','Mail domain (example.org)'),False);
  Mail.Add(T('DNS-имя шлюза (gateway.example.org)','Gateway FQDN (gateway.example.org)'),False);
  Mail.Values[0]:=ParamVal('DOMAIN','');
  Mail.Values[1]:=ParamVal('GATEWAY','');
  Relay:=CreateInputQueryPage(Mail.ID,T('Доставка и фильтрация','Delivery and filtering'),T('Шаг 2. Сервер Exchange или другой SMTP-сервер','Step 2. Exchange or another SMTP server'),
    T('Для пересылки нужен STARTTLS. Укажите имя из сертификата принимающего сервера.','Forwarding requires STARTTLS. Use the DNS name on the receiving server certificate.'));
  Relay.Add(T('IPv4 сервера-получателя','Destination IPv4'),False);
  Relay.Add(T('DNS-имя сервера (mail.example.org)','Server FQDN (mail.example.org)'),False);
  Relay.Add(T('Порт SMTP','SMTP port'),False);
  Relay.Add(T('Порог спама в баллах (1–100)','Spam score threshold (1–100)'),False);
  Relay.Values[0]:=ParamVal('RELAY','');
  Relay.Values[1]:=ParamVal('RELAYNAME','');
  Relay.Values[2]:=ParamVal('RELAYPORT','125');
  Relay.Values[3]:=ParamVal('SCORE','7');
  Mode:=CreateInputOptionPage(Relay.ID,T('Веб-портал','Web portal'),T('Шаг 3. Личный журнал и карантин','Step 3. Mail history and quarantine'),
    T('Портал работает через HTTP.sys с проверкой подлинности Windows. Потребуется сертификат HTTPS в хранилище компьютера.','The portal uses HTTP.sys with Windows authentication. It requires an HTTPS certificate in the machine store.'),True,False);
  Mode.Add(T('Настроить портал позже','Configure the portal later'));
  Mode.Add(T('Настроить HTTPS и ярлыки для всех пользователей','Set up HTTPS and shortcuts for all users'));
  Mode.SelectedValueIndex:=0;
  if ParamVal('WEBHOST','')<>'' then Mode.SelectedValueIndex:=1;
  Web:=CreateInputQueryPage(Mode.ID,'HTTPS',T('Параметры веб-портала','Portal settings'),T('Укажите сертификат с закрытым ключом из хранилища LocalMachine\My.','Choose a certificate with a private key in LocalMachine\My.'));
  Web.Add(T('DNS-имя портала','Portal FQDN'),False);
  Web.Add(T('Локальный IPv4','Local IPv4'),False);
  Web.Add(T('Порт (8443 или 8444)','Port (8443 or 8444)'),False);
  Web.Add(T('Отпечаток сертификата (40 символов)','Certificate thumbprint (40 characters)'),False);
  Web.Values[0]:=ParamVal('WEBHOST','');
  Web.Values[1]:=ParamVal('WEBIP','');
  Web.Values[2]:=ParamVal('WEBPORT','8443');
  Web.Values[3]:=ParamVal('THUMB','');
  WizardForm.FinishedLabel.Caption:=T('MailProxy установлен в C:\MailProxy. Пересылка отключена. Проверьте обновление баз через две минуты и выполните mailproxy.exe status. Инструкция доступна в меню «Пуск».','MailProxy is installed in C:\MailProxy. Forwarding is disabled. Check updates in two minutes and run mailproxy.exe status. Open the Start menu for the guide.');
end;
function ShouldSkipPage(PageID:Integer):Boolean;
begin Result:=(PageID=Web.ID) and (Mode.SelectedValueIndex=0); end;
function Allowed(S,Chars:String):Boolean;
var I:Integer;
begin
  Result:=False;
  if (Length(S)=0) or (Length(S)>253) then exit;
  for I:=1 to Length(S) do if Pos(Copy(Lowercase(S),I,1),Chars)=0 then exit;
  Result:=True;
end;
function DNS(S:String):Boolean;
begin Result:=Allowed(S,'abcdefghijklmnopqrstuvwxyz0123456789.-') and (Pos('.',S)>1) and (Pos('..',S)=0) and (Copy(S,Length(S),1)<>'.'); end;
function IPv4(S:String):Boolean;
var I,P,N:Integer; Part:String;
begin
 Result:=False;
 if not Allowed(S,'0123456789.') then exit;
 S:=S+'.';
 for I:=1 to 4 do begin
   P:=Pos('.',S);
   if P<2 then exit;
   Part:=Copy(S,1,P-1);
   N:=StrToIntDef(Part,-1);
   if (N<0) or (N>255) or (IntToStr(N)<>Part) then exit;
   Delete(S,1,P);
 end;
 Result:=S='';
end;
function Valid(ID:Integer):Boolean;
begin
 Result:=True;
 if ID=Mail.ID then Result:=DNS(Mail.Values[0]) and DNS(Mail.Values[1]);
 if ID=Relay.ID then Result:=IPv4(Relay.Values[0]) and DNS(Relay.Values[1]) and
   Allowed(Relay.Values[2],'0123456789') and (StrToIntDef(Relay.Values[2],0)>0) and (StrToIntDef(Relay.Values[2],0)<=65535) and
   Allowed(Relay.Values[3],'0123456789') and (StrToIntDef(Relay.Values[3],0)>0) and (StrToIntDef(Relay.Values[3],0)<=100);
 if (ID=Web.ID) and (Mode.SelectedValueIndex=1) then Result:=DNS(Web.Values[0]) and IPv4(Web.Values[1]) and
   ((Web.Values[2]='8443') or (Web.Values[2]='8444')) and (Length(Web.Values[3])=40) and Allowed(Web.Values[3],'0123456789abcdef');
end;
function NextButtonClick(CurPageID:Integer):Boolean;
begin
 Result:=Valid(CurPageID);
 if not Result then SuppressibleMsgBox(T('Проверьте заполнение полей, формат адресов и диапазоны значений.','Check required fields, address formats and numeric ranges.'),mbError,MB_OK,IDOK);
end;
function UpdateReadyMemo(Space,NL,A,B,C,D,E,F:String):String;
begin
 Result:='MailProxy 0.2.10   •   C:\MailProxy'+NL+NL+Mail.Values[0]+'   /   '+Mail.Values[1]+NL+
 'SMTP   127.0.0.1:2525–2545   •   '+T('тестовый режим','staging')+NL+
 'STARTTLS   '+Relay.Values[1]+'   ('+Relay.Values[0]+':'+Relay.Values[2]+')'+NL+
 T('Порог спама   ','Spam threshold   ')+Relay.Values[3]+NL;
 if Mode.SelectedValueIndex=1 then Result:=Result+'https://'+Web.Values[0]+':'+Web.Values[2]+'/   ('+Web.Values[1]+')'+NL;
 Result:=Result+NL+T('Группа MailProxy Administrators создаётся в домене при наличии прав Domain Admins, иначе локально. Добавьте в неё операторов после установки.','MailProxy Administrators is created in AD for Domain Admins, otherwise locally. Add operators after setup.');
end;
function RunPS(Script,Args:String):Boolean;
var Code:Integer;
begin
 Result:=Exec(ExpandConstant('{sysnative}\WindowsPowerShell\v1.0\powershell.exe'),'-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+ExpandConstant('{app}\')+Script+'" '+Args,ExpandConstant('{app}'),SW_HIDE,ewWaitUntilTerminated,Code) and (Code=0);
 Log(Script+' exit '+IntToStr(Code));
end;
procedure CurStepChanged(Step:TSetupStep);
var Args,Msg:String; Lines:TArrayOfString;
begin
 if Step<>ssPostInstall then exit;
 if not (Valid(Mail.ID) and Valid(Relay.ID) and Valid(Web.ID)) then RaiseException('Invalid MailProxy settings');
 Args:='-Domain '+Mail.Values[0]+' -Gateway '+Mail.Values[1]+' -Relay '+Relay.Values[0]+' -RelayName '+Relay.Values[1]+' -RelayPort '+Relay.Values[2]+' -Threshold '+Relay.Values[3];
 if Mode.SelectedValueIndex=1 then Args:=Args+' -PortalHost '+Web.Values[0]+' -Address '+Web.Values[1]+' -Port '+Web.Values[2]+' -Thumbprint '+Web.Values[3];
 WizardForm.StatusLabel.Caption:=T('Настройка служб MailProxy…','Configuring MailProxy services…');
 if not RunPS('Wizard.ps1',Args) then begin
  Msg:='MailProxy setup failed';
  if LoadStringsFromFile(ExpandConstant('{app}\error.txt'),Lines) then if GetArrayLength(Lines)>0 then Msg:=Lines[0];
  DeleteFile(ExpandConstant('{app}\error.txt'));
  Log(Msg);
  Failed:=True;
  WizardForm.FinishedHeadingLabel.Caption:=T('Установка не завершена','Setup incomplete');
  WizardForm.FinishedLabel.Caption:=Msg;
  SuppressibleMsgBox(Msg,mbError,MB_OK,IDOK);
 end;
end;
function GetCustomSetupExitCode:Integer;
begin if Failed then Result:=10 else Result:=0; end;
procedure CurUninstallStepChanged(Step:TUninstallStep);
begin
 if Step=usUninstall then if not RunPS('Remove.ps1','') then RaiseException('MailProxy cleanup failed');
end;


