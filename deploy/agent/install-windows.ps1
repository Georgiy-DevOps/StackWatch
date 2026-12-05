<#
  Установка push-агента StackWatch на Windows 10/11 и Windows Server 2019+.

    iwr https://<домен>/install/windows.ps1 -OutFile install.ps1   # прочитайте перед запуском
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -Url https://<домен> -Id <MONITOR_ID> [-Services Spooler,W32Time] [-Interval 30]

  Нужен Node.js 24+ (winget install OpenJS.NodeJS.LTS). Ключ спрашивается скрыто.

  Модель безопасности:
   - агент работает как запланированная задача от NT AUTHORITY\LOCAL SERVICE (минимум прав, без доступа к сети домена от имени машины);
     SYSTEM не используем: компрометация агента не должна давать полный контроль над хостом;
   - ключ лежит в C:\ProgramData\StackWatchAgent\push.key, ACL: только SYSTEM, Administrators и LOCAL SERVICE (чтение);
   - входящих портов и правил firewall не создаём: агент только отправляет HTTPS.
  Ограничение: LOCAL SERVICE может не иметь доступа к журналу System — тогда счётчик критичных событий не отправляется.
  Чтобы он работал, добавьте учётную запись в группу «Event Log Readers».
#>
[CmdletBinding()]
param(
  # Mandatory: если параметр не передан, PowerShell сам спросит значение (без ручной правки плейсхолдеров)
  [Parameter(Mandatory, HelpMessage = 'Адрес панели, например https://monitor.example.com')][ValidatePattern('^https://[A-Za-z0-9.-]+(:\d{1,5})?$')][string]$Url,
  [Parameter(Mandatory, HelpMessage = 'ID проверки из окна «Подключите хост»')][ValidatePattern('^[a-f0-9-]{36}$')][string]$Id,
  [ValidatePattern('^[A-Za-z0-9_.@:-]{1,128}$')][string[]]$Services = @(),
  [ValidateRange(10, 3600)][int]$Interval = 30,
  [string]$AgentFile = ''
)
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Запустите PowerShell от имени администратора.' }

$node = (Get-Command node.exe -ErrorAction SilentlyContinue).Source
if (-not $node) { throw 'Не найден Node.js. Установите: winget install OpenJS.NodeJS.LTS' }
$major = [int]((& $node -p 'process.versions.node') -split '\.')[0]
if ($major -lt 24) { throw "Нужен Node.js 24+, найден $major." }

$secure = Read-Host -AsSecureString 'Ключ push-агента (64 hex)'
$key = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
if ($key -notmatch '^[a-f0-9]{64}$') { throw 'Ключ должен быть 64 hex-символа.' }

$root = Join-Path $env:ProgramFiles 'StackWatch Agent'
$data = Join-Path $env:ProgramData 'StackWatchAgent'
New-Item -ItemType Directory -Force -Path $root, $data | Out-Null

# --- Код агента ---
$tmp = Join-Path $root 'agent.new.mjs'
if ($AgentFile) { Copy-Item $AgentFile $tmp -Force }
else { Invoke-WebRequest -Uri "$Url/agent.mjs" -OutFile $tmp -UseBasicParsing -MaximumRedirection 0 }
& $node --check $tmp
if ($LASTEXITCODE -ne 0) { throw 'agent.mjs не прошёл проверку синтаксиса.' }
Move-Item $tmp (Join-Path $root 'agent.mjs') -Force

# --- Ключ: файл с явным ACL без наследования ---
$keyFile = Join-Path $data 'push.key'
Set-Content -Path $keyFile -Value $key -NoNewline -Encoding ascii
Remove-Variable key, secure
$acl = New-Object Security.AccessControl.FileSecurity
$acl.SetAccessRuleProtection($true, $false)   # отключаем наследование: Users не должны читать ключ
foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {  # SYSTEM, Administrators
  $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl', 'Allow')))
}
$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier 'S-1-5-19'), 'Read', 'Allow')))  # LOCAL SERVICE
Set-Acl -Path $keyFile -AclObject $acl

# --- Чтение журнала Security (неудачные входы, RDP): LOCAL SERVICE в группу Event Log Readers ---
# Только чтение журналов; прав администратора это не даёт.
try { Add-LocalGroupMember -SID 'S-1-5-32-573' -Member 'NT AUTHORITY\LOCAL SERVICE' -ErrorAction Stop } catch { if ($_.FullyQualifiedErrorId -notlike 'MemberExists*') { Write-Warning "Не удалось добавить LOCAL SERVICE в Event Log Readers: $($_.Exception.Message). Неудачные входы показываться не будут." } }

# --- Обёртка запуска: переменные окружения задаём явно, без глобальных System env ---
$launcher = Join-Path $root 'run-agent.cmd'
@"
@echo off
set STACKWATCH_URL=$Url
set MONITOR_ID=$Id
set PUSH_INTERVAL=$Interval
set AGENT_SERVICES=$($Services -join ',')
set PUSH_KEY_FILE=$keyFile
"$node" "$root\agent.mjs"
"@ | Set-Content -Path $launcher -Encoding ascii

# --- Задача планировщика: при старте системы, перезапуск при сбое ---
$task = 'StackWatch Agent'
Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c `"$launcher`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$who = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\LOCAL SERVICE' -LogonType ServiceAccount -RunLevel Limited
Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Settings $settings -Principal $who | Out-Null
Start-ScheduledTask -TaskName $task
Start-Sleep -Seconds 5
$state = (Get-ScheduledTask -TaskName $task).State
if ($state -ne 'Running') { throw "Агент не запустился (состояние: $state). Проверьте: & '$node' '$root\agent.mjs' --collect-once" }
Write-Host 'Агент запущен. Через ~30 с хост появится в панели как «на связи».'
