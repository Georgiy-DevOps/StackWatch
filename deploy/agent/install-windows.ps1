<#
  Установка push-агента StackWatch на Windows 10/11 и Windows Server 2019+.

    iwr https://<домен>/install/windows.ps1 -OutFile install.ps1   # прочитайте перед запуском
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -Url https://<домен> -Id <MONITOR_ID> [-Services Spooler,W32Time] [-Interval 30]

  Нужен Node.js 24+ (winget install OpenJS.NodeJS.LTS). Ключ спрашивается скрыто.

  Модель безопасности:
   - агент работает как запланированная задача от NT AUTHORITY\LOCAL SERVICE (минимум прав, без доступа к сети домена от имени машины);
     SYSTEM не используем: компрометация агента не должна давать полный контроль над хостом;
   - ключ лежит в C:\ProgramData\StackWatchAgent\push.key, ACL: только SYSTEM, Administrators и LOCAL SERVICE (чтение);
   - входящих портов и правил firewall не создаём: агент только отправляет HTTPS;
   - agent.mjs проверяется по подписи minisign. Ключ релизов закрепляется в Program Files (писать туда может только
     администратор) — дальше неподписанный агент или откат на старую версию не установятся.
     Передайте -PubKey из репозитория: ключ с хаба защищает только от порчи по пути, не от взлома хаба.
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
  [string]$AgentFile = '',
  [ValidatePattern('^(RW[A-Za-z0-9+/]{54})?$')][string]$PubKey = '',
  [switch]$AllowUnsigned,
  # Не ставить задачу автообновления агента (docs/auto-update.md)
  [switch]$NoAutoUpdate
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

# --- Проверка подписи (тот же код, что в install-linux.sh; встроен, а не скачивается с хаба) ---
$pin = Join-Path $root 'release.pub'; $pinVersion = Join-Path $root 'release.version'
$pubTmp = Join-Path $root 'release.pub.new'; $sigTmp = "$tmp.minisig"
Remove-Item $pubTmp, $sigTmp -ErrorAction SilentlyContinue
if ($PubKey) { Set-Content -Path $pubTmp -Value "untrusted comment: stackwatch release key`n$PubKey" -Encoding ascii }
elseif (Test-Path $pin) { Copy-Item $pin $pubTmp }
else {
  try { Invoke-WebRequest -Uri "$Url/install/release.pub" -OutFile $pubTmp -UseBasicParsing -MaximumRedirection 0; Write-Warning 'Ключ релизов взят с хаба (TOFU). Надёжнее передать -PubKey из репозитория.' }
  catch { Remove-Item $pubTmp -ErrorAction SilentlyContinue }
}
if (Test-Path $pubTmp) {
  if ($AgentFile) { Copy-Item "$AgentFile.minisig" $sigTmp -Force }
  else { Invoke-WebRequest -Uri "$Url/agent.mjs.minisig" -OutFile $sigTmp -UseBasicParsing -MaximumRedirection 0 }
  $minVersion = if (Test-Path $pinVersion) { (Get-Content $pinVersion -Raw).Trim() } else { '0.0.0' }
  $verifier = Join-Path $root 'verify-minisig.cjs'
  # >>> verify-minisig
  $verifyJs = @'
const c=require("crypto"),fs=require("fs");const [pubF,fileF,sigF,minV]=process.argv.slice(1);
const die=m=>{console.error(m);process.exit(1)};
const pl=fs.readFileSync(pubF,"utf8").split(/\r?\n/).find(l=>l&&!l.startsWith("untrusted comment:"));
const pb=Buffer.from(pl||"","base64");if(pb.length!==42||pb.subarray(0,2).toString()!=="Ed")die("Некорректный публичный ключ.");
const key=c.createPublicKey({key:Buffer.concat([Buffer.from("302a300506032b6570032100","hex"),pb.subarray(10)]),format:"der",type:"spki"});
const L=fs.readFileSync(sigF,"utf8").split(/\r?\n/);if(L.length<4||!L[2].startsWith("trusted comment: "))die("Некорректная подпись.");
const sb=Buffer.from(L[1],"base64");if(sb.length!==74||sb.subarray(0,2).toString()!=="ED")die("Некорректная подпись.");
if(!sb.subarray(2,10).equals(pb.subarray(2,10)))die("Подпись сделана другим ключом.");
const sig=sb.subarray(10),data=c.createHash("blake2b512").update(fs.readFileSync(fileF)).digest();
if(!c.verify(null,data,key,sig))die("Подпись agent.mjs неверна.");
const t=L[2].slice(17);if(!c.verify(null,Buffer.concat([sig,Buffer.from(t)]),key,Buffer.from(L[3],"base64")))die("Подпись комментария неверна.");
const f=Object.fromEntries(t.split(/\s+/).map(p=>p.split("=")).filter(p=>p.length===2));
if(f.file!=="agent.mjs"||!/^\d+\.\d+\.\d+$/.test(f.version||""))die("Подпись не для agent.mjs.");
const a=f.version.split(".").map(Number),b=minV.split(".").map(Number);
for(let i=0;i<3;i++){if(a[i]>b[i])break;if(a[i]<b[i])die("Откат на старую версию "+f.version+" (установлена "+minV+") запрещён.")}
const src=fs.readFileSync(fileF,"utf8");if(!src.includes("const VERSION = \x27"+f.version+"\x27"))die("Версия в подписи не совпадает с agent.mjs.");
console.log(f.version);
'@
  # <<< verify-minisig
  Set-Content -Path $verifier -Value $verifyJs -Encoding utf8
  $version = & $node $verifier $pubTmp $tmp $sigTmp $minVersion
  if ($LASTEXITCODE -ne 0) { Remove-Item $tmp, $sigTmp, $pubTmp -ErrorAction SilentlyContinue; throw 'Подпись agent.mjs не прошла проверку, агент НЕ установлен.' }
  Write-Host "Подпись agent.mjs $version верна."
  Move-Item $pubTmp $pin -Force; Set-Content -Path $pinVersion -Value $version -Encoding ascii
  Remove-Item $sigTmp, $verifier -ErrorAction SilentlyContinue
} elseif ($AllowUnsigned) { Write-Warning 'Агент установлен без проверки подписи (-AllowUnsigned).' }
else { Write-Warning 'Хаб не публикует подпись агента — проверка пропущена. Настройте подпись: docs/signed-agent.md' }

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

# --- Автообновление (docs/auto-update.md) ---
# Задача от SYSTEM раз в сутки: берёт у хаба подписанный agent.mjs, проверяет ключом, закреплённым в
# Program Files (писать туда может только администратор), запрещает откат, атомарно подменяет файл и
# перезапускает задачу агента; агент не поднялся — возвращает прежний файл. Без закреплённого ключа не ставится.
$updTask = 'StackWatch Agent Update'
Unregister-ScheduledTask -TaskName $updTask -Confirm:$false -ErrorAction SilentlyContinue
if ((Test-Path $pin) -and -not $NoAutoUpdate) {
  $updLauncher = Join-Path $root 'update-agent.cmd'
  @"
@echo off
rem AGENT_AUTO_UPDATE=0 выключает автообновление
set AGENT_AUTO_UPDATE=1
set STACKWATCH_URL=$Url
set AGENT_CONF_DIR=$root
"$node" "$root\agent.mjs" --self-update
"@ | Set-Content -Path $updLauncher -Encoding ascii
  $updAction = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c `"$updLauncher`""
  $updTrigger = New-ScheduledTaskTrigger -Daily -At '02:30' -RandomDelay (New-TimeSpan -Hours 1)
  $updSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  $updWho = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  Register-ScheduledTask -TaskName $updTask -Action $updAction -Trigger $updTrigger -Settings $updSettings -Principal $updWho | Out-Null
  Write-Host 'Автообновление агента: ежедневно в 02:30 (+ до часа случайно). Отключить: -NoAutoUpdate при установке.'
} elseif (-not (Test-Path $pin)) { Write-Warning 'Автообновление не включено: агент установлен без подписи (нет закреплённого ключа).' }
