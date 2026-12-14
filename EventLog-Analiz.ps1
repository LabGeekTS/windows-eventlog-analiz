<#
.SYNOPSIS
  Windows Event Log tehlukesizlik analizi.

.DESCRIPTION
  Basqa IP-den girisler, parol secme (brute force), yeni hesab/admin qrupu, yeni servis
  ve tapsiriq, log silinmesi, subheli PowerShell, Defender xeberdarliqlari ve aktiv
  sebeke elaqeleri. Script sistemde hec ne deyismir, yalniz oxuyur ve hesabat yazir.
  Administrator kimi isledin.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\EventLog-Analiz.ps1

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\EventLog-Analiz.ps1 -Days 30 -TrustedIP "192.168.1.10,10.0.0.5"
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 365)][int]$Days = 7,
    [string]$OutDir,
    [ValidateRange(2, 1000)][int]$FailThreshold = 5,
    [ValidateRange(1, 1440)][int]$WindowMinutes = 10,
    [string[]]$TrustedIP = @(),
    [ValidateRange(100, 1000000)][int]$MaxEvents = 50000
)

if ($env:OS -eq 'Windows_NT') {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host 'PowerShell-i "Run as administrator" ile acin (Security log ucun lazimdir).' -ForegroundColor Red
        exit 1
    }
}

$start = (Get-Date).AddDays(-$Days)
$baseDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if (-not $OutDir) { $OutDir = Join-Path $baseDir ('EventAnaliz_{0:yyyyMMdd_HHmmss}' -f (Get-Date)) }
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

# -File ile "a,b" tek setir kimi gelir, ona gore bolunur
$TrustedIP = @($TrustedIP | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })

$findings = New-Object System.Collections.Generic.List[object]
$conns    = New-Object System.Collections.Generic.List[object]
$fails    = New-Object System.Collections.Generic.List[object]
$active   = New-Object System.Collections.Generic.List[object]
$notes    = New-Object System.Collections.Generic.List[string]

$remoteTools = 'anydesk|teamviewer|rustdesk|screenconnect|connectwise|ateraagent|splashtop|ammyy|radmin|ultravnc|tightvnc|winvnc|vncserver|psexesvc|paexec|remcom|logmein|meshagent|supremo|anyviewer|netsupport'
$badPath     = '\\(AppData|Temp|Users\\Public|PerfLogs)\\|%(temp|appdata)%|powershell|cmd(\.exe)?"?\s+/c|%comspec%|mshta|wscript|cscript|rundll32|regsvr32|\s-enc'

# ---------------- Komekci funksiyalar ----------------
function Add-Note([string]$Text) { if (-not $notes.Contains($Text)) { $notes.Add($Text) } }

function Format-Time($Time) { if ($Time) { '{0:yyyy-MM-dd HH:mm:ss}' -f $Time } else { '' } }

# Komanda setirlerindeki parollar hesabata dusmesin
function Hide-Secret([string]$Text) {
    if (-not $Text) { return $Text }
    $t = $Text -replace '(?i)(\bnet1?(\.exe)?\s+user\s+\S+\s+)(?!/)\S+', '$1***'
    $t = $t -replace '(?i)((-password|-pass|/password|/p:|/pass:|password=|pwd=|passwd=)\s*)("[^"]*"|''[^'']*''|[^\s;]+)', '$1***'
    return $t
}

function Add-Finding($Severity, $Category, $Time, $User, $IP, $Detail) {
    $findings.Add([pscustomobject]@{
        Seviyye = $Severity; Kateqoriya = $Category; Vaxt = (Format-Time $Time)
        Istifadeci = $User; IP = $IP; Detal = (Hide-Secret $Detail)
    })
}

function Get-Ev([string]$Log, [int[]]$Id) {
    try {
        $r = @(Get-WinEvent -FilterHashtable @{ LogName = $Log; Id = $Id; StartTime = $start } -MaxEvents $MaxEvents -ErrorAction Stop)
        if ($r.Count -ge $MaxEvents) { Add-Note "$Log ($($Id -join ',')): $MaxEvents limiti doldu, kohne hadiseler kenarda qaldi. -MaxEvents artirin." }
        return $r
    }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { Add-Note "$Log oxunmadi: $($_.Exception.Message)" }
        return @()
    }
}

function Get-Data($Ev) {
    $h = @{}
    $x = [xml]$Ev.ToXml()
    if ($x.Event.EventData) {
        $i = 0
        foreach ($n in $x.Event.EventData.ChildNodes) {
            $key = $n.GetAttribute('Name')
            if (-not $key) { $key = "p$i" }
            $h[$key] = $n.InnerText
            $i++
        }
    }
    if ($x.Event.UserData) {
        foreach ($n in $x.Event.UserData.FirstChild.ChildNodes) { $h[$n.LocalName] = $n.InnerText }
    }
    return $h
}

function Format-IP([string]$IP) { return ($IP -replace '^::ffff:', '').Trim() }

function Get-IPType([string]$IP) {
    $a = Format-IP $IP
    if (-not $a -or $a -in '-', '::1', '::', '0.0.0.0', 'LOCAL' -or $a -like '127.*') { return 'lokal' }
    if ($a -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)' -or
        $a -match '^(fe80|f[cd][0-9a-f]{2}):') { return 'daxili' }
    return 'xarici'
}

function Add-Conn($Time, $IP, $User, $Kind, $Source) {
    $ipc = Format-IP $IP
    if ((Get-IPType $ipc) -eq 'lokal') { return }
    $conns.Add([pscustomobject]@{ Time = $Time; IP = $ipc; User = $User; Kind = $Kind; Source = $Source })
}

# ---------------- 1. Basqa IP-den ugurlu girisler ----------------
Write-Host "[1/7] Ugurlu girisler..." -ForegroundColor Cyan
$logonNames = @{ 3 = 'Sebeke (SMB/NLA)'; 7 = 'RDP/ekran kilidi acma'; 8 = 'Aciq parolla sebeke'; 10 = 'RDP' }
foreach ($e in Get-Ev 'Security' 4624) {
    $d = Get-Data $e
    $type = [int]$d.LogonType
    $user = "$($d.TargetDomainName)\$($d.TargetUserName)"
    if ($type -eq 9 -and "$($d.LogonProcessName)".Trim() -eq 'seclogo') {
        Add-Finding 'ORTA' 'NewCredentials girisi' $e.TimeCreated $user '' "runas /netonly, yaxud pass-the-hash ola biler. Kim: $($d.SubjectUserName)"
    }
    if ($logonNames.ContainsKey($type) -and $d.TargetUserName -notlike '*$') {
        Add-Conn $e.TimeCreated $d.IpAddress $user $logonNames[$type] 'Security 4624'
    }
}
foreach ($e in Get-Ev 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' 21, 25) {
    $d = Get-Data $e
    $kind = if ($e.Id -eq 21) { 'RDP sessiya acildi' } else { 'RDP sessiyaya qayidis' }
    Add-Conn $e.TimeCreated $d.Address $d.User $kind 'RDP log'
}
foreach ($e in Get-Ev 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' 1149) {
    $d = Get-Data $e
    Add-Conn $e.TimeCreated $d.Param3 "$($d.Param2)\$($d.Param1)" 'RDP elaqesi (1149)' 'RDP log'
}

# ---------------- 2. Ugursuz girisler / brute force ----------------
Write-Host "[2/7] Ugursuz girisler..." -ForegroundColor Cyan
$reasons = @{
    '0xc000006a' = 'yanlis parol'; '0xc0000064' = 'bele istifadeci yoxdur'; '0xc000006d' = 'yanlis ad/parol'
    '0xc0000234' = 'hesab kilidlenib'; '0xc0000072' = 'hesab sondurulub'; '0xc000015b' = 'bu giris novune icaze yoxdur'
    '0xc0000071' = 'parolun vaxti kecib'; '0xc000006f' = 'icazesiz saatda'; '0xc0000070' = 'icazesiz komputerden'
}
foreach ($e in Get-Ev 'Security' 4625) {
    $d = Get-Data $e
    $ip = Format-IP $d.IpAddress
    $type = Get-IPType $ip
    $src = if ($type -eq 'lokal') { "lokal/namelum ($($d.WorkstationName))" } else { $ip }
    $code = "$($d.SubStatus)".ToLower()
    if (-not $code -or $code -eq '0x0') { $code = "$($d.Status)".ToLower() }
    $reason = if ($reasons.ContainsKey($code)) { $reasons[$code] } else { $code }
    $fails.Add([pscustomobject]@{ Time = $e.TimeCreated; Source = $src; IPType = $type; User = $d.TargetUserName; Reason = $reason })
}

$failSummary = @($(foreach ($g in ($fails | Group-Object Source)) {
    $items = @($g.Group | Sort-Object Time)
    $max = 0; $j = 0; $burstStart = $null
    for ($i = 0; $i -lt $items.Count; $i++) {
        while (($items[$i].Time - $items[$j].Time).TotalMinutes -gt $WindowMinutes) { $j++ }
        $n = $i - $j + 1
        if ($n -gt $max) { $max = $n }
        if (-not $burstStart -and $n -ge $FailThreshold) { $burstStart = $items[$j].Time }
    }
    $users = @($items | ForEach-Object { $_.User } | Sort-Object -Unique)
    $first = $items[0].Time; $last = $items[-1].Time
    $ipType = $items[0].IPType
    $userList = ($users | Select-Object -First 10) -join ', '

    if ($max -ge $FailThreshold -or $users.Count -ge 5) {
        $after = if ($burstStart) { $burstStart } else { $first }
        $ok = @($conns | Where-Object { $_.IP -eq $g.Name -and $_.Time -gt $after -and $_.Kind -ne 'RDP elaqesi (1149)' } | Sort-Object Time)
        if ($ok.Count) {
            $sev = if ($ipType -eq 'xarici') { 'KRITIK' } else { 'YUKSEK' }
            Add-Finding $sev 'Ugursuz cehdlerden SONRA ugurlu giris' $ok[0].Time $ok[0].User $g.Name "$($items.Count) ugursuz cehd, sonra giris oldu. Parol tapilmis ola biler, yoxlayin."
        }
        $sev = if ($ipType -eq 'xarici') { 'YUKSEK' } else { 'ORTA' }
        $what = if ($users.Count -ge 5) { 'Password spraying (cox istifadeci)' } else { 'Brute force cehdi' }
        Add-Finding $sev $what $last $userList $g.Name "$($items.Count) ugursuz cehd, $WindowMinutes deqiqede maksimum $max"
    }
    [pscustomobject]@{
        Menbe = $g.Name; IPNovu = $ipType; Cemi = $items.Count; MaxPencerede = $max
        Istifadeciler = $userList; Sebebler = (@($items | ForEach-Object { $_.Reason } | Sort-Object -Unique) -join ', ')
        Ilk = (Format-Time $first); Son = (Format-Time $last)
    }
}) | Sort-Object Cemi -Descending)

$connSummary = @($(foreach ($g in ($conns | Group-Object IP, User, Kind)) {
    $items = @($g.Group | Sort-Object Time)
    $c = $items[-1]
    $ipType = Get-IPType $c.IP
    $trusted = $TrustedIP -contains $c.IP
    if (-not $trusted) {
        $msg = "$($c.Kind), $($items.Count) defe ($($c.Source)). Ilk: $(Format-Time $items[0].Time)"
        if ($ipType -eq 'xarici') {
            $sev = if ($c.Kind -eq 'RDP elaqesi (1149)') { 'ORTA' } else { 'YUKSEK' }
            Add-Finding $sev 'Xarici IP-den uzaqdan elaqe' $c.Time $c.User $c.IP $msg
        }
        elseif ($c.Kind -ne 'Sebeke (SMB/NLA)') {
            Add-Finding 'ORTA' 'Daxili sebekeden uzaqdan giris' $c.Time $c.User $c.IP $msg
        }
    }
    [pscustomobject]@{
        IP = $c.IP; IPNovu = $ipType; Etibarli = $(if ($trusted) { 'beli' } else { 'xeyr' }); Istifadeci = $c.User
        Nov = $c.Kind; Say = $items.Count; Ilk = (Format-Time $items[0].Time); Son = (Format-Time $c.Time); Menbe = $c.Source
    }
}) | Sort-Object IPNovu, IP -Descending)

# ---------------- 3. Hesab ve qrup deyisiklikleri ----------------
Write-Host "[3/7] Hesab deyisiklikleri..." -ForegroundColor Cyan
foreach ($e in Get-Ev 'Security' 4720, 4722, 4724, 4726, 4728, 4732, 4756, 4740) {
    $d = Get-Data $e
    $by = $d.SubjectUserName
    $t = $d.TargetUserName
    switch ($e.Id) {
        4720 { Add-Finding 'YUKSEK' 'Yeni istifadeci yaradildi' $e.TimeCreated $t '' "Yaradan: $by" }
        4722 { Add-Finding 'ASAGI' 'Hesab aktiv edildi' $e.TimeCreated $t '' "Eden: $by" }
        4724 { Add-Finding 'ORTA' 'Parol sifirlandi' $e.TimeCreated $t '' "Eden: $by" }
        4726 { Add-Finding 'ORTA' 'Istifadeci silindi' $e.TimeCreated $t '' "Silen: $by" }
        4740 { Add-Finding 'ORTA' 'Hesab kilidlendi' $e.TimeCreated $t '' "Menbe komputer: $($d.TargetDomainName)" }
        default {
            $sid = "$($d.TargetSid)"
            $sev = if ($sid -match '^S-1-5-32-(544|555)$' -or $sid -match '^S-1-5-21-.*-(512|518|519)$') { 'YUKSEK' } else { 'ASAGI' }
            $member = if ($d.MemberName -and $d.MemberName -ne '-') { $d.MemberName } else { $d.MemberSid }
            Add-Finding $sev 'Qrupa uzv elave edildi' $e.TimeCreated $member '' "Qrup: $t; eden: $by"
        }
    }
}

# ---------------- 4. Servis, tapsiriq, WMI (sistemde qalma) ----------------
Write-Host "[4/7] Yeni servis ve tapsiriqlar..." -ForegroundColor Cyan
foreach ($e in Get-Ev 'System' 7045) {
    if ($e.ProviderName -ne 'Service Control Manager') { continue }
    $d = Get-Data $e
    $sev = if ($d.ImagePath -match $badPath -or "$($d.ServiceName) $($d.ImagePath)" -match $remoteTools) { 'YUKSEK' } else { 'ORTA' }
    Add-Finding $sev 'Yeni servis quruldu' $e.TimeCreated $d.AccountName '' "$($d.ServiceName): $($d.ImagePath)"
}
foreach ($e in Get-Ev 'Security' 4698) {
    $d = Get-Data $e
    $cmd = ''
    if ("$($d.TaskContent)" -match '(?s)<Command>(.*?)</Command>') { $cmd = $Matches[1] }
    if ("$($d.TaskContent)" -match '(?s)<Arguments>(.*?)</Arguments>') { $cmd += ' ' + $Matches[1] }
    $sev = if ($cmd -match $badPath -or $cmd -match $remoteTools) { 'YUKSEK' } else { 'ASAGI' }
    Add-Finding $sev 'Planlanmis tapsiriq yaradildi' $e.TimeCreated $d.SubjectUserName '' "$($d.TaskName): $cmd"
}
foreach ($e in Get-Ev 'Microsoft-Windows-TaskScheduler/Operational' 106) {
    $d = Get-Data $e
    Add-Finding 'ASAGI' 'Planlanmis tapsiriq qeydiyyati' $e.TimeCreated $d.UserContext '' $d.TaskName
}
foreach ($e in Get-Ev 'Microsoft-Windows-WMI-Activity/Operational' 5861) {
    $msg = "$($e.Message)" -replace '\s+', ' '
    $sev = if ($msg -match 'SCM Event Log') { 'ASAGI' } else { 'ORTA' }
    Add-Finding $sev 'WMI daimi abunelik' $e.TimeCreated '' '' $msg.Substring(0, [math]::Min(300, $msg.Length))
}

# ---------------- 5. Log silinmesi ve audit ----------------
Write-Host "[5/7] Log silinmesi..." -ForegroundColor Cyan
foreach ($e in Get-Ev 'Security' 1102, 4719) {
    $d = Get-Data $e
    if ($e.Id -eq 1102) { Add-Finding 'KRITIK' 'Security log SILINIB' $e.TimeCreated $d.SubjectUserName '' 'Izleri gizletmek cehdi ola biler' }
    else { Add-Finding 'ORTA' 'Audit siyaseti deyisdi' $e.TimeCreated $d.SubjectUserName '' "Subcategory: $($d.SubcategoryGuid) $($d.AuditPolicyChanges)" }
}
foreach ($e in Get-Ev 'System' 104) {
    if ($e.ProviderName -ne 'Microsoft-Windows-Eventlog') { continue }
    $d = Get-Data $e
    Add-Finding 'YUKSEK' 'Event log silinib' $e.TimeCreated $d.SubjectUserName '' "Log: $($d.Channel)"
}

# ---------------- 6. Subheli PowerShell / proses / Defender ----------------
Write-Host "[6/7] PowerShell, proses ve Defender..." -ForegroundColor Cyan
$patterns = [ordered]@{
    'Kodlanmis komanda'      = '\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}'
    'Base64 acma'            = 'FromBase64String'
    'Internetden yukleme'    = 'DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|\biwr\b|Start-BitsTransfer|certutil(\.exe)?\s.*-urlcache|bitsadmin(\.exe)?\s.*/transfer'
    'Yaddasda icra'          = '\bIEX\b|Invoke-Expression|Reflection\.Assembly\]::Load'
    'Gizli pencere'          = '-w(indowstyle)?\s+h(idden)?\b'
    'Defender zeifletme'     = 'Add-MpPreference\s+.*-Exclusion|Set-MpPreference\s+.*-Disable'
    'Log/backup silme'       = 'wevtutil(\.exe)?\s+cl\b|Clear-EventLog|vssadmin(\.exe)?\s+delete\s+shadows|wbadmin(\.exe)?\s+delete'
    'Firewall sondurme'      = 'netsh\s+advfirewall\s+set\s+.*state\s+off|Set-NetFirewallProfile\s+.*-Enabled\s+False'
    'Hesab elave etme'       = '\bnet1?(\.exe)?\s+(user|localgroup)\s+.*\s/add'
}
$cmdHits = [ordered]@{}

function Test-Command([string]$Text, $Time, [string]$Source, [string]$User) {
    if (-not $Text) { return }
    $flat = $Text -replace '\s+', ' '
    $labels = @(); $index = -1
    foreach ($k in $patterns.Keys) {
        $m = [regex]::Match($flat, $patterns[$k], 'IgnoreCase')
        if ($m.Success) { $labels += $k; if ($index -lt 0) { $index = $m.Index } }
    }
    if (-not $labels) { return }
    $safe = Hide-Secret $flat
    $from = [math]::Max(0, [math]::Min($index - 60, $safe.Length - 1))
    $snippet = $safe.Substring($from, [math]::Min(300, $safe.Length - $from))
    $key = "$Source|$snippet"
    if ($cmdHits.Contains($key)) {
        $cmdHits[$key].Hits++
        if ($Time -gt $cmdHits[$key].Time) { $cmdHits[$key].Time = $Time }
    }
    else {
        $cmdHits[$key] = @{ Time = $Time; Hits = 1; Labels = $labels; Source = $Source; User = $User; Snippet = $snippet }
    }
}

foreach ($e in Get-Ev 'Microsoft-Windows-PowerShell/Operational' 4104) {
    $d = Get-Data $e
    if ($PSCommandPath -and $d.Path -eq $PSCommandPath) { continue }   # oz scriptimiz
    Test-Command $d.ScriptBlockText $e.TimeCreated 'PowerShell 4104' "$($e.UserId)"
}
foreach ($e in Get-Ev 'Security' 4688) {
    $d = Get-Data $e
    Test-Command $d.CommandLine $e.TimeCreated 'Proses 4688' $d.SubjectUserName
}
foreach ($h in $cmdHits.Values) {
    $serious = @($h.Labels | Where-Object { $_ -in 'Kodlanmis komanda', 'Defender zeifletme', 'Log/backup silme', 'Firewall sondurme' })
    $sev = if ($serious.Count -or $h.Labels.Count -ge 2) { 'YUKSEK' } else { 'ORTA' }
    Add-Finding $sev ("Subheli komanda: " + ($h.Labels -join ', ')) $h.Time $h.User '' "$($h.Source), $($h.Hits) defe: $($h.Snippet)"
}

foreach ($e in Get-Ev 'Microsoft-Windows-Windows Defender/Operational' 1116, 1117, 5001, 5007) {
    $d = Get-Data $e
    switch ($e.Id) {
        1116 { Add-Finding 'YUKSEK' 'Defender tehdid askarladi' $e.TimeCreated $d['Detection User'] '' "$($d['Threat Name']) - $($d['Path'])" }
        1117 { Add-Finding 'ORTA' 'Defender tedbir gordu' $e.TimeCreated $d['Detection User'] '' "$($d['Threat Name']): $($d['Action Name'])" }
        5001 { Add-Finding 'YUKSEK' 'Defender real-time qoruma sonduruldu' $e.TimeCreated '' '' 'Siz etmemisinizse, ciddidir' }
        5007 { if ($d['New Value'] -match 'Exclusions') { Add-Finding 'YUKSEK' 'Defender istisnasi elave edildi' $e.TimeCreated '' '' $d['New Value'] } }
    }
}

# ---------------- 7. Hazirki sebeke elaqeleri ----------------
Write-Host "[7/7] Aktiv elaqeler..." -ForegroundColor Cyan
$procs = @{}
foreach ($p in Get-Process) { $procs[[int]$p.Id] = $p }
$procs.Values | Where-Object { $_.ProcessName -match $remoteTools } | Sort-Object ProcessName -Unique | ForEach-Object {
    Add-Finding 'ORTA' 'Uzaqdan idare proqrami isleyir' (Get-Date) '' '' "$($_.ProcessName) $($_.Path). Siz qurmamisinizsa, silin."
}
if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
    $listen = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalPort })
    foreach ($c in @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)) {
        $ip = Format-IP $c.RemoteAddress
        $type = Get-IPType $ip
        if ($type -eq 'lokal') { continue }
        $p = $procs[[int]$c.OwningProcess]
        $dir = if ($listen -contains $c.LocalPort) { 'Gelen' } else { 'Geden' }
        $active.Add([pscustomobject]@{
            Istiqamet = $dir; IP = $ip; IPNovu = $type; UzaqPort = $c.RemotePort; LokalPort = $c.LocalPort
            Proses = $p.ProcessName; PID = $c.OwningProcess; Yol = $p.Path
        })
        if ($p.Path -match '\\(Temp|Users\\Public|PerfLogs)\\') {
            Add-Finding 'YUKSEK' 'Temp/Public qovlugundan proses sebekeye qosulub' (Get-Date) '' $ip "$($p.Path) (PID $($c.OwningProcess))"
        }
        if ($dir -eq 'Gelen' -and $TrustedIP -notcontains $ip) {
            if ($c.LocalPort -in 22, 23, 3389, 5900, 5985, 5986 -or ($c.LocalPort -eq 445 -and $type -eq 'xarici')) {
                $sev = if ($type -eq 'xarici') { 'YUKSEK' } else { 'ORTA' }
                Add-Finding $sev 'HAZIRDA aktiv uzaqdan elaqe' (Get-Date) '' $ip "Lokal port $($c.LocalPort), proses $($p.ProcessName)"
            }
        }
    }
}
else { Add-Note 'Get-NetTCPConnection tapilmadi, aktiv elaqeler yoxlanmadi.' }

try {
    $ts = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop
    if ($ts.fDenyTSConnections -eq 0) { Add-Finding 'INFO' 'RDP aciqdir' (Get-Date) '' '' 'Lazim deyilse sondurun; 3389 portunu internete acmayin.' }
}
catch { Add-Note 'RDP ayari oxunmadi.' }

try {
    $oldest = Get-WinEvent -LogName Security -MaxEvents 1 -Oldest -ErrorAction Stop
    if ($oldest.TimeCreated -gt $start) { Add-Note "Security log yalniz $(Format-Time $oldest.TimeCreated) tarixinden baslayir, ondan evvelkiler yoxdur." }
}
catch { Add-Note 'Security logun baslangic tarixi oxunmadi.' }

# ---------------- Hesabat ----------------
# Log melumatini hucum eden yaza biler: Excel formula injection-a qarsi
function Protect-Csv($Rows) {
    foreach ($r in $Rows) {
        $o = [ordered]@{}
        foreach ($p in $r.PSObject.Properties) {
            $v = $p.Value
            if ($v -is [string] -and $v.Length -gt 1 -and $v -match '^[=+\-@\t\r]') { $v = "'" + $v }
            $o[$p.Name] = $v
        }
        [pscustomobject]$o
    }
}

$order = @{ KRITIK = 0; YUKSEK = 1; ORTA = 2; ASAGI = 3; INFO = 4 }
$sorted = @($findings | Sort-Object @{ Expression = { $order[$_.Seviyye] } }, @{ Expression = { $_.Vaxt }; Descending = $true })

$reports = @(
    @{ Title = 'Tapintilar'; File = 'tapintilar.csv'; Rows = $sorted }
    @{ Title = 'Basqa IP-lerden qosulmalar'; File = 'qosulmalar.csv'; Rows = $connSummary }
    @{ Title = 'Ugursuz girisler'; File = 'ugursuz_girisler.csv'; Rows = $failSummary }
    @{ Title = 'Hazirki sebeke elaqeleri'; File = 'aktiv_elaqeler.csv'; Rows = $active.ToArray() }
)

$body = "<h1>Tehlukesizlik hesabati</h1><p>$([System.Net.WebUtility]::HtmlEncode($env:COMPUTERNAME)) | son $Days gun | $(Format-Time (Get-Date))</p>"
foreach ($n in $notes) { $body += "<p class='n'>Qeyd: $([System.Net.WebUtility]::HtmlEncode($n))</p>" }
foreach ($rep in $reports) {
    $body += "<h2>$($rep.Title) ($($rep.Rows.Count))</h2>"
    if ($rep.Rows.Count) {
        Protect-Csv $rep.Rows | Export-Csv -Path (Join-Path $OutDir $rep.File) -NoTypeInformation -Encoding UTF8
        $table = ($rep.Rows | ConvertTo-Html -Fragment) -join "`n"   # ConvertTo-Html deyerleri encode edir
        $body += $table -replace '<tr><td>(KRITIK|YUKSEK|ORTA)</td>', '<tr class="$1"><td>$1</td>'
    }
    else { $body += '<p>Tapilmadi.</p>' }
}
$head = '<meta charset="utf-8"><style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px}table{border-collapse:collapse;font-size:13px}th,td{border:1px solid #ccc;padding:4px 8px;text-align:left;vertical-align:top;word-break:break-word;max-width:700px}th{background:#eee}.KRITIK{background:#f4a6a6}.YUKSEK{background:#fbd0b0}.ORTA{background:#fff1b8}.n{color:#a15c00}</style>'
$htmlPath = Join-Path $OutDir 'hesabat.html'
ConvertTo-Html -Head $head -Body $body | Set-Content -Path $htmlPath -Encoding UTF8

Write-Host "`n===== NETICE (son $Days gun) =====" -ForegroundColor Green
$colors = @{ KRITIK = 'Red'; YUKSEK = 'Red'; ORTA = 'Yellow'; ASAGI = 'Gray'; INFO = 'Gray' }
foreach ($s in 'KRITIK', 'YUKSEK', 'ORTA', 'ASAGI', 'INFO') {
    Write-Host ("{0,-7}: {1}" -f $s, @($sorted | Where-Object { $_.Seviyye -eq $s }).Count) -ForegroundColor $colors[$s]
}
$top = @($sorted | Where-Object { $_.Seviyye -in 'KRITIK', 'YUKSEK' } | Select-Object -First 20)
foreach ($f in $top) {
    Write-Host "[$($f.Seviyye)] $($f.Vaxt) $($f.Kateqoriya) | $($f.Istifadeci) $($f.IP)" -ForegroundColor Red
    Write-Host "    $($f.Detal)"
}
foreach ($n in $notes) { Write-Host "Qeyd: $n" -ForegroundColor DarkYellow }
Write-Host "`nHesabat: $htmlPath" -ForegroundColor Green
