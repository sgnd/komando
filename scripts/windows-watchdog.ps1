# windows-watchdog.ps1 DEADLINE_TICKS DUMP_FILE STOP_FILE START_FILE: Windows PowerShell 5.1.
# Runs detached beside the Windows CI job. At the deadline it writes the
# process tree to DUMP_FILE and kills the go test tree, so a hang outside the
# test binary's own timer ends the job red with evidence, not a silent cancel
# at the job limit. Before the kill it also writes go.exe's thread wait
# reasons and CPU time, the go-build executables in the temp folders (was
# the test binary linked?) and Windows Defender's status, exclusions and
# detections. A failed query prints why and never stops the watchdog; each
# list is capped at 40 lines. Writes one line to START_FILE as it starts, so
# the log shows it was alive. Exits at once when STOP_FILE exists (tests
# finished). Lines holding TOKEN or SECRET are masked.
param(
    [Parameter(Mandatory = $true)][long]$DeadlineTicks,
    [Parameter(Mandatory = $true)][string]$DumpFile,
    [Parameter(Mandatory = $true)][string]$StopFile,
    [Parameter(Mandatory = $true)][string]$StartFile
)
$ErrorActionPreference = 'Continue'
$deadline = New-Object DateTime -ArgumentList $DeadlineTicks, 'Utc'
("watchdog started, deadline {0:HH:mm} UTC" -f $deadline) | Out-File -FilePath $StartFile -Encoding utf8

while ([DateTime]::UtcNow -lt $deadline) {
    if (Test-Path -LiteralPath $StopFile) { exit 0 }
    Start-Sleep -Seconds 10
}
if (Test-Path -LiteralPath $StopFile) { exit 0 }

function Get-Procs {
    Get-CimInstance Win32_Process |
        Select-Object ProcessId, ParentProcessId, CreationDate, Name, CommandLine
}
$procs = @(Get-Procs)
$ids = @{}
foreach ($p in $procs) { $ids[[int]$p.ProcessId] = $true }
$kids = @{}
foreach ($p in ($procs | Sort-Object CreationDate)) {
    $parent = [int]$p.ParentProcessId
    if ($parent -eq [int]$p.ProcessId -or -not $ids.ContainsKey($parent)) { $parent = -1 }
    if (-not $kids.ContainsKey($parent)) { $kids[$parent] = New-Object System.Collections.ArrayList }
    [void]$kids[$parent].Add($p)
}
$lines = New-Object System.Collections.ArrayList
$seen = @{}
function Add-Tree([int]$parent, [int]$depth) {
    if (-not $kids.ContainsKey($parent)) { return }
    foreach ($p in $kids[$parent]) {
        $id = [int]$p.ProcessId
        if ($seen.ContainsKey($id)) { continue }
        $seen[$id] = $true
        $cmd = [string]$p.CommandLine
        if ($cmd -match 'TOKEN|SECRET') { $cmd = '[masked]' }
        [void]$lines.Add(('{0}{1} ppid={2} {3:u} {4} {5}' -f ('  ' * $depth), $p.ProcessId, $p.ParentProcessId, $p.CreationDate, $p.Name, $cmd))
        Add-Tree $id ($depth + 1)
    }
}
Add-Tree (-1) 0
# anything left sits in a parent loop (a reused pid): print it as a root
foreach ($p in ($procs | Sort-Object CreationDate)) {
    if (-not $seen.ContainsKey([int]$p.ProcessId)) {
        $kids[-2] = New-Object System.Collections.ArrayList
        [void]$kids[-2].Add($p)
        Add-Tree (-2) 0
    }
}
$head = 'watchdog: deadline reached at {0:u}, process tree follows' -f [DateTime]::UtcNow
@($head) + $lines | Out-File -FilePath $DumpFile -Encoding utf8 -Width 4000

$targets = @($procs | Where-Object {
        ($_.Name -eq 'go.exe' -and $_.CommandLine -match '\stest(\s|$)') -or
        ($_.Name -like '*.test.exe')
    })

$cap = 40
function Write-Dump($Text) {
    $Text | Out-File -FilePath $DumpFile -Append -Encoding utf8 -Width 4000
}
# Runs $Query under a title. With -Seconds the query runs in a child
# process and is left behind when it does not answer in time, so a stuck
# Defender cmdlet cannot keep the watchdog from the kill below.
function Write-Section([string]$Title, [scriptblock]$Query, [int]$Seconds = 0) {
    Write-Dump "watchdog: $Title"
    $out = New-Object System.Collections.ArrayList
    try {
        if ($Seconds -gt 0) {
            $job = Start-Job -ScriptBlock $Query
            if (Wait-Job -Job $job -Timeout $Seconds) {
                foreach ($l in @(Receive-Job -Job $job -ErrorAction Stop)) { [void]$out.Add([string]$l) }
                Remove-Job -Job $job -Force
            } else {
                [void]$out.Add("no answer after $Seconds s, query left running")
            }
        } else {
            & $Query | ForEach-Object { [void]$out.Add([string]$_) }
        }
    } catch {
        [void]$out.Add(('query failed: {0}' -f $_.Exception.Message))
    }
    if ($out.Count -eq 0) { [void]$out.Add('(nothing)') }
    $shown = @($out | Select-Object -First $cap | ForEach-Object {
            if ($_ -match 'TOKEN|SECRET') { '  [masked]' } else { '  ' + $_ }
        })
    Write-Dump $shown
    if ($out.Count -gt $cap) { Write-Dump ('  ... {0} more lines not shown' -f ($out.Count - $cap)) }
}

$goTest = @($targets | Where-Object { $_.Name -eq 'go.exe' })
if ($goTest.Count -eq 0) { Write-Dump 'watchdog: no go.exe test process to inspect' }
foreach ($g in $goTest) {
    $gid = [int]$g.ProcessId
    Write-Section "go.exe pid $gid counters" {
        $p = Get-Process -Id $gid -ErrorAction Stop
        $cpu = 'n/a'
        try { $cpu = [string]$p.TotalProcessorTime } catch { $cpu = 'n/a (' + $_.Exception.Message + ')' }
        'cpu={0} handles={1} threads={2} working_set_mb={3}' -f $cpu, $p.HandleCount, $p.Threads.Count, [int]($p.WorkingSet64 / 1MB)
    }
    Write-Section "go.exe pid $gid thread wait reasons" {
        $p = Get-Process -Id $gid -ErrorAction Stop
        $rows = @(foreach ($t in $p.Threads) {
                $state = [string]$t.ThreadState
                $wait = '-'
                if ($state -eq 'Wait') { try { $wait = [string]$t.WaitReason } catch { $wait = 'n/a' } }
                $cpu = 'n/a'
                try { $cpu = [string]$t.TotalProcessorTime } catch { $cpu = 'n/a' }
                [pscustomobject]@{ Id = $t.Id; State = $state; Wait = $wait; Cpu = $cpu }
            })
        $rows | Group-Object State, Wait | Sort-Object Count -Descending | ForEach-Object { '{0} threads: {1}' -f $_.Count, $_.Name }
        $rows | ForEach-Object { 'tid={0} state={1} wait={2} cpu={3}' -f $_.Id, $_.State, $_.Wait, $_.Cpu }
    }
}

# Go writes its link output under go-build* in GOTMPDIR, else in the temp
# folder. CI sets TEMP, TMP and GOTMPDIR to RUNNER_TEMP\tmp after this
# watchdog starts, so that folder is listed by its fixed name.
Write-Section 'go-build executables, newest first (is cli.test.exe linked?)' {
    $roots = @($env:TEMP, $env:GOTMPDIR, $(if ($env:RUNNER_TEMP) { Join-Path $env:RUNNER_TEMP 'tmp' })) |
        Where-Object { $_ } | Sort-Object -Unique
    'folders: ' + ($roots -join '; ')
    $files = @()
    foreach ($r in $roots) {
        if (-not (Test-Path -LiteralPath $r)) { continue }
        $files += @(Get-ChildItem -LiteralPath $r -Directory -Filter 'go-build*' -ErrorAction SilentlyContinue |
                ForEach-Object { Get-ChildItem -LiteralPath $_.FullName -Recurse -File -Filter '*.exe' -ErrorAction SilentlyContinue })
    }
    'executables: {0}, named *.test.exe: {1}' -f $files.Count, @($files | Where-Object { $_.Name -like '*.test.exe' }).Count
    $files | Sort-Object LastWriteTimeUtc -Descending | ForEach-Object {
        '{0:u} {1} bytes {2}' -f $_.LastWriteTimeUtc, $_.Length, $_.FullName
    }
}

Write-Section 'Defender status' {
    $s = Get-MpComputerStatus -ErrorAction Stop
    'RealTimeProtectionEnabled={0} AntivirusEnabled={1} AMServiceEnabled={2} BehaviorMonitorEnabled={3}' -f $s.RealTimeProtectionEnabled, $s.AntivirusEnabled, $s.AMServiceEnabled, $s.BehaviorMonitorEnabled
    'QuickScanEndTime={0} FullScanEndTime={1} SignaturesUpdated={2}' -f $s.QuickScanEndTime, $s.FullScanEndTime, $s.AntivirusSignatureLastUpdated
} 30
Write-Section 'Defender exclusions' {
    $m = Get-MpPreference -ErrorAction Stop
    'DisableRealtimeMonitoring={0}' -f $m.DisableRealtimeMonitoring
    $m.ExclusionPath | ForEach-Object { 'ExclusionPath ' + $_ }
    $m.ExclusionProcess | ForEach-Object { 'ExclusionProcess ' + $_ }
    $m.ExclusionExtension | ForEach-Object { 'ExclusionExtension ' + $_ }
} 30
Write-Section 'Defender threat detections, newest first' {
    Get-MpThreatDetection -ErrorAction Stop | Sort-Object InitialDetectionTime -Descending | ForEach-Object {
        '{0:u} threat={1} process={2} resources={3}' -f $_.InitialDetectionTime, $_.ThreatID, $_.ProcessName, ($_.Resources -join ',')
    }
} 30

foreach ($t in $targets) {
    "watchdog: taskkill /T /F /PID $($t.ProcessId) ($($t.Name))" | Out-File -FilePath $DumpFile -Append -Encoding utf8
    & taskkill.exe /T /F /PID $t.ProcessId 2>&1 | Out-File -FilePath $DumpFile -Append -Encoding utf8
}
if ($targets.Count -eq 0) {
    'watchdog: no go test process found to kill' | Out-File -FilePath $DumpFile -Append -Encoding utf8
}
exit 0
