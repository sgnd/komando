# windows-watchdog.ps1 DEADLINE_TICKS DUMP_FILE STOP_FILE: Windows PowerShell 5.1.
# Runs detached beside the Windows CI job. At the deadline it writes the
# process tree to DUMP_FILE and kills the go test tree, so a hang outside the
# test binary's own timer ends the job red with evidence, not a silent cancel
# at the job limit. Exits at once when STOP_FILE exists (tests finished).
# Command lines holding TOKEN or SECRET are masked.
param(
    [Parameter(Mandatory = $true)][long]$DeadlineTicks,
    [Parameter(Mandatory = $true)][string]$DumpFile,
    [Parameter(Mandatory = $true)][string]$StopFile
)
$ErrorActionPreference = 'Continue'
$deadline = New-Object DateTime -ArgumentList $DeadlineTicks, 'Utc'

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
    if (-not $ids.ContainsKey($parent)) { $parent = 0 }
    if (-not $kids.ContainsKey($parent)) { $kids[$parent] = New-Object System.Collections.ArrayList }
    [void]$kids[$parent].Add($p)
}
$lines = New-Object System.Collections.ArrayList
function Add-Tree([int]$parent, [int]$depth) {
    if (-not $kids.ContainsKey($parent)) { return }
    foreach ($p in $kids[$parent]) {
        $cmd = [string]$p.CommandLine
        if ($cmd -match 'TOKEN|SECRET') { $cmd = '[masked]' }
        [void]$lines.Add(('{0}{1} ppid={2} {3:u} {4} {5}' -f ('  ' * $depth), $p.ProcessId, $p.ParentProcessId, $p.CreationDate, $p.Name, $cmd))
        if ($depth -lt 12) { Add-Tree ([int]$p.ProcessId) ($depth + 1) }
    }
}
Add-Tree 0 0
$head = 'watchdog: deadline reached at {0:u}, process tree follows' -f [DateTime]::UtcNow
@($head) + $lines | Out-File -FilePath $DumpFile -Encoding utf8 -Width 4000

$targets = @($procs | Where-Object {
        ($_.Name -eq 'go.exe' -and $_.CommandLine -match '\stest(\s|$)') -or
        ($_.Name -like '*.test.exe')
    })
foreach ($t in $targets) {
    "watchdog: taskkill /T /F /PID $($t.ProcessId) ($($t.Name))" | Out-File -FilePath $DumpFile -Append -Encoding utf8
    & taskkill.exe /T /F /PID $t.ProcessId 2>&1 | Out-File -FilePath $DumpFile -Append -Encoding utf8
}
if ($targets.Count -eq 0) {
    'watchdog: no go test process found to kill' | Out-File -FilePath $DumpFile -Append -Encoding utf8
}
exit 0
