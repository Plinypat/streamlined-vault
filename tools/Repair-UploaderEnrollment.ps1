param([switch]$Apply, [switch]$PreviousDeviceRevoked)
$ErrorActionPreference = 'Stop'

function Assert-UploaderDirectory {
    param([string]$Path, [string]$Parent, [string]$Leaf)
    $expected = [IO.Path]::GetFullPath((Join-Path $Parent $Leaf))
    if (-not [string]::Equals([IO.Path]::GetFullPath($Path), $expected, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Unexpected repair target. No folder was changed.'
    }
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Repair refuses linked or non-directory installation paths.'
    }
    # Do not traverse linked descendants or move an installation containing them.
    $queue = New-Object 'System.Collections.Generic.Queue[string]'
    $queue.Enqueue($Path)
    while ($queue.Count) {
        foreach ($child in Get-ChildItem -LiteralPath $queue.Dequeue() -Force) {
            if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'Repair refuses an installation containing linked files or folders.'
            }
            if ($child.PSIsContainer) { $queue.Enqueue($child.FullName) }
        }
    }
}

function Assert-UploaderTask {
    param($Task, [string]$Program, [string]$State)
    if (-not $Task) { return }
    $actions = @($Task.Actions)
    $python = Join-Path $Program 'python\python.exe'
    $agent = [regex]::Escape((Join-Path $Program 'vault_agent.py'))
    $config = [regex]::Escape((Join-Path $State 'config.json'))
    if ($actions.Count -ne 1 -or
        -not [string]::Equals($actions[0].Execute.Trim('"'), $python, [StringComparison]::OrdinalIgnoreCase) -or
        $actions[0].Arguments -notmatch ('^\s*"?' + $agent + '"?\s+run\s+--config\s+"?' + $config + '"?\s*$')) {
        throw 'The named scheduled task does not match this uploader. Manual review is required.'
    }
}

function Invoke-UploaderEnrollmentRepair {
    param([switch]$Apply, [switch]$PreviousDeviceRevoked)
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or -not [Environment]::Is64BitProcess) {
        throw 'Open 64-bit PowerShell as Administrator, then run this script again.'
    }
    if ($Apply -and -not $PreviousDeviceRevoked) {
        throw 'Revoke the old device in the portal before using -Apply -PreviousDeviceRevoked.'
    }
    $programParent = [Environment]::GetFolderPath('ProgramFiles')
    $stateParent = [Environment]::GetFolderPath('CommonApplicationData')
    $program = Join-Path $programParent 'Streamlined Vault Uploader'
    $state = Join-Path $stateParent 'StreamlinedVault'
    Assert-UploaderDirectory $program $programParent 'Streamlined Vault Uploader'
    Assert-UploaderDirectory $state $stateParent 'StreamlinedVault'
    $task = @(Get-ScheduledTask -TaskPath '\' | Where-Object TaskName -eq 'Streamlined Vault Uploader')
    if ($task.Count -gt 1) { throw 'Multiple uploader tasks require manual review.' }
    $existingTask = if ($task.Count) { $task[0] } else { $null }
    Assert-UploaderTask $existingTask $program $state
    $stamp = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8)
    if (-not $Apply) {
        Write-Output 'Preview only: the uploader task would be stopped and removed; the two application folders would be renamed with a retired suffix. Source folders and cloud files are not changed.'
        return
    }
    if ($existingTask) {
        if (-not (Test-Path -LiteralPath $state -PathType Container)) { throw 'Task exists without its state folder; manual review is required.' }
        Export-ScheduledTask -TaskName $existingTask.TaskName -TaskPath '\' | Set-Content -LiteralPath (Join-Path $state ('retired-task-' + $stamp + '.xml')) -Encoding UTF8
        Disable-ScheduledTask -TaskName $existingTask.TaskName -TaskPath '\' | Out-Null
        Stop-ScheduledTask -TaskName $existingTask.TaskName -TaskPath '\'
    }
    $python = Join-Path $program 'python\python.exe'
    $deadline = (Get-Date).AddSeconds(15)
    do {
        $running = @(Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.ExecutablePath -eq $python })
        if (-not $running.Count) { break }
        if ((Get-Date) -ge $deadline) { throw 'Uploader is still running. No folders were renamed. Review the stopped task before retrying.' }
        Start-Sleep -Milliseconds 300
    } while ($true)
    if ($existingTask) { Unregister-ScheduledTask -TaskName $existingTask.TaskName -TaskPath '\' -Confirm:$false }
    foreach ($target in @($program, $state)) {
        if (Test-Path -LiteralPath $target) {
            # Same-parent rename preserves the protected ACL and all previous state.
            $leaf = (Split-Path $target -Leaf) + '.retired-' + $stamp
            Rename-Item -LiteralPath $target -NewName $leaf
            Write-Output ('Archived: ' + (Join-Path (Split-Path $target -Parent) $leaf))
        }
    }
    Write-Output 'Local setup archived. Run the current installer with an empty non-patient test folder and a fresh code from the correct workspace. No enrollment code was requested or consumed by this repair.'
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-UploaderEnrollmentRepair -Apply:$Apply -PreviousDeviceRevoked:$PreviousDeviceRevoked
}
