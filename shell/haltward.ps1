# Haltward shell add-on for PowerShell. Checks each line when it is entered, before it runs.
# Without a full language or an editor for the line there is no Enter key to follow.
if ($global:__HaltwardBin -or $ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { return }
if (-not (Get-Module PSReadLine)) { return }
$global:__HaltwardBin = Join-Path (Split-Path -Parent $PSScriptRoot) 'haltward.exe'

# What Haltward says about a line, and whether it must not run. An empty answer means that all is well.
function global:__HaltwardCheck([string] $Line) {
    $start = New-Object Diagnostics.ProcessStartInfo $global:__HaltwardBin, 'check-command --hook'
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $start.RedirectStandardOutput = $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = [Text.Encoding]::UTF8
    $program = [Diagnostics.Process]::Start($start)
    try {
        $said = $program.StandardOutput.ReadToEndAsync()
        $bytes = [Text.Encoding]::UTF8.GetBytes($Line)
        $program.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
        $program.StandardInput.Close()
        if (-not $program.WaitForExit(2000)) { $program.Kill(); return @('', $false) }
        return @($said.Result.Trim(), ($program.ExitCode -eq 1))
    } finally { $program.Dispose() }
}

$enter = {
    $line = $cursor = $null
    [Microsoft.PowerShell.PSConsoleReadLine]::GetBufferState([ref] $line, [ref] $cursor)
    $said, $stop = '', $false
    if ($line.Trim() -and (Test-Path -LiteralPath $global:__HaltwardBin)) {
        # A fault here must never keep anyone from running a command.
        try { $said, $stop = __HaltwardCheck $line } catch { }
    }
    if ($said) {
        [Microsoft.PowerShell.PSConsoleReadLine]::SetCursorPosition($line.Length)
        [Console]::WriteLine()
        [Console]::WriteLine($said)
        if ($stop) { [Microsoft.PowerShell.PSConsoleReadLine]::RevertLine() }
        [Microsoft.PowerShell.PSConsoleReadLine]::InvokePrompt($null, [Console]::CursorTop)
        if ($stop) { return }
    }
    [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
}
# Prompts such as Oh My Posh give Enter work of their own, and both cannot share it.
$now = Get-PSReadLineKeyHandler -Bound | Where-Object { $_.Key -eq 'Enter' }
if ($now | Where-Object { $_.Function -notin 'AcceptLine', 'ValidateAndAcceptLine', 'ViAcceptLine' }) {
    Write-Host 'Haltward: something else already uses your Enter key, so commands are not checked before they run.'
} elseif ((Get-PSReadLineOption).EditMode -eq 'Vi') {
    foreach ($mode in 'Insert', 'Command') { Set-PSReadLineKeyHandler -Key Enter -ViMode $mode -ScriptBlock $enter }
} else {
    Set-PSReadLineKeyHandler -Key Enter -BriefDescription Haltward -ScriptBlock $enter
}
Remove-Variable enter, now, mode -ErrorAction SilentlyContinue
