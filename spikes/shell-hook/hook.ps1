Set-PSReadLineKeyHandler -Key Enter -ScriptBlock {
    $line = $null; $cursor = 0
    [Microsoft.PowerShell.PSConsoleReadLine]::GetBufferState([ref]$line, [ref]$cursor)
    if ($line -like '*EVILMARK*') {
        [Microsoft.PowerShell.PSConsoleReadLine]::RevertLine()
        [Console]::WriteLine("`nHaltward stopped this command.")
        [Microsoft.PowerShell.PSConsoleReadLine]::InvokePrompt()
        return
    }
    [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
}
