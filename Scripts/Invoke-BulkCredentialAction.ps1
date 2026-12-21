#Requires -Version 5.1
<#
.SYNOPSIS
    Submits CPM Change, Verify or Reconcile for many accounts at once.
.DESCRIPTION
    Select accounts by safe, search text, explicit IDs, a CSV, or only those whose last CPM status
    is "failure". Each account is marked for the action; the CPM processes it on its next cycle.
    Supports -WhatIf and -Confirm.

    Change can use a password you choose (-ChangeMode):
      Generated  The CPM generates the password per the platform policy (the default).
      Specified  The CPM changes the target, and the Vault, to the password you give, right away.
      VaultOnly  Only the Vault copy is updated to the password you give; the target is not changed.
    For one account, give -NewPassword <SecureString> or you are asked (masked, twice). The same password
    is never set on several accounts: for many accounts use -CsvPath with an AccountId column and a Secret
    column (Password also works), plus an optional ChangeMode column per row. CSV runs never ask for
    passwords: each value becomes a SecureString as it is read and the plain text is cleared. With no mode
    given, a row with a Secret uses Specified and a row without one uses Generated.
    Reconcile cannot take a password: the API does not accept one, so the CPM always generates it.
.EXAMPLE
    .\Invoke-BulkCredentialAction.ps1 -Action Verify -SafeName 'Linux-Root' -WhatIf
.EXAMPLE
    .\Invoke-BulkCredentialAction.ps1 -Action Reconcile -SafeName 'Win-Servers' -FailedOnly
.EXAMPLE
    .\Invoke-BulkCredentialAction.ps1 -Action Change -AccountId 12_34,12_35
.EXAMPLE
    .\Invoke-BulkCredentialAction.ps1 -Action Change -AccountId 12_34 -ChangeMode Specified
    # asks for the new password twice (masked)
.EXAMPLE
    .\Invoke-BulkCredentialAction.ps1 -Action Change -CsvPath .\samples\accounts-change.csv -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)][ValidateSet('Change', 'Verify', 'Reconcile')][string]$Action,
    [string]$SafeName,
    [string]$Search,
    [string[]]$AccountId,
    [switch]$FailedOnly,
    # CSV with an AccountId column (Change also reads Secret/Password and ChangeMode columns).
    [string]$CsvPath,
    [ValidateSet('Generated', 'Specified', 'VaultOnly')][string]$ChangeMode,
    [System.Security.SecureString]$NewPassword,
    [int]$DelayMilliseconds = 200,
    [string]$IdentityUrl,
    [string]$Subdomain,
    [Alias('PvwaUrl')][string]$PCloudUrl,
    [System.Management.Automation.PSCredential]$Credential,
    [ValidateSet('ServiceUser', 'Interactive', 'CyberArk', 'LDAP')][string]$AuthMethod,

    # -Log records the run (screen output and what you type at normal prompts) to Logs\ in the IdiraPCloud folder.
    [switch]$Log,
    [string]$LogPath
)

. (Join-Path $PSScriptRoot '_Common.ps1')
if ($Log -and -not $global:PCloudLogActive) { Invoke-PCloudLogged -ScriptPath $PSCommandPath -Bound $PSBoundParameters -Path $LogPath; return }
Connect-PCloudIfNeeded -IdentityUrl $IdentityUrl -Subdomain $Subdomain -PCloudUrl $PCloudUrl -Credential $Credential -AuthMethod $AuthMethod

if (-not $SafeName -and -not $Search -and -not $AccountId -and -not $CsvPath) {
    throw 'Select accounts with -SafeName, -Search, -AccountId or -CsvPath.'
}
if ($Action -eq 'Reconcile' -and ($NewPassword -or $ChangeMode)) {
    throw 'Reconcile cannot use a specified password: the API does not accept one, so the CPM always generates it. Use -Action Change -ChangeMode Specified (or VaultOnly) to set a password you choose.'
}
if ($Action -ne 'Change' -and ($NewPassword -or $ChangeMode)) { throw '-ChangeMode and -NewPassword are only used by -Action Change.' }
if ($CsvPath -and $NewPassword) { throw 'A CSV run takes passwords from its Secret column only. Leave out -NewPassword.' }

# Per-account passwords, keyed by account ID. Each is a read-only SecureString, disposed in the finally below.
$secrets = @{}
$rowModes = @{}
$createdNewPassword = $false
$csvHadSecrets = $false

try {
if ($CsvPath) {
    if (-not (Test-Path -LiteralPath $CsvPath -PathType Leaf)) { throw "CSV not found: $CsvPath" }
    $rows = @(Import-Csv -LiteralPath $CsvPath)
    if ($rows.Count -eq 0) { throw "The CSV has no rows: $CsvPath" }
    $cols = @($rows[0].PSObject.Properties | ForEach-Object { $_.Name })
    if ($cols -notcontains 'AccountId') { throw 'The CSV needs an AccountId column.' }
    $secretCol = @('Secret', 'Password') | Where-Object { $cols -contains $_ } | Select-Object -First 1
    if ($secretCol -and $Action -ne 'Change') {
        Write-Warning ("{0} cannot use a specified password, so the '{1}' column is ignored." -f $Action, $secretCol)
    }
    $ids = New-Object System.Collections.Generic.List[string]
    foreach ($row in $rows) {
        $id = ([string]$row.AccountId).Trim()
        $plain = $null
        if ($secretCol) { $plain = [string]$row.$secretCol; $row.$secretCol = $null }
        if (-not $id) { $plain = $null; continue }
        $ids.Add($id)
        if ($plain -and $Action -eq 'Change') {
            # Not trimmed: spaces can be part of a password.
            $ss = New-Object System.Security.SecureString
            foreach ($ch in $plain.ToCharArray()) { $ss.AppendChar($ch) }
            $ss.MakeReadOnly()
            if ($secrets.ContainsKey($id)) { $secrets[$id].Dispose() }
            $secrets[$id] = $ss
            $csvHadSecrets = $true
        }
        $plain = $null
        if ($cols -contains 'ChangeMode' -and ([string]$row.ChangeMode).Trim()) {
            $m = ([string]$row.ChangeMode).Trim()
            $hit = @('Generated', 'Specified', 'VaultOnly') | Where-Object { $_ -eq $m }
            if (-not $hit) { throw ("Row for {0}: ChangeMode '{1}' is not valid. Use Generated, Specified or VaultOnly." -f $id, $m) }
            $rowModes[$id] = @($hit)[0]
        }
    }
    if ($secretCol) { $csvHadSecrets = $true }
    $AccountId = @($AccountId) + $ids.ToArray() | Where-Object { $_ }
}

if ($AccountId) {
    $accounts = @($AccountId | ForEach-Object { Get-PCloudAccount -Id $_ })
} else {
    $p = @{}
    if ($SafeName) { $p['SafeName'] = $SafeName }
    if ($Search) { $p['Search'] = $Search }
    $accounts = @(Get-PCloudAccount @p)
}
if ($FailedOnly) {
    $accounts = @($accounts | Where-Object { $_.secretManagement -and $_.secretManagement.status -eq 'failure' })
}
Write-Host ("{0} account(s) selected for {1}." -f $accounts.Count, $Action)

if ($Action -eq 'Change' -and -not $CsvPath -and ($ChangeMode -eq 'Specified' -or $ChangeMode -eq 'VaultOnly' -or $NewPassword)) {
    # One password for one account only: the same password is never set on several accounts.
    if ($accounts.Count -ne 1) {
        throw ('A specified password applies to one account, and {0} are selected. For several accounts, use -CsvPath with AccountId and Secret columns so each gets its own password.' -f $accounts.Count)
    }
    if (-not $NewPassword) {
        $a = $accounts[0]
        $NewPassword = Read-PCloudNewPassword -Label ('{0}@{1} in safe {2}' -f $a.userName, $a.address, $a.safeName)
        if (-not $NewPassword) { Write-Host 'No password entered. Nothing changed.'; return }
        $createdNewPassword = $true
    }
    $secrets[[string]$accounts[0].id] = $NewPassword
}

$results = foreach ($a in $accounts) {
    $label = '{0} ({1}@{2}, safe {3})' -f $a.id, $a.userName, $a.address, $a.safeName
    if (-not $PSCmdlet.ShouldProcess($label, $Action)) { continue }
    $ok = $true
    $msg = $null
    try {
        switch ($Action) {
            'Change' {
                $pw = $secrets[[string]$a.id]
                $mode = $ChangeMode
                if ($rowModes.ContainsKey([string]$a.id)) { $mode = $rowModes[[string]$a.id] }
                if (-not $mode) { if ($pw) { $mode = 'Specified' } else { $mode = 'Generated' } }
                if ($mode -ne 'Generated' -and -not $pw) { throw ('ChangeMode {0} needs a password, and none was given for this account.' -f $mode) }
                switch ($mode) {
                    'Specified' { Invoke-PCloudAccountChange -Id $a.id -NewPassword $pw -Confirm:$false | Out-Null; $msg = 'Specified password (CPM sets it on the target now)' }
                    'VaultOnly' { Invoke-PCloudAccountChange -Id $a.id -NewPassword $pw -VaultOnly -Confirm:$false | Out-Null; $msg = 'Vault only (target not changed)' }
                    default { Invoke-PCloudAccountChange -Id $a.id -Confirm:$false | Out-Null; $msg = 'CPM-generated password' }
                }
            }
            'Verify' { Invoke-PCloudAccountVerify -Id $a.id -Confirm:$false | Out-Null }
            'Reconcile' { Invoke-PCloudAccountReconcile -Id $a.id -Confirm:$false | Out-Null }
        }
    } catch {
        $ok = $false
        $msg = $_.Exception.Message
        Write-Warning "$label : $msg"
    }
    [pscustomobject]@{ AccountId = $a.id; UserName = $a.userName; Address = $a.address; SafeName = $a.safeName; Action = $Action; Submitted = $ok; Message = $msg }
    if ($DelayMilliseconds -gt 0) { Start-Sleep -Milliseconds $DelayMilliseconds }
}

$results = @($results)
} finally {
    # Passwords read from the CSV, and one asked for here, are disposed. A -NewPassword passed in belongs to the caller.
    foreach ($k in @($secrets.Keys)) {
        if ($createdNewPassword -or -not [object]::ReferenceEquals($secrets[$k], $NewPassword)) { $secrets[$k].Dispose() }
    }
    $secrets.Clear()
    if ($csvHadSecrets) {
        Write-Warning ('{0} contains plain-text passwords. Delete it securely now (for example with a secure-delete tool), and empty the Recycle Bin.' -f $CsvPath)
    }
}

$results | Format-Table AccountId, UserName, Address, SafeName, Submitted, Message -AutoSize
Write-Host ("Submitted: {0}  Failed: {1}" -f @($results | Where-Object { $_.Submitted }).Count, @($results | Where-Object { -not $_.Submitted }).Count)
