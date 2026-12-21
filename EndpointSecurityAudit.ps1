<#
.SYNOPSIS
Read-only endpoint security assessment for Windows PowerShell 5.1.
.DESCRIPTION
Checks Defender, active firewall profiles, system-drive encryption and the
number of available WinGet upgrades. Writes a local HTML and CSV report.
No security configuration or execution policy is changed; no updates are installed.
A failed/unavailable query is reported as Unable to verify, not Pass or Fail.
The optional 48-hour signature-age threshold is an illustrative local baseline,
not a Microsoft or regulatory compliance requirement.
#>
& {
    $ErrorActionPreference = 'Stop'
    $results = New-Object 'System.Collections.Generic.List[object]'
    $auditTime = Get-Date

    function Add-Check {
        param([string]$Control, [string]$Status, [string]$Observation)
        $results.Add([pscustomobject]@{
            Control = $Control
            Status = $Status
            Observation = $Observation
        })
    }

    function Add-EnabledCheck {
        param([string]$Control, $Value)
        if ($null -eq $Value) {
            Add-Check $Control 'Unable to verify' 'No value returned.'
        } elseif ([string]$Value -eq 'True') {
            Add-Check $Control 'Pass' 'Enabled'
        } elseif ([string]$Value -eq 'False') {
            Add-Check $Control 'Review' 'Reported as disabled; investigate configuration.'
        } else {
            Add-Check $Control 'Unable to verify' 'Unexpected status.'
        }
    }

    Write-Host 'Endpoint security audit - read-only checks' -ForegroundColor Cyan

    # 1. Microsoft Defender
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        if ($null -eq $mp) { throw 'No Defender result returned.' }
    } catch {
        $mp = $null
    }
    Add-EnabledCheck 'Defender antimalware service' $mp.AMServiceEnabled
    Add-EnabledCheck 'Defender antivirus' $mp.AntivirusEnabled
    Add-EnabledCheck 'Defender real-time protection' $mp.RealTimeProtectionEnabled

    $signatureDate = $null
    if ($null -ne $mp -and $null -ne $mp.AntivirusSignatureLastUpdated) {
        try { $signatureDate = [datetime]$mp.AntivirusSignatureLastUpdated } catch {}
    }
    if ($null -eq $signatureDate -or $signatureDate -gt $auditTime) {
        Add-Check 'Defender security intelligence' 'Unable to verify' 'No valid last-update timestamp.'
    } else {
        $age = ($auditTime - $signatureDate).TotalHours
        $ageText = '{0:N1} hours old; local review threshold: 48 hours.' -f $age
        if ($age -le 48) {
            Add-Check 'Defender security intelligence' 'Pass' $ageText
        } else {
            Add-Check 'Defender security intelligence' 'Review' $ageText
        }
    }

    # 2. Windows Firewall: effective policy settings
    try {
        $firewall = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    } catch {
        $firewall = @()
    }
    foreach ($profile in @('Domain','Private','Public')) {
        $matching = @($firewall | Where-Object { $_.Name -eq $profile })
        if ($matching.Count -eq 1) {
            Add-EnabledCheck "Firewall - $profile" $matching[0].Enabled
        } else {
            Add-Check "Firewall - $profile" 'Unable to verify' 'Effective profile query unavailable or ambiguous.'
        }
    }

    # 3. System drive encryption. Does not retrieve or display recovery keys.
    try {
        $volume = @(Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop)
        if ($volume.Count -ne 1) { throw 'No unique system drive result.' }
        $v = $volume[0]
        if ($null -eq $v.VolumeStatus -or $null -eq $v.ProtectionStatus -or $null -eq $v.EncryptionPercentage) {
            throw 'Incomplete encryption status.'
        }
        $observation = 'Volume: {0}; protection: {1}; encrypted: {2}%.' -f $v.VolumeStatus,$v.ProtectionStatus,$v.EncryptionPercentage
        if ([string]$v.ProtectionStatus -eq 'Unknown') {
            Add-Check 'System drive encryption' 'Unable to verify' $observation
        } elseif ([string]$v.VolumeStatus -eq 'FullyEncrypted' -and [string]$v.ProtectionStatus -eq 'On' -and $v.EncryptionPercentage -eq 100) {
            Add-Check 'System drive encryption' 'Pass' $observation
        } else {
            Add-Check 'System drive encryption' 'Review' $observation
        }
    } catch {
        Add-Check 'System drive encryption' 'Unable to verify' 'Query unavailable. Check permissions or Device Encryption settings.'
    }

    # 4. WinGet: package upgrade count only. Never install or upgrade packages.
    try {
        $winget = Get-Command winget.exe -CommandType Application -ErrorAction Stop
        # Native command stderr may produce nonterminating records in PowerShell 5.1.
        # Capture locally; never add raw inventory or source errors to the report.
        $previousErrorPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $wingetOutput = @(& $winget.Source list --upgrade-available --disable-interactivity 2>&1)
            $wingetExit = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $previousErrorPreference
        }
        if ($wingetExit -ne 0) { throw 'WinGet returned nonzero exit code.' }
        $count = $null
        foreach ($line in $wingetOutput) {
            if ([string]$line -match '^\s*(\d+)\s+upgrades?\s+available\.?\s*$') {
                $count = [int]$Matches[1]
            }
        }
        if ($null -eq $count) {
            Add-Check 'Software update inventory' 'Unable to verify' 'No explicit English-language upgrade count. Review WinGet output manually.'
        } elseif ($count -eq 0) {
            Add-Check 'Software update inventory' 'Pass' 'WinGet explicitly reported zero upgrades; not a comprehensive vulnerability scan.'
        } else {
            Add-Check 'Software update inventory' 'Review' ("{0} available upgrade entries; validate against vendor advisories." -f $count)
        }
    } catch {
        Add-Check 'Software update inventory' 'Unable to verify' 'WinGet query failed or is unavailable. Run the list command manually.'
    }

    # 5. Local reporting: no host name, user name, IP address, package names or keys.
    $passCount = @($results | Where-Object Status -eq 'Pass').Count
    $reviewCount = @($results | Where-Object Status -eq 'Review').Count
    $unknownCount = @($results | Where-Object Status -eq 'Unable to verify').Count

    $results | Format-Table -AutoSize -Wrap
    Write-Host ("Pass: {0} | Review: {1} | Unable to verify: {2}" -f $passCount,$reviewCount,$unknownCount)

    try {
        $documents = [Environment]::GetFolderPath('MyDocuments')
        if ([string]::IsNullOrWhiteSpace($documents)) { throw 'Documents path unavailable.' }
        $folderName = '{0}-{1}' -f ($auditTime.ToString('yyyyMMdd-HHmmss')),([guid]::NewGuid().ToString('N').Substring(0,8))
        $reportFolder = Join-Path (Join-Path $documents 'EndpointSecurityAudit') $folderName
        New-Item -Path $reportFolder -ItemType Directory -Force -ErrorAction Stop | Out-Null

        $css = @'
<style>
body{font-family:Segoe UI,Arial,sans-serif;background:#f4f6f9;color:#1f2937;margin:36px}
h1{color:#173553} h2{font-size:18px} p{max-width:880px;line-height:1.55}
table{border-collapse:collapse;background:#fff;width:100%;max-width:1100px}
th{background:#173553;color:#fff;text-align:left} th,td{padding:12px;border:1px solid #cbd5e1;vertical-align:top}
tr:nth-child(even){background:#eef3f7} .summary{padding:16px;background:#dfeaf5;max-width:1066px}
</style>
'@
        $intro = "<h1>Endpoint Security Assessment</h1><p>Generated: $($auditTime.ToString('yyyy-MM-dd HH:mm:ss')) (local time)</p><p class='summary'><strong>Pass:</strong> $passCount &nbsp; <strong>Review:</strong> $reviewCount &nbsp; <strong>Unable to verify:</strong> $unknownCount</p>"
        $notes = '<h2>Scope and interpretation</h2><p>Read-only point-in-time review against a demonstration baseline. Review means follow-up is required; an available package upgrade is not proof of a CVE. Unable to verify means the check could not establish a result. Signature age uses an illustrative 48-hour threshold. Not a comprehensive compliance certification, vulnerability scan, or evidence of absence of compromise.</p>'
        $htmlPath = Join-Path $reportFolder 'EndpointSecurityReport.html'
        $csvPath = Join-Path $reportFolder 'EndpointSecurityReport.csv'
        $results | ConvertTo-Html -Title 'Endpoint Security Assessment' -Head $css -PreContent $intro -PostContent $notes | Out-File -FilePath $htmlPath -Encoding utf8
        $results | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
        Write-Host 'Reports saved successfully in Documents > EndpointSecurityAudit:' -ForegroundColor Green
        Write-Host $reportFolder
    } catch {
        Write-Warning 'Report creation did not complete. Console assessment remains available. Check Documents folder access.'
    }
}
