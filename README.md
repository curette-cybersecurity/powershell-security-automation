# PowerShell Security Automation & Endpoint Compliance

**Curette Gonzalez | Independent cybersecurity portfolio project | December 21, 2026**

## Project overview

I validated a reusable Windows PowerShell security audit on my personal Windows 11 Home ARM64 endpoint. The script was developed with AI assistance; I performed the individual checks, troubleshot the permissions issue, ran the combined script, and verified the actual HTML and CSV reports. It demonstrates read-only security assessment, exception handling and reporting relevant to endpoint management, SOC operations and IT compliance workflows.

The audit queries existing Windows security controls. It does not install software, change protection settings, alter the PowerShell execution policy or transmit audit reports. WinGet uses its configured package sources to determine update availability.

## Verified results

| Result | Count |
| --- | ---: |
| Pass against the demonstration baseline | 8 |
| Requires review | 1 |
| Unable to verify | 0 |
| Total checks | 9 |

Microsoft Defender's antimalware service, antivirus and real-time protection were enabled. Security intelligence was 19.2 hours old, within the demonstration 48-hour review threshold. All three effective firewall profiles were enabled. The system drive was fully encrypted, with protection on. WinGet reported 11 available upgrade entries; those entries require individual assessment against vendor advisories.

The script completed successfully and generated both an HTML and a CSV report, which I opened and reviewed.

## Repository contents

- [EndpointSecurityAudit.ps1](EndpointSecurityAudit.ps1) — tested PowerShell script
- [TEST-RESULTS.md](TEST-RESULTS.md) — validation procedure, results and limitations
- [evidence/ObservedResults.csv](evidence/ObservedResults.csv) — sanitized transcription of the observed report values, not the original machine-generated file

## How to run

1. Use a Windows endpoint you own or are authorized to assess. Review the source before execution.
2. Open Windows PowerShell 5.1. The encryption query may need administrator privileges; use elevation only when authorized and needed.
3. Run the trusted local script if permitted under your existing execution policy. Alternatively, for this guided test, I opened the reviewed source in Notepad and pasted its complete contents into an interactive PowerShell session.
4. Review the console table and navigate to Documents > EndpointSecurityAudit > the generated dated folder.
5. Open EndpointSecurityReport.html in a browser and EndpointSecurityReport.csv in a spreadsheet application or text editor.

Do not weaken security settings or bypass organizational execution controls. Reports are created in the current user's Documents folder, which may be synchronized by OneDrive or another service. Review report contents and storage policy before sharing.

## Interpretation and design

- **Pass**: the queried value met this project's demonstration baseline.
- **Review**: a reported condition requires further analysis, including available software updates.
- **Unable to verify**: the check could not establish a reliable result, for example because a cmdlet was unavailable or permission was denied.

The 48-hour signature-age threshold is illustrative, not an official Microsoft requirement. WinGet's upgrade count is not a vulnerability count; the parser expects an explicit English-language count and otherwise reports an unknown result. This is a limited point-in-time assessment, not a comprehensive compliance certification or proof that an endpoint is secure.

## Microsoft references

- [Get-MpComputerStatus](https://learn.microsoft.com/powershell/module/defender/get-mpcomputerstatus)
- [Get-NetFirewallProfile](https://learn.microsoft.com/powershell/module/netsecurity/get-netfirewallprofile)
- [Get-BitLockerVolume](https://learn.microsoft.com/powershell/module/bitlocker/get-bitlockervolume)
- [WinGet list](https://learn.microsoft.com/en-us/windows/package-manager/winget/list)
