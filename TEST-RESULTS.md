# Validation and Test Results

**Analyst:** Curette Gonzalez  
**Test date:** December 21, 2026 (local time)  
**Environment:** Personal Windows 11 Home, ARM64, Windows PowerShell 5.1  
**Scope:** Authorized, read-only assessment of the listed controls.

## Individual validation

| Test | Observation | Result |
| --- | --- | --- |
| Microsoft Defender query | Antimalware service, antivirus and real-time protection reported enabled | Completed |
| Firewall profile query | Domain, Private and Public reported enabled | Completed |
| Encryption query without elevation | Access denied; could not establish encryption status | Expected permission limitation observed |
| Encryption query with elevation | FullyEncrypted, protection On, 100% | Completed |
| WinGet list query | 11 upgrades available | Completed; further triage required |

The non-elevated encryption query failed before the combined script was tested. The elevated manual query succeeded. This informed the script's explicit unable-to-verify handling. The combined script's failure branches were not separately exercised; do not interpret the manual permission error as verification of every automated exception path.

## Integrated script test

The complete reviewed script was pasted into an administrator Windows PowerShell session. A successful run displayed nine rows and the summary:

```text
Pass: 8 | Review: 1 | Unable to verify: 0
Reports saved successfully in Documents > EndpointSecurityAudit:
```

The script created a dated output folder. I opened the resulting HTML report in Chrome and the CSV report in Excel. Both showed the same control results and observations. The CSV included the three expected columns (Control, Status, Observation) and nine data rows.

| Control | Status | Observed result |
| --- | --- | --- |
| Defender antimalware service | Pass | Enabled |
| Defender antivirus | Pass | Enabled |
| Defender real-time protection | Pass | Enabled |
| Defender security intelligence | Pass | 19.2 hours old; demonstration threshold 48 hours |
| Firewall - Domain | Pass | Enabled |
| Firewall - Private | Pass | Enabled |
| Firewall - Public | Pass | Enabled |
| System drive encryption | Pass | FullyEncrypted; protection On; 100% |
| Software update inventory | Review | 11 available upgrade entries |

## Evidence and privacy

The results in [ObservedResults.csv](evidence/ObservedResults.csv) are a sanitized transcription from the observed console, HTML and CSV screenshots. They are not represented as the original machine-generated report bytes. Raw screenshots are retained privately; the public package omits personal account paths, bookmarks, host names, encryption recovery information and the raw installed software inventory.

## Further validation recommended

- Run the combined script without elevation and confirm that unavailable encryption data is reported as Unable to verify.
- Test unavailable modules, unexpected values, localized or unrecognized WinGet output, and report-write errors in a controlled lab.
- Validate on additional Windows editions, versions and processor architectures before wider deployment.
- Investigate the remaining 11 upgrade entries individually. Assess CVE applicability, compatibility and remediation priority rather than installing all updates indiscriminately.
- For managed enterprise endpoints, map controls to an approved baseline and use an approved deployment method with access controls and centralized reporting.

No formal compliance certification, production deployment, automated remediation or universal endpoint compatibility is claimed. The project used AI-assisted script development with manual execution, troubleshooting and report verification by the analyst.
