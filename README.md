# Detection Lab

My home lab for learning detection engineering, built during my
IT security studies at IT-Högskolan.

## Lab setup
- Windows 11 Enterprise (VMware Workstation)
- Sysmon with SwiftOnSecurity config
- Splunk Enterprise
- Atomic Red Team for simulating attacks

## Structure
- `detections/` – detection rules with SPL, test results and screenshots
- `exercises/` – SPL exercises (if/case, mvfilter, streamstats, macros, etc.)

## Detections
| ID | Detection | MITRE | Tested |
|----|-----------|-------|--------|
| D8 | Shadow copy deletion | T1490 | ✅ |
| D5 | NTDS.dit theft | T1003.003 | ✅ |
