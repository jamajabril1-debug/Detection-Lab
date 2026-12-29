# D8 – Inhibit System Recovery (T1490)

## Vad regeln fångar
Angripare (t.ex. ransomware som Akira) raderar backuper och shadow copies
innan kryptering, så att offret inte kan återställa sina filer.

**MITRE ATT&CK:** T1490 – Inhibit System Recovery

## Data
- Källa: Sysmon Event ID 1 (process skapad)
- Testdata: Splunk attack_data – `T1490/atomic_red_team/windows-sysmon.log`

## SPL
```spl
index=attack_data source="T1490-sysmon.log"
| rex "<EventID>(?<EventID>\d+)</EventID>"
| rex "<Data Name='Image'>(?<Image>[^<]+)<"
| rex "<Data Name='CommandLine'>(?<CommandLine>[^<]+)<"
| rex "<Data Name='ParentImage'>(?<ParentImage>[^<]+)<"
| search (CommandLine="*vssadmin*" AND CommandLine="*delete*") OR (CommandLine="*wbadmin*" AND CommandLine="*delete*")
| table Image CommandLine ParentImage
```

## Testresultat
3 träffar i testdatan:
- `vssadmin.exe delete shadows /all /quiet`
- `wbadmin delete systemstatebackup -keepVersions:0`
- `cmd.exe /c "wbadmin delete systemstatebackup -keepVersions:0"`

<img width="1907" height="427" alt="D8 testresultat i Splunk" src="https://github.com/user-attachments/assets/bff7d173-172f-4676-91f6-0fae4ca87bb4" />



Processkedja: powershell.exe → cmd.exe → vssadmin.exe / wbadmin.exe

## Vad jag lärde mig
- Ett första försök med `*admin delete*` missade 2 av 3 attacker
  (`.exe` och dubbla mellanslag låg mellan orden).
- Bara `*delete*` var för brett och skulle larma på t.ex. `git branch --delete`.
- Lösningen: kombinera verktyg **AND** delete, för varje verktyg, med **OR** emellan.

## Möjliga falsklarm
- Backupprogram som legitimt rensar gamla shadow copies.
  Kan undantas med `NOT` för det specifika programmet.
