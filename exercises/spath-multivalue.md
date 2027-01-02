# spath och multivalue-fält på Sysmon-XML

## Mål
Plocka ut fälten Image och CommandLine ur Sysmon-XML med `spath`
i stället för `rex`, och testa D8 (T1490) med resultatet.

## Problemet
`spath` gör om XML till fält automatiskt, men för Sysmon-data
hamnar namnen och värdena i två separata listor (multivalue-fält):

- `Event.EventData.Data{@Name}` → RuleName, UtcTime, Image, CommandLine ...
- `Event.EventData.Data` → -, 2021-01-22..., C:\Windows\System32\cmd.exe, ...

Det finns alltså inget färdigt fält som heter `Image`.

## Lösningen
`mvfind` hittar platsen för namnet, och `mvindex` tar värdet på samma plats.

```spl
index=attack_data source="T1490-sysmon.log"
| spath
| search Event.System.EventID=1
| eval names='Event.EventData.Data{@Name}'
| eval vals='Event.EventData.Data'
| eval pos=mvfind(names, "^Image$")
| eval Image=mvindex(vals, pos)
| eval pos2=mvfind(names, "^CommandLine$")
| eval CommandLine=mvindex(vals, pos2)
| search (CommandLine="*vssadmin*" AND CommandLine="*delete*") OR (CommandLine="*wbadmin*" AND CommandLine="*delete*")
| table Image CommandLine
```

## Resultat
3 träffar, samma som med rex-versionen av D8.

<img width="1806" height="502" alt="D8 med spath - 3 träffar" src="https://github.com/user-attachments/assets/7ccb8238-a973-4432-a8ca-37c248003c8f" />


## Vad jag lärde mig
- `^Image$` krävs för exakt match, annars hittas även `ParentImage`.
- Enkla citattecken `' '` används för fältnamn med punkter och `{ }`.
- Att söka direkt i listan (`Event.EventData.Data="*vssadmin*"`) fungerar,
  men då vet man inte vilket fält som matchade. Det kan ge fel träffar,
  till exempel via ParentCommandLine.
- För Sysmon-XML är `rex` kortare. `spath` passar bäst för JSON
  (t.ex. molnloggar) och för XML där namnet är själva taggen.
