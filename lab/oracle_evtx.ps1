# Lab only: every event of a COPY of an .evtx file as XML, read by Windows itself. Usage: oracle_evtx.ps1 LOG OUT
param([string]$Log, [string]$Out)
$events = @(Get-WinEvent -Path $Log -Oldest -ErrorAction Stop | ForEach-Object { $_.ToXml() })
[IO.File]::WriteAllLines($Out, [string[]]$events, (New-Object Text.UTF8Encoding $false))
"$($events.Count) events"
