# Run commands in an already logged-in shell on the Pi's serial port, when there is no network. Close any terminal program
# first (a COM port has one user). It never logs in: log in yourself on pins 8/10, disconnect without typing exit.
#   "ifconfig cgem0", "netstat -rn" | powershell -ExecutionPolicy Bypass -File serial-run.ps1 -Port COM5
# Commands must not end in "&" (wrap background work in parentheses).
param([string]$Port = "COM5")
$p = New-Object System.IO.Ports.SerialPort $Port, 115200, 'None', 8, 'One'
$p.ReadTimeout = 500
try { $p.Open() } catch { "cannot open ${Port}: $($_.Exception.Message)"; exit 1 }
try {
  Start-Sleep -Milliseconds 300; $p.DiscardInBuffer()
  $p.Write("`r"); Start-Sleep -Milliseconds 1200; $first = $p.ReadExisting()
  if (($first -replace "`e\[[?0-9;]*[a-zA-Z]", '') -notmatch '[#$]\s*$') { "no shell prompt on ${Port}: nothing sent"; exit 1 }
  foreach ($line in @($input)) {
    if ($line.Trim() -eq '') { continue }
    $p.Write($line + '; echo __D""ONE__' + "`r")
    $buf = ''; $end = (Get-Date).AddSeconds(40)
    while ((Get-Date) -lt $end -and $buf -notmatch '__DONE__\r?\n') { Start-Sleep -Milliseconds 200; $buf += $p.ReadExisting() }
    ($buf -replace '; echo __D""ONE__', '' -replace '__DONE__', '')
  }
} finally { $p.Close() }
