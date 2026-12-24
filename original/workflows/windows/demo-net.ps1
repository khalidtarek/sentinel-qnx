# Address aliases for the Pi demo: the ECU, the diagnostic gateway and the attacker, on the Ethernet adapter that has
# 10.0.0.10. Run in an *administrator* PowerShell on the laptop:
#   powershell -ExecutionPolicy Bypass -File demo-net.ps1            add them
#   powershell -ExecutionPolicy Bypass -File demo-net.ps1 -Remove    take them away again
param([switch]$Remove)
$if = (Get-NetIPAddress -IPAddress 10.0.0.10 -ErrorAction Stop).InterfaceAlias
foreach ($ip in "10.0.0.20", "10.0.0.21", "10.0.0.66") {
    $have = Get-NetIPAddress -IPAddress $ip -ErrorAction SilentlyContinue
    if ($Remove) { if ($have) { Remove-NetIPAddress -IPAddress $ip -Confirm:$false; "removed $ip" } }
    elseif ($have) { "$ip already there" }
    else { New-NetIPAddress -InterfaceAlias $if -IPAddress $ip -PrefixLength 24 -SkipAsSource $true | Out-Null; "added $ip to $if" }
}
