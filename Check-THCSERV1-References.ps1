# Checks the current logged-on user's profile/home folder and mapped drives,
# plus installed printer ports, for references to \\THCSERV1\ or 192.168.1.1

$Targets = '\\THCSERV1\', '192.168.1.1'
$LogPath = "$env:PUBLIC\Desktop\THCSERV1-Check.log"
$Findings = @()

function Test-TargetMatch {
    param([string]$Value)
    foreach ($Target in $Targets) {
        if ($Value -and $Value -like "*$Target*") {
            return $true
        }
    }
    return $false
}

# Current user's profile/home folder
$ProfilePaths = @($env:USERPROFILE, $env:HOMESHARE)
foreach ($Path in $ProfilePaths) {
    if (Test-TargetMatch $Path) {
        $Findings += "User profile/home path '$Path' references a target server."
    }
}

# Mapped network drives for the current user
$MappedDrives = Get-WmiObject -Class Win32_MappedLogicalDisk -ErrorAction SilentlyContinue
foreach ($Drive in $MappedDrives) {
    if (Test-TargetMatch $Drive.ProviderName) {
        $Findings += "Mapped drive $($Drive.Name) -> $($Drive.ProviderName) references a target server."
    }
}

# Installed printers with a matching port
$Printers = Get-WmiObject -Class Win32_Printer -ErrorAction SilentlyContinue
foreach ($Printer in $Printers) {
    if (Test-TargetMatch $Printer.PortName) {
        $Findings += "Printer '$($Printer.Name)' uses port '$($Printer.PortName)' which references a target server."
    }
}

if ($Findings.Count -eq 0) {
    $Result = "No references to \\THCSERV1\ or 192.168.1.1 found."
} else {
    $Result = $Findings -join "`r`n"
}

$Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$LogEntry = "[$Timestamp]`r`n$Result`r`n"

Write-Host $LogEntry
Add-Content -Path $LogPath -Value $LogEntry

if ($Findings.Count -gt 0) {
    exit 1
} else {
    exit 0
}
