# Saves recent Windows security events in the format soc-desk reads.
# Run PowerShell as administrator, then: .\export-windows-log.ps1
# Only use this on a computer you are allowed to check.
#
# Windows does not record the commands people run unless you ask it to. To include them, turn on
# "Audit Process Creation" and "Include command line in process creation events", or install Sysmon.
param([int]$Days = 1, [string]$Output = "windows-security.csv")

$since = (Get-Date).AddDays(-$Days)
$filters = @(
    @{ LogName = 'Security'; StartTime = $since
       Id = 4624, 4625, 4688, 4697, 4698, 4720, 4728, 4732, 4740, 4756, 1102 },
    @{ LogName = 'System'; StartTime = $since; Id = 7045 },
    @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; StartTime = $since; Id = 1 }
)

function Get-AccountName([string]$sid) {
    try { ([System.Security.Principal.SecurityIdentifier]$sid).Translate([System.Security.Principal.NTAccount]).Value }
    catch { $sid }
}

# Some logs may be empty or missing, and that is fine.
$events = foreach ($filter in $filters) { Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue }

$events | ForEach-Object {
    $xml = [xml]$_.ToXml()
    $data = @{}
    foreach ($item in $xml.Event.EventData.Data) { if ($item.Name) { $data[$item.Name] = $item.'#text' } }
    $isGroup = $_.Id -in 4728, 4732, 4756
    $user = if ($_.Id -eq 1102) { $xml.Event.UserData.LogFileCleared.SubjectUserName }
            elseif ($isGroup) { Get-AccountName $data['MemberSid'] }
            elseif ($_.Id -eq 1) { $data['User'] }
            elseif ($_.Id -in 4688, 4697, 4698) { $data['SubjectUserName'] }
            else { $data['TargetUserName'] }
    [pscustomobject]@{
        Time              = $_.TimeCreated.ToString('yyyy-MM-ddTHH:mm:ss')
        Id                = $_.Id
        User              = $user
        Ip                = $data['IpAddress']
        Group             = if ($isGroup) { $data['TargetUserName'] } else { '' }
        # For logins this is the computer itself, which would only confuse the picture.
        SubjectUserName   = if ($_.Id -in 4624, 4625, 4740) { '' } else { $data['SubjectUserName'] }
        Provider_Name     = $_.ProviderName
        LogonType         = $data['LogonType']
        Image             = if ($data['Image']) { $data['Image'] } else { $data['NewProcessName'] }
        CommandLine       = $data['CommandLine'] -replace '[\r\n]+', ' '
        ParentImage       = if ($data['ParentImage']) { $data['ParentImage'] } else { $data['ParentProcessName'] }
        ParentCommandLine = $data['ParentCommandLine'] -replace '[\r\n]+', ' '
        OriginalFileName  = $data['OriginalFileName']
        ServiceName       = $data['ServiceName']
        ImagePath         = if ($data['ImagePath']) { $data['ImagePath'] } else { $data['ServiceFileName'] }
        TaskName          = $data['TaskName']
        TaskContent       = $data['TaskContent'] -replace '[\r\n]+', ' '
    }
} | Export-Csv -Path $Output -NoTypeInformation -Encoding UTF8

Write-Host "Saved to $Output"
