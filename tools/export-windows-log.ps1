# Saves recent Windows security events in the format soc-desk reads.
# Run PowerShell as administrator, then: .\export-windows-log.ps1
# Only use this on a computer you are allowed to check.
param([int]$Days = 1, [string]$Output = "windows-security.csv")

$filter = @{ LogName = 'Security'; Id = 4624, 4625, 4720, 4728, 4732, 4756, 1102; StartTime = (Get-Date).AddDays(-$Days) }

Get-WinEvent -FilterHashtable $filter | ForEach-Object {
    $xml = [xml]$_.ToXml()
    $data = @{}
    foreach ($item in $xml.Event.EventData.Data) { $data[$item.Name] = $item.'#text' }
    $isGroup = $_.Id -in 4728, 4732, 4756
    $user = if ($_.Id -eq 1102) { $xml.Event.UserData.LogFileCleared.SubjectUserName }
            elseif ($isGroup) { $data['MemberSid'] }
            else { $data['TargetUserName'] }
    [pscustomobject]@{
        Time  = $_.TimeCreated.ToString('yyyy-MM-ddTHH:mm:ss')
        Id    = $_.Id
        User  = $user
        Ip    = $data['IpAddress']
        Group = if ($isGroup) { $data['TargetUserName'] } else { '' }
    }
} | Export-Csv -Path $Output -NoTypeInformation -Encoding UTF8

Write-Host "Saved to $Output"
