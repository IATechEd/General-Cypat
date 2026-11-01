$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot/../lib/FileHunt.psm1" -Force
function Assert($ok,$message){if(-not $ok){throw $message}}
function Evidence($path,$content='') {
 [pscustomobject]@{FullName=$path;Name=($path -split '[\\/]')[-1];Length=$content.Length;Content=$content;CreationTime=[datetime]'2025-02-01';LastWriteTime=[datetime]'2025-02-01'}
}
foreach($text in @('fsockopen("host",1); proc_open("/bin/sh");','eval($_POST["x"]);','CreateObject("WScript.Shell")')) {
 Assert (@(Get-WebShellReview -Files @(Evidence 'C:\site\x.php' $text)).Count -eq 1) 'Dangerous content missed'
}
Assert (@(Get-WebShellReview -Files @(Evidence 'C:\site\x.php' '<?php echo "hello";')).Count -eq 0) 'Benign content flagged'
Assert (@(Get-WebShellReview -Files @(Evidence 'C:\site\vendor\x.php' 'system("x");')).Count -eq 0) 'Vendor false positive'
Assert (@(Get-WebShellReview -Files @(Evidence 'C:\site\js\x.php' 'hello')).Count -eq 1) 'Asset script missed'
$unsigned={param($p) [pscustomobject]@{Status='NotSigned';SignerCertificate=$null}}
$signed={param($p) [pscustomobject]@{Status='Valid';SignerCertificate=[pscustomobject]@{Subject='CN=Example, O=Microsoft Corporation'}}}
foreach($path in @('C:\Windows\SysWOW64\uz-Latn-UZ\sample.exe','C:\Windows\System32\test\show.bat','C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe')) {
 Assert (@(Get-OsMasqueradeFileReview -Files @(Evidence $path) -InstallDate '2025-01-01' -SignatureProvider $unsigned).Count -eq 1) 'Recent file missed'
}
Assert (@(Get-OsMasqueradeFileReview -Files @(Evidence 'C:\Windows\x.exe') -InstallDate '2025-01-01' -SignatureProvider $signed).Count -eq 0) 'Signed file flagged'
Assert (@(Get-OsMasqueradeFileReview -Files @(Evidence 'C:\Windows\x.exe') -InstallDate '2026-01-01' -SignatureProvider $unsigned).Count -eq 0) 'Old file flagged'
Assert (@(Get-OsMasqueradeFileReview -Files @(Evidence 'C:\Windows\WinSxS\x.exe') -InstallDate '2025-01-01' -SignatureProvider $unsigned).Count -eq 0) 'Excluded file flagged'
Assert ((Get-OsMasqueradeFileReview -Files @(Evidence 'C:\Windows\x.exe') -InstallDate '2025-01-01' -Seconds 0).Category -eq 'Audit coverage') 'Missing coverage row'
foreach($path in @('C:\Users\Public\Documents\analysis.pcap','C:\Users\A\Downloads\test.zip','C:\Server\passwords.txt','C:\Users\A\Documents\password.txt')) {Assert (@(Get-FileArtifactReview -Files @(Evidence $path)).Count -gt 0) 'Artifact missed'}
$folder=[pscustomobject]@{Name='Sample';FullName='C:\Program Files\Sample';Files=@(Evidence 'C:\Program Files\Sample\x.exe')}
Assert (@(Get-OrphanProgramFolderReview -Folders @($folder) -Registrations @() -SignatureProvider $unsigned).Count -eq 1) 'Orphan missed'
Assert (@(Get-OrphanProgramFolderReview -Folders @($folder) -Registrations @([pscustomobject]@{InstallLocation=$folder.FullName}) -SignatureProvider $unsigned).Count -eq 0) 'Registered folder flagged'
$folder.Name='Common Files'
Assert (@(Get-OrphanProgramFolderReview -Folders @($folder) -Registrations @() -SignatureProvider $unsigned).Count -eq 0) 'Stock folder flagged'
'FileHunt tests passed'
