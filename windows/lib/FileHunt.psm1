# Read-only bounded file review. Evidence parameters permit offline tests.
function New-HuntRow($Severity, $Category, $File, $Reason) {
    [pscustomobject]@{ Severity=$Severity; Category=$Category; File=$File; Reason=$Reason }
}
function Get-HuntFiles {
    param([string[]]$Roots, [string]$Exclude='(?!)', [int]$MaxFiles=50000, [double]$Seconds=150, [int]$Depth=100)
    $watch=[Diagnostics.Stopwatch]::StartNew(); $count=0; $skipped=0
    $queue=New-Object 'System.Collections.Generic.Queue[object]'
    foreach($root in $Roots) { if([IO.Directory]::Exists($root)){ $queue.Enqueue(@($root,0)) } }
    while($queue.Count) {
        if($watch.Elapsed.TotalSeconds -ge $Seconds -or $count -ge $MaxFiles){ throw 'File enumeration budget exceeded; coverage is incomplete' }
        $entry=$queue.Dequeue(); $dir=$entry[0]
        try {
            foreach($path in [IO.Directory]::EnumerateFiles($dir)) {
                if($count -ge $MaxFiles -or $watch.Elapsed.TotalSeconds -ge $Seconds){ throw 'File enumeration budget exceeded' }
                $count++; [IO.FileInfo]::new($path)
            }
            if($entry[1] -lt $Depth) { foreach($sub in [IO.Directory]::EnumerateDirectories($dir)) {
                if($sub -notmatch $Exclude -and -not ([IO.File]::GetAttributes($sub) -band [IO.FileAttributes]::ReparsePoint)){ $queue.Enqueue(@($sub,($entry[1]+1))) }
            } }
        } catch { if("$($_.Exception.Message)" -like 'File enumeration budget*'){ throw }; $skipped++ }
    }
}
function Get-WebShellReview {
    param([object[]]$Files, [string[]]$Roots, [int]$MaxFiles=20000, [long]$MaxBytes=64MB)
    if(-not $PSBoundParameters.ContainsKey('Files')) {
        if(-not $Roots) {
            $Roots=@("$env:SystemDrive\inetpub\wwwroot")
            foreach($drive in [IO.DriveInfo]::GetDrives()) { if($drive.DriveType -eq 'Fixed') {
                $dirs=New-Object 'System.Collections.Generic.Queue[object]'; $dirs.Enqueue(@($drive.RootDirectory.FullName,0))
                while($dirs.Count) { $d=$dirs.Dequeue(); try { foreach($sub in [IO.Directory]::EnumerateDirectories($d[0])) {
                    if([IO.File]::GetAttributes($sub) -band [IO.FileAttributes]::ReparsePoint){continue}
                    if([IO.Path]::GetFileName($sub) -match '^(htdocs|www|wwwroot|html)$'){$Roots+=$sub}
                    if($d[1] -lt 3){$dirs.Enqueue(@($sub,($d[1]+1)))}
                }} catch {} }
            } }
        }
        try { $Files=@(Get-HuntFiles -Roots $Roots -MaxFiles $MaxFiles) } catch { New-HuntRow Medium 'Audit coverage' $null $_.Exception.Message; return }
    }
    $bytes=0; $count=0
    foreach($f in $Files) {
        if($f.FullName -notmatch '\.(php|phtml|asp|aspx|ashx|jsp|jspx|cfm|pl|cgi)$'){continue}
        if($f.Length -gt 256KB){continue}
        $count++; $bytes+=$f.Length
        if($count -gt $MaxFiles -or $bytes -gt $MaxBytes){New-HuntRow Medium 'Audit coverage' $null 'Web content budget exceeded'; break}
        try { if($f.PSObject.Properties['Content']){$text=$f.Content}else{$text=[IO.File]::ReadAllText($f.FullName)} } catch {New-HuntRow Medium 'Audit coverage' $f 'Cannot read web content'; continue}
        $socket=$text -match '(?i)fsockopen|stream_socket_client|socket_create|\.connect\s*\('
        $shell=$text -match '(?i)proc_open|popen|shell_exec|/bin/(ba)?sh|cmd\.exe|powershell'
        $request=$text -match '(?is)\b(eval|system)\s*\([^;]*\$_(POST|GET|REQUEST)'
        if($f.FullName -match '(?i)[\\/](vendor|node_modules|wp-includes)[\\/]|[\\/]phpMyAdmin[\\/]libraries[\\/]' -and -not ($socket -and $shell)){continue}
        $danger=$text -match '(?i)\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open)\s*\(|preg_replace\s*\([^\r\n]*[/]e|Runtime\.getRuntime\(\)\.exec|WScript\.Shell|cmd\.exe\s+/c'
        $asset=$f.FullName -match '(?i)[\\/](js|javascripts|css|images|img|assets|fonts|static)[\\/]'
        if(($socket -and $shell) -or $request){New-HuntRow High 'Web script review' $f 'Socket and shell combination or request-data execution'}
        elseif($danger -or $asset){New-HuntRow Medium 'Web script review' $f 'Dangerous call or server-side script inside a static asset directory'}
    }
}
function Get-OsMasqueradeFileReview {
    param([object[]]$Files, [datetime]$InstallDate, [scriptblock]$SignatureProvider={param($p) Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue}, [double]$Seconds=150, [int]$MaxSignatures=500)
    $watch=[Diagnostics.Stopwatch]::StartNew(); $checks=0
    $exclude='(?i)[\\/](WinSxS|servicing|assembly|Installer|SoftwareDistribution|Microsoft.NET|CbsTemp|Logs|Temp|Prefetch|WER|Fonts|SystemApps|Package Cache|regid[^\\/]*)([\\/]|$)|[\\/]Microsoft[\\/]WindowsApps([\\/]|$)|[\\/]Microsoft[\\/]Edge(Core|Update\\Download)?[\\/]Application([\\/]|$)|[\\/]Microsoft[\\/]Edge(Core)?[\\/][0-9][^\\/]*([\\/]|$)|[\\/]SysWOW64[\\/]config([\\/]|$)|[\\/]Microsoft[\\/]Windows Defender([\\/]|$)'
    if(-not $PSBoundParameters.ContainsKey('InstallDate')) {
        $value=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).InstallDate
        if(-not $value){throw 'OS install date unavailable'}
        $InstallDate=([datetime]'1970-01-01').AddSeconds($value).ToLocalTime()
    }
    if(-not $PSBoundParameters.ContainsKey('Files')) {
        try {$Files=@(Get-HuntFiles -Roots @($env:windir,$env:ProgramData,"${env:ProgramFiles(x86)}\Microsoft","$env:ProgramFiles\Common Files") -Exclude $exclude -Seconds $Seconds)} catch {New-HuntRow Medium 'Audit coverage' $null $_.Exception.Message; return}
    }
    foreach($f in $Files) {
        if($watch.Elapsed.TotalSeconds -ge $Seconds){New-HuntRow Medium 'Audit coverage' $null 'OS review time budget exceeded'; break}
        if($f.FullName -match $exclude -or $f.FullName -notmatch '\.(exe|dll|sys|scr|bat|cmd|vbs|vbe|js|jse|wsf|ps1|hta|cpl)$'){continue}
        try { $old = $f.CreationTime -le $InstallDate.AddDays(1) -and $f.LastWriteTime -le $InstallDate.AddDays(1) } catch { continue }
        if($old){continue}
        if($f.FullName -match '\.(bat|cmd|vbs|vbe|js|jse|wsf|ps1|hta)$'){New-HuntRow Medium 'OS file review' $f 'Script inside a Windows/vendor folder'; continue}
        if($checks -ge $MaxSignatures){New-HuntRow Medium 'Audit coverage' $null 'Signature budget exceeded'; break}; $checks++
        try { $sig=& $SignatureProvider $f.FullName } catch { $sig=$null }
        if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(?i)(?:^|,\s*)O=Microsoft Corporation(?:,|$)'){New-HuntRow High 'OS file review' $f 'Recent binary without a valid Microsoft signature'}
    }
}
function Get-FileArtifactReview {
    param([object[]]$Files)
    foreach($f in $Files) {
        if($f.FullName -match '(?i)\.(pcap|pcapng|cap)$' -or ($f.FullName -match '(?i)[\\/]Users[\\/]' -and $f.FullName -match '\.etl$')){New-HuntRow Medium 'Packet capture' $f 'Capture or tracing artifact'}
        if($f.FullName -match '(?i)[\\/](Favorites|Downloads|Documents)[\\/].*\.(zip|7z|rar)$'){New-HuntRow Medium 'Archive' $f 'Archive in a user document/download folder'}
        if($f.Name -match '(?i)^password.*\.txt$|^creds|^credentials|\.kdbx$|^id_rsa$'){New-HuntRow Medium 'Possible credentials' $f 'Name suggests stored credentials'}
    }
}
function Get-OrphanProgramFolderReview {
    param([object[]]$Folders, [object[]]$Registrations, [scriptblock]$SignatureProvider={param($p) Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue})
    if(-not $PSBoundParameters.ContainsKey('Registrations')) {
        $Registrations=@(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue)
    }
    if(-not $PSBoundParameters.ContainsKey('Folders')) {
        $parents=@($env:ProgramFiles,${env:ProgramFiles(x86)})+@([IO.DriveInfo]::GetDrives() | Where-Object {$_.DriveType -eq 'Fixed'} | ForEach-Object {$_.RootDirectory.FullName})
        $Folders=@(foreach($p in $parents){if($p -and [IO.Directory]::Exists($p)){foreach($d in [IO.Directory]::EnumerateDirectories($p)){[IO.DirectoryInfo]::new($d)}}})
    }
    foreach($folder in $Folders) {
        if($folder.Name -match '^(?i:Windows.*|Users|ProgramData|Program Files.*|PerfLogs|Recovery|System Volume Information|\$Recycle.Bin|inetpub|CyberPatriot.*|aeacus.*|Common Files|Microsoft.*|Internet Explorer|dotnet|Reference Assemblies|ModifiableWindowsApps|MSBuild)$'){continue}
        $registered=$false
        foreach($r in $Registrations){foreach($field in 'InstallLocation','UninstallString','DisplayIcon','DisplayName'){
            $value=[string]$r.$field
            if($value -and ($value.Trim('"').TrimEnd('\','/') -eq $folder.FullName.TrimEnd('\','/') -or $value.IndexOf($folder.FullName.TrimEnd('\','/')+'\',[StringComparison]::OrdinalIgnoreCase) -ge 0 -or ($field -eq 'DisplayName' -and $value -eq $folder.Name))){$registered=$true}
        }}
        if($registered){continue}
        try {if($folder.PSObject.Properties['Files']){$files=$folder.Files}else{$files=@(Get-HuntFiles -Roots $folder.FullName -MaxFiles 10000 -Seconds 20)}} catch {New-HuntRow Medium 'Audit coverage' $null $_.Exception.Message; continue}
        $executables=@($files | Where-Object {$_.FullName -match '\.exe$'})
        if($executables.Count){$unsigned=$false; foreach($f in ($executables | Select-Object -First 50)){if((& $SignatureProvider $f.FullName).Status -ne 'Valid'){$unsigned=$true}}
            New-HuntRow Medium 'Program folder without an installer entry' $folder "$($executables.Count) executables; unsigned found: $unsigned (at most 50 signatures checked)"
        }
    }
}
# Microsoft Store games are not in the Uninstall registry, so the software review misses them.
# Report only; removal is a manual step (Remove-AppxPackage).
function Get-UwpGameReview {
    param([object[]]$Packages)
    if(-not $PSBoundParameters.ContainsKey('Packages')) { $Packages=@(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue) }
    foreach($pkg in $Packages) {
        if([string]$pkg.Name -match '(?i)Minesweeper|Solitaire|Mahjong|Candy|BubbleWitch|Wordament|Casino|Jackpot|Bingo|Pinball|Sudoku|Disney|Roblox|Minecraft|FarmVille|MarchofEmpires|Xbox(Game|Identity)?Caster') {
            New-HuntRow Medium 'Store game' $pkg "Store app '$($pkg.Name)' is a game; remove if games are prohibited: Get-AppxPackage -AllUsers *$((([string]$pkg.Name) -split '\.')[-1])* | Remove-AppxPackage -AllUsers"
        }
    }
}
function Get-IisConfigReview {
    # Report-only: reads applicationHost.config as XML (no WebAdministration needed).
    param([string]$ConfigPath = "$env:windir\System32\inetsrv\config\applicationHost.config", [scriptblock]$AclProvider = { param($p) (Get-Acl -LiteralPath $p -ErrorAction Stop).Access })
    if (-not (Test-Path -LiteralPath $ConfigPath)) { return }
    try { [xml]$cfg = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop } catch { New-HuntRow Medium 'Audit coverage' ([pscustomobject]@{FullName=$ConfigPath}) "Cannot read IIS configuration: $($_.Exception.Message)"; return }
    $cfgFile = [pscustomobject]@{ FullName = $ConfigPath }
    foreach ($pool in @($cfg.configuration.'system.applicationHost'.applicationPools.add)) {
        if (-not $pool) { continue }
        $type = "$($pool.processModel.identityType)"
        if ($type -eq 'LocalSystem') { New-HuntRow High 'IIS app pool identity' $cfgFile "Application pool '$($pool.name)' runs as LocalSystem; use ApplicationPoolIdentity unless the README requires otherwise" }
        elseif ($type -eq 'SpecificUser') { New-HuntRow Medium 'IIS app pool identity' $cfgFile "Application pool '$($pool.name)' runs as $($pool.processModel.userName); confirm it is not an administrator" }
    }
    $broad = '(?i)^(Everyone|BUILTIN\\Users|NT AUTHORITY\\Authenticated Users|NT AUTHORITY\\ANONYMOUS LOGON|.*\\Domain Users)$'
    $write = '(?i)Write|Modify|FullControl|CreateFiles|AppendData'
    $seen = @{}
    foreach ($site in @($cfg.configuration.'system.applicationHost'.sites.site)) {
        if (-not $site) { continue }
        foreach ($vd in @($site.SelectNodes('.//virtualDirectory'))) {
            $raw = "$($vd.physicalPath)"
            $path = [Environment]::ExpandEnvironmentVariables($raw)
            if (-not $path -or $seen.ContainsKey($path)) { continue }
            $seen[$path] = $true
            if (-not (Test-Path -LiteralPath $path)) { continue }
            try {
                foreach ($ace in @(& $AclProvider $path)) {
                    if ("$($ace.AccessControlType)" -eq 'Allow' -and "$($ace.IdentityReference)" -match $broad -and "$($ace.FileSystemRights)" -match $write) {
                        New-HuntRow High 'IIS web root permissions' ([pscustomobject]@{FullName=$path}) "Site '$($site.name)': $($ace.IdentityReference) has $($ace.FileSystemRights) on the web root; scripts uploaded there can run"
                    }
                }
            } catch { New-HuntRow Medium 'Audit coverage' ([pscustomobject]@{FullName=$path}) "Cannot read web root permissions: $($_.Exception.Message)" }
        }
        foreach ($b in @($site.bindings.binding)) { if ($b -and "$($b.protocol)" -eq 'ftp' -and $site.ftpServer.security.authentication.anonymousAuthentication.enabled -eq 'true') { New-HuntRow High 'IIS FTP anonymous' $cfgFile "FTP site '$($site.name)' allows anonymous authentication" } }
    }
}
Export-ModuleMember -Function Get-IisConfigReview,Get-WebShellReview,Get-OsMasqueradeFileReview,Get-OrphanProgramFolderReview,Get-FileArtifactReview,Get-UwpGameReview
