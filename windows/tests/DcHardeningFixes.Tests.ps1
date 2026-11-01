$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
function Assert($ok, $message) { if (-not $ok) { throw $message } }
$fw = Get-Content (Join-Path $root 'scripts/firewall/Firewall.ps1') -Raw
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($fw, [ref]$tokens, [ref]$errors)
$fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-CustomRdpShadowRule' }, $true)
Invoke-Expression $fn.Extent.Text
$r = [pscustomobject]@{ Name='custom'; DisplayName='RDP shadow'; Description=''; Group='custom'; DisplayGroup='custom'; Enabled='True'; Direction='Inbound'; Action='Allow' }
Assert (Test-CustomRdpShadowRule $r) 'Custom shadow rule missed'
foreach ($field in @('Group','DisplayGroup','Enabled','Direction','Action','DisplayName')) {
    $old = $r.$field
    $r.$field = @{Group='@FirewallAPI.dll,-28752';DisplayGroup='Remote Desktop';Enabled='False';Direction='Outbound';Action='Block';DisplayName='shadow backup'}[$field]
    Assert (-not (Test-CustomRdpShadowRule $r)) "Incorrect match: $field"
    $r.$field = $old
}
$svc = Get-Content (Join-Path $root 'scripts/service-config/ServiceConfig.ps1') -Raw
$ad = Get-Content (Join-Path $root 'scripts/active-directory/ActiveDirectory.ps1') -Raw
foreach ($source in @($svc,$ad)) {
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$errors)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in @('Invoke-ServiceFixes','Invoke-ADFix') }, $true)
    Invoke-Expression $fn.Extent.Text
    function Test-DryRun { $script:preview }
    function Test-Unattended { $script:unattended }
    function Confirm-Action { throw 'Gated fix prompted' }
    foreach ($mode in @('preview','unattended')) {
        $script:preview = $mode -eq 'preview'; $script:unattended = $mode -eq 'unattended'
        if ($fn.Name -eq 'Invoke-ADFix') { Invoke-ADFix 'test' -Action { throw 'Unexpected mutation' } }
        else { Invoke-ServiceFixes 'test' @(@{Label='test';Action={ throw 'Unexpected mutation' }}) }
    }
}
Assert ($svc.Contains('$null -eq $restricted -or $restricted -ne 0')) 'Absent Restricted Admin must be disabled'
Assert ($svc.Contains('-Name DisableRestrictedAdmin -Type DWord -Value 0 -SnapshotDir $outDir')) 'Restricted Admin semantics/backup'
Assert ($ad.Contains('-Name LDAPServerIntegrity -Type DWord -Value 2 -SnapshotDir $outDir')) 'LDAP value/backup'
Assert ($ad.Contains('if ($signing -ne 2)')) 'LDAP idempotence'
Assert ($svc.Contains("Invoke-ServiceFixes 'DNS recursion'")) 'Separate DNS confirmation'
Assert ($svc.Contains('if (-not $before.Enable) { return }')) 'DNS idempotence'
Assert ($svc.IndexOf('$before | Export-Clixml') -lt $svc.IndexOf('Set-DnsServerRecursion -Enable')) 'DNS backup before mutation'
Assert ($fw.IndexOf('Backup-CategoryState -Category Firewall') -lt $fw.IndexOf('$customShadow | Disable-NetFirewallRule')) 'Firewall backup before mutation'
Write-Host 'DC hardening focused checks passed (mocks and source assertions).'
