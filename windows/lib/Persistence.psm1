# Read-only persistence evidence. These mechanisms also have legitimate uses;
# findings are review items, not proof of malware or automatic cleanup targets.
function Get-PersistenceReview {
	$rows = [System.Collections.Generic.List[object]]::new()
	foreach ($class in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer', '__FilterToConsumerBinding') {
		try {
			$entries = @(Get-CimInstance -Namespace 'root/subscription' -ClassName $class -ErrorAction Stop)
			foreach ($entry in $entries) {
				# Do not copy script bodies or command arguments into the report.
				$text = if ($class -eq '__FilterToConsumerBinding') {
					"Permanent WMI binding: filter $($entry.Filter); consumer $($entry.Consumer). Review in root/subscription."
				} else {
					"Permanent WMI consumer '$($entry.Name)' ($class). Inspect its payload privately in root/subscription."
				}
				$rows.Add([pscustomobject]@{ Area = 'Persistence'; Finding = $text })
			}
		} catch {
			$rows.Add([pscustomobject]@{ Area = 'Audit coverage'; Finding = "Could not inspect WMI $class; inspect root/subscription manually." })
		}
	}
	foreach ($mode in 'v4tov4', 'v4tov6', 'v6tov4', 'v6tov6') {
		$key = "HKLM:\SYSTEM\CurrentControlSet\Services\PortProxy\$mode\tcp"
		try {
			if (-not (Test-Path -LiteralPath $key -ErrorAction Stop)) { continue }
			$rules = Get-ItemProperty -LiteralPath $key -ErrorAction Stop
			foreach ($rule in $rules.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' }) {
				$rows.Add([pscustomobject]@{ Area = 'Network'; Finding = "Registry port forwarding ($mode): $($rule.Name) -> $($rule.Value). Verify required access with 'netsh interface portproxy show all'." })
			}
		} catch {
			$rows.Add([pscustomobject]@{ Area = 'Audit coverage'; Finding = "Could not inspect portproxy $mode; run 'netsh interface portproxy show all' manually." })
		}
	}
	return $rows.ToArray()
}

function Get-SystemRegistryWriteEvidence {
	param([object[]]$Rules)
	$allow = $false; $deny = $false; $complete = $true
	$systemRules = @()
	foreach ($rule in $Rules) {
		try {
			if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
			$id = "$($rule.IdentityReference)"
			if ($id -notmatch '^S-1-') { $id = ([Security.Principal.NTAccount]$id).Translate([Security.Principal.SecurityIdentifier]).Value }
			if ($id -ne 'S-1-5-18') { continue }
			$systemRules += "$($rule.AccessControlType): $($rule.RegistryRights)"
			if (($rule.RegistryRights -band [Security.AccessControl.RegistryRights]::SetValue) -ne 0) {
				if ($rule.AccessControlType -eq 'Allow') { $allow = $true }
				elseif ($rule.AccessControlType -eq 'Deny') { $deny = $true }
			}
		} catch { $complete = $false }
	}
	# This is direct/inherited SYSTEM ACE evidence, not a full token-based
	# effective-access calculation (groups and privileges can also matter).
	[pscustomobject]@{ Complete = $complete; HasAllow = $allow; HasDeny = $deny; Rules = ($systemRules -join '; ') }
}

Export-ModuleMember -Function Get-PersistenceReview, Get-SystemRegistryWriteEvidence
