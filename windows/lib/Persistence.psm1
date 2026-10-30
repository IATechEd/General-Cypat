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

Export-ModuleMember -Function Get-PersistenceReview
