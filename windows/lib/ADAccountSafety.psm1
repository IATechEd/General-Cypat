# Adapt shared discovery; its diagnostics identify incomplete inventories.
function Get-ADLocalIdentityEvidence {
    $e = Get-ServiceTaskIdentityEvidence
    [pscustomobject]@{ Complete = [bool]$e.Verified; Names = @($e.ServiceAccountNames); Sids = @($e.ServiceAccountSids) }
}

# Local discovery does not cover other domain computers. A caller must still
# request a separate operator confirmation for domain-wide dependencies.
function Test-ADAccountChangeEligible {
    param($Evidence, [string]$Name, [string]$Sid, [string[]]$ProtectedNames, [bool]$HasSPN, [string]$Description)
    if (-not $Evidence.Complete -or -not $Name -or -not $Sid -or
        $Sid -notmatch '^S-1-\d+(?:-\d+)+$' -or $Sid -match '-(500|501|502|503|504)$' -or
        $Name -eq 'krbtgt' -or $Name.EndsWith('$') -or $Name -in $ProtectedNames -or $Name -in $Evidence.Names -or $Sid -in $Evidence.Sids -or $HasSPN -or
        "$Name $Description" -match '(?i)magistrate|scoring|cyber ?patriot|\bccs\b|aeacus|phocus|sarpedon') { return $false }
    return $true
}

Export-ModuleMember -Function Get-ADLocalIdentityEvidence, Test-ADAccountChangeEligible

# Users: DN, Name, DisplayName, Sid, Uac, HasSPN, Description, SidHistory.
# Groups: Sid, DN, Members (direct user DNs only). Unknown/nested members are never removed.
function Get-ADAccountActionPlan {
    param($Users, $Groups, $Roster, $Evidence, [string[]]$ProtectedNames, [string[]]$ProtectedSids)
    if (-not $Roster -or -not $Roster.Parsed -or $Roster.RosterNeedsReview -or -not $Evidence.Complete) { return }
    $admins = @($Roster.Administrators)
    $allowed = @($admins) + @($Roster.Users) + @($Roster.AlternateNames) + @($Roster.You)
    $protected = @($ProtectedNames) + @($Roster.You)
    # Only retained, authorized enabled administrators count as a safety anchor.
    $anchors = @($Users | Where-Object {
        $u = $_
        -not ($u.Uac -band 2) -and ($u.Name -in $admins -or $u.DisplayName -in $admins) -and
        @($Groups | Where-Object { $_.Sid -match '-512$|^S-1-5-32-544$' -and $u.DN -in $_.Members }).Count -gt 0
    })
    foreach ($u in $Users) {
        if (-not $u.DN -or $u.Sid -in $ProtectedSids -or $u.Name -in $protected -or $u.DisplayName -in $protected) { continue }
        $eligible = Test-ADAccountChangeEligible -Evidence $Evidence -Name $u.Name -Sid $u.Sid -ProtectedNames $protected -HasSPN $u.HasSPN -Description $u.Description
        $other = @($anchors | Where-Object { $_.Sid -ne $u.Sid }).Count -gt 0
        if ($eligible) {
            if (@($u.SidHistory).Count) { [pscustomobject]@{ Kind='ClearSidHistory'; User=$u; Group=$null } }
            if ($other -and $u.Name -notin $allowed -and $u.DisplayName -notin $allowed -and -not ($u.Uac -band 2)) {
                [pscustomobject]@{ Kind='DisableUser'; User=$u; Group=$null }
            }
            if ($other -and $u.Name -notin $admins -and $u.DisplayName -notin $admins) {
                foreach ($g in $Groups) {
                    if ($g.Sid -match '-(512|518|519)$|^S-1-5-32-544$' -and $u.DN -in $g.Members) {
                        [pscustomobject]@{ Kind='RemoveMember'; User=$u; Group=$g }
                    }
                }
            }
        }
        # Membership via primaryGroupID (512/518/519) is hidden from the group's member list.
        if ($eligible -and $other -and $u.Name -notin $admins -and $u.DisplayName -notin $admins -and
            [int]$u.PrimaryGroupId -in @(512, 518, 519) -and -not ($u.Uac -band 2)) {
            [pscustomobject]@{ Kind='ResetPrimaryGroup'; User=$u; Group=@($Groups | Where-Object { $_.Sid -match "-$([int]$u.PrimaryGroupId)$" } | Select-Object -First 1)[0] }
        }
        if ($u.Sid -match '-500$' -and $other -and -not ($u.Uac -band 2) -and
            'Administrator' -notin $allowed -and $u.Name -notin $allowed -and $u.DisplayName -notin $allowed -and
            -not $u.HasSPN -and $u.Sid -notin $Evidence.Sids -and $u.Name -notin $Evidence.Names -and
            $u.Description -notmatch '(?i)magistrate|scoring|cyber ?patriot|aeacus|phocus|sarpedon') {
            [pscustomobject]@{ Kind='DisableBuiltin'; User=$u; Group=$null }
        }
    }
}
Export-ModuleMember -Function Get-ADAccountActionPlan
