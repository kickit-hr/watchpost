<#
.SYNOPSIS
    Prepares Microsoft 365 for Watchpost report e-mail: Entra app with the console certificate and
    Exchange Online "RBAC for Applications" limited to ONE sender mailbox.

.DESCRIPTION
    1. Entra ID: app registration with the certificate downloaded from Watchpost (Settings > Outgoing mail),
       plus its service principal (enterprise application). No API permission is granted in Entra.
    2. Exchange Online: sets a custom attribute on the sender mailbox, creates a management scope for it,
       registers the service principal and assigns the role "Application Mail.Send" limited to that scope.
    3. Tests the assignment with Test-ServicePrincipalAuthorization for the sender and, if given, one other mailbox.

    Changes only the named mailbox (one custom attribute) and adds the app, the scope and the assignment.
    Use -WhatIf to see what would change. Use -Remove to undo everything this script created.
    Exchange applies changes after 30 minutes to 2 hours (permission cache).

.PARAMETER Mailbox
    Sender mailbox, e.g. reports@example.com (a shared mailbox without a licence is enough).
.PARAMETER CertFile
    Public certificate (.cer) downloaded from Watchpost. Not needed with -Remove.
.PARAMETER AppName
    Display name of the Entra app. Default: "Watchpost Report Mailer".
.PARAMETER Attribute
    Custom attribute used for the scope (CustomAttribute1-15). Default: CustomAttribute10.
.PARAMETER ScopeValue
    Value written to the attribute. Default: watchpost-reports.
.PARAMETER TestOtherMailbox
    Optional second mailbox that must NOT be in scope (proves the limitation).
.PARAMETER Remove
    Removes the role assignment, the management scope, the Exchange service principal, the Entra app
    and clears the attribute if it still holds ScopeValue.

.EXAMPLE
    .\Setup-WatchpostMailer.ps1 -Mailbox reports@example.com -CertFile .\watchpost-mailer.cer -WhatIf
.EXAMPLE
    .\Setup-WatchpostMailer.ps1 -Mailbox reports@example.com -CertFile .\watchpost-mailer.cer -TestOtherMailbox someone@example.com
.EXAMPLE
    .\Setup-WatchpostMailer.ps1 -Mailbox reports@example.com -Remove

.NOTES
    Requires the modules Microsoft.Graph.Applications and ExchangeOnlineManagement, and an admin who may
    create app registrations (Application Administrator) and manage Exchange (Exchange Administrator).
#>
[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'Setup')]
param(
    [Parameter(Mandatory = $true)][string]$Mailbox,
    [Parameter(Mandatory = $true, ParameterSetName = 'Setup')][string]$CertFile,
    [string]$AppName = 'Watchpost Report Mailer',
    [ValidatePattern('^CustomAttribute([1-9]|1[0-5])$')][string]$Attribute = 'CustomAttribute10',
    [ValidatePattern('^[A-Za-z0-9._-]{1,64}$')][string]$ScopeValue = 'watchpost-reports',
    [Parameter(ParameterSetName = 'Setup')][string]$TestOtherMailbox,
    [Parameter(Mandatory = $true, ParameterSetName = 'Remove')][switch]$Remove
)

$ErrorActionPreference = 'Stop'
$ScopeName = "Watchpost - $ScopeValue"

function Get-WatchpostAssignment($app, $sp) {
    $ids = @($app.AppId, $AppName) + @($(if ($sp) { $sp.Id }))
    Get-ManagementRoleAssignment -Role 'Application Mail.Send' -ErrorAction SilentlyContinue |
        Where-Object { $ids -contains $_.RoleAssigneeName -or $ids -contains $_.RoleAssignee }
}

function Step($text) { Write-Host "`n== $text" -ForegroundColor Cyan }

foreach ($m in 'Microsoft.Graph.Applications', 'ExchangeOnlineManagement') {
    if (-not (Get-Module -ListAvailable -Name $m)) {
        throw "Module $m is missing. Install it with: Install-Module $m -Scope CurrentUser"
    }
}

Step 'Connecting to Microsoft Graph and Exchange Online'
Connect-MgGraph -Scopes 'Application.ReadWrite.All' -NoWelcome
Connect-ExchangeOnline -ShowBanner:$false
$tenantId = (Get-MgContext).TenantId

$app = Get-MgApplication -Filter "displayName eq '$($AppName -replace "'", "''")'" -ErrorAction SilentlyContinue | Select-Object -First 1
$sp = if ($app) { Get-MgServicePrincipal -Filter "appId eq '$($app.AppId)'" -ErrorAction SilentlyContinue | Select-Object -First 1 }
$mbx = Get-Mailbox -Identity $Mailbox

if ($Remove) {
    Step 'Removing what this script created'
    if ($app) {
        Get-WatchpostAssignment $app $sp | ForEach-Object {
                if ($PSCmdlet.ShouldProcess($_.Name, 'Remove role assignment')) { Remove-ManagementRoleAssignment -Identity $_.Identity -Confirm:$false }
            }
        if (Get-ServicePrincipal -Identity $app.AppId -ErrorAction SilentlyContinue) {
            if ($PSCmdlet.ShouldProcess($app.AppId, 'Remove Exchange service principal')) { Remove-ServicePrincipal -Identity $app.AppId -Confirm:$false }
        }
    }
    if (Get-ManagementScope -Identity $ScopeName -ErrorAction SilentlyContinue) {
        if ($PSCmdlet.ShouldProcess($ScopeName, 'Remove management scope')) { Remove-ManagementScope -Identity $ScopeName -Confirm:$false }
    }
    if ($mbx.$Attribute -eq $ScopeValue) {
        if ($PSCmdlet.ShouldProcess($Mailbox, "Clear $Attribute")) { $p = @{ Identity = $Mailbox; $Attribute = $null }; Set-Mailbox @p }
    }
    if ($app -and $PSCmdlet.ShouldProcess($AppName, 'Remove Entra app registration')) { Remove-MgApplication -ApplicationId $app.Id }
    Write-Host "`nDone. In Watchpost, set Outgoing mail to Disabled or another method." -ForegroundColor Green
    return
}

Step 'Checking the certificate'
$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2((Resolve-Path $CertFile).Path)
Write-Host "Thumbprint: $($cert.Thumbprint)   valid until: $($cert.NotAfter.ToString('dd.MM.yyyy'))"
Write-Host 'Compare the thumbprint with the one shown in Watchpost before you continue.'

Step "Checking $Attribute on $Mailbox"
$current = $mbx.$Attribute
if ($current -and $current -ne $ScopeValue) {
    throw "$Attribute on $Mailbox already holds '$current'. Choose another -Attribute so nothing existing is overwritten."
}
$others = Get-Recipient -RecipientPreviewFilter "$Attribute -eq '$ScopeValue'" -ResultSize 10 | Where-Object { $_.PrimarySmtpAddress -ne $mbx.PrimarySmtpAddress }
if ($others) {
    throw "Other recipients already have $Attribute = '$ScopeValue' and would be in scope: $($others.PrimarySmtpAddress -join ', ')"
}

Step 'Entra app registration'
$keyCred = @{ Type = 'AsymmetricX509Cert'; Usage = 'Verify'; Key = $cert.RawData; DisplayName = "Watchpost $($cert.Thumbprint)" }
if (-not $app) {
    if ($PSCmdlet.ShouldProcess($AppName, 'Create Entra app registration with certificate')) {
        $app = New-MgApplication -DisplayName $AppName -SignInAudience 'AzureADMyOrg' -KeyCredentials @($keyCred)
    }
} elseif (-not ($app.KeyCredentials | Where-Object { [Convert]::ToBase64String($_.CustomKeyIdentifier) -eq [Convert]::ToBase64String($cert.GetCertHash()) })) {
    if ($PSCmdlet.ShouldProcess($AppName, 'Replace certificate of the existing app')) {
        Update-MgApplication -ApplicationId $app.Id -KeyCredentials @($keyCred)
    }
} else { Write-Host 'App exists with this certificate.' }
if ($app -and -not $sp) {
    if ($PSCmdlet.ShouldProcess($AppName, 'Create enterprise application (service principal)')) {
        $sp = New-MgServicePrincipal -AppId $app.AppId
    }
}

Step 'Exchange Online: scope and role assignment'
if ($current -ne $ScopeValue -and $PSCmdlet.ShouldProcess($Mailbox, "Set $Attribute = $ScopeValue")) {
    $p = @{ Identity = $Mailbox; $Attribute = $ScopeValue }; Set-Mailbox @p
}
if (-not (Get-ManagementScope -Identity $ScopeName -ErrorAction SilentlyContinue)) {
    if ($PSCmdlet.ShouldProcess($ScopeName, 'Create management scope')) {
        New-ManagementScope -Name $ScopeName -RecipientRestrictionFilter "$Attribute -eq '$ScopeValue'" | Out-Null
    }
}
if ($sp) {
    if (-not (Get-ServicePrincipal -Identity $app.AppId -ErrorAction SilentlyContinue)) {
        if ($PSCmdlet.ShouldProcess($AppName, 'Register service principal in Exchange')) {
            New-ServicePrincipal -AppId $app.AppId -ObjectId $sp.Id -DisplayName $AppName | Out-Null
        }
    }
    $existing = Get-WatchpostAssignment $app $sp
    if (-not $existing) {
        if ($PSCmdlet.ShouldProcess($AppName, "Assign 'Application Mail.Send' limited to $ScopeName")) {
            New-ManagementRoleAssignment -App $app.AppId -Role 'Application Mail.Send' -CustomResourceScope $ScopeName | Out-Null
        }
    } else { Write-Host 'Role assignment exists.' }
}

if ($WhatIfPreference) { Write-Host "`n-WhatIf: nothing was changed." -ForegroundColor Yellow; return }

Step 'Test (Exchange applies the change within 30 minutes to 2 hours)'
Test-ServicePrincipalAuthorization -Identity $app.AppId -Resource $Mailbox | Format-Table RoleName, InScope, AllowedResourceScope
if ($TestOtherMailbox) {
    Test-ServicePrincipalAuthorization -Identity $app.AppId -Resource $TestOtherMailbox | Format-Table RoleName, InScope, AllowedResourceScope
    Write-Host "InScope must be False for $TestOtherMailbox."
}

Write-Host "`nEnter these values in Watchpost (Settings > Outgoing mail > Microsoft 365):" -ForegroundColor Green
Write-Host "  Tenant ID : $tenantId"
Write-Host "  Client ID : $($app.AppId)"
Write-Host "  Sender    : $Mailbox"
Write-Host 'Do not add Mail.Send in Entra (API permissions): it would allow sending from every mailbox.'
