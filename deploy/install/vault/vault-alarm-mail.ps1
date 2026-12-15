#Requires -Version 7.2
<#
.SYNOPSIS
    Sets up mail through Microsoft 365 for the alarms of one Vaulty Vault.

.DESCRIPTION
    Creates, in your own Microsoft 365 tenant, an app registration that may send mail as one mailbox and as no other:
    the app gets no Microsoft Graph permission in Entra (Mail.Send there would allow every mailbox); Exchange Online
    grants it the role "Application Mail.Send" for the sender mailbox only (RBAC for Applications).

    The app signs in with a certificate this script creates in memory. Its private key is never written to disk here:
    the script prints one line that holds the tenant ID, the application ID, the sender and the certificate with its key.
    Paste that line on the vault's console when 'vaulty vault alarm-mail' asks for it, then clear this window.

    Run in PowerShell 7 as a Global Administrator, or with an account that is both Application Administrator and Exchange
    Administrator. Requires: Install-Module Microsoft.Graph.Applications, ExchangeOnlineManagement -Scope CurrentUser

.PARAMETER Sender
    The mailbox the alarms are sent from, for example vault1-alarms@example.com. It must exist.

.PARAMETER VaultName
    The vault's host name, for example vault1.example.com. It names the app registration.

.EXAMPLE
    ./vault-alarm-mail.ps1 -Sender vault1-alarms@example.com -VaultName vault1.example.com
#>
param(
    [Parameter(Mandatory)][string] $Sender,
    [Parameter(Mandatory)][string] $VaultName
)
$ErrorActionPreference = 'Stop'
foreach ($module in 'Microsoft.Graph.Applications', 'ExchangeOnlineManagement') {
    if (-not (Get-Module -ListAvailable -Name $module)) { throw "The module $module is missing. Run: Install-Module $module -Scope CurrentUser, then run this script again." }
}

$AppName = "Vaulty Vault alarms ($VaultName)"
$ScopeName = "$AppName sender"

# The certificate, in memory only: RSA 3072, SHA-256, valid two years.
$Rsa = [System.Security.Cryptography.RSA]::Create(3072)
$Request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$AppName", $Rsa,
    [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
$Now = [DateTimeOffset]::UtcNow
$NotBefore = [DateTimeOffset]::FromUnixTimeSeconds($Now.AddMinutes(-10).ToUnixTimeSeconds())
$NotAfter = [DateTimeOffset]::FromUnixTimeSeconds($Now.AddDays(730).ToUnixTimeSeconds())
$Certificate = $Request.CreateSelfSigned($NotBefore, $NotAfter)

Connect-MgGraph -Scopes 'Application.ReadWrite.All' -NoWelcome
$TenantId = (Get-MgContext).TenantId
if (Get-MgApplication -Filter "displayName eq '$($AppName.Replace("'", "''"))'") {
    throw "An app registration named '$AppName' already exists. Remove it in Entra (App registrations) and in Exchange Online (Remove-ServicePrincipal, Remove-ManagementScope '$ScopeName'), then run this script again."
}
# No Microsoft Graph permission on purpose: Mail.Send granted in Entra would allow sending as every mailbox of the tenant.
$App = New-MgApplication -DisplayName $AppName -SignInAudience 'AzureADMyOrg' `
    -KeyCredentials @(@{ Type = 'AsymmetricX509Cert'; Usage = 'Verify'; Key = $Certificate.Export('Cert');
                         EndDateTime = $NotAfter.UtcDateTime; DisplayName = $AppName })
$ServicePrincipal = New-MgServicePrincipal -AppId $App.AppId

# Exchange Online grants the right to send, for the one mailbox only.
Connect-ExchangeOnline -ShowBanner:$false
$Mailbox = Get-Mailbox -Identity $Sender
if (Get-ManagementScope -Identity $ScopeName -ErrorAction SilentlyContinue) {
    throw "A management scope named '$ScopeName' already exists in Exchange Online. Remove it (Remove-ManagementScope), then run this script again."
}
New-ServicePrincipal -AppId $App.AppId -ObjectId $ServicePrincipal.Id -DisplayName $AppName | Out-Null
New-ManagementScope -Name $ScopeName -RecipientRestrictionFilter "PrimarySmtpAddress -eq '$($Mailbox.PrimarySmtpAddress)'" | Out-Null
New-ManagementRoleAssignment -App $ServicePrincipal.Id -Role 'Application Mail.Send' -CustomResourceScope $ScopeName | Out-Null
Write-Host ''
Write-Host 'Check: InScope must be True. For any other mailbox (Test-ServicePrincipalAuthorization -Resource <address>) it is False.'
Test-ServicePrincipalAuthorization -Identity $ServicePrincipal.Id -Resource $Mailbox.PrimarySmtpAddress | Format-Table RoleName, InScope -AutoSize
Disconnect-ExchangeOnline -Confirm:$false

$Pfx = [Convert]::ToBase64String($Certificate.Export('Pkcs12'))
Write-Host 'On the vault console, run: vaulty vault alarm-mail --to <address that receives the alarms>'
Write-Host 'and paste this line when it asks for it (it holds the private key: clear this window afterwards):'
Write-Host ''
Write-Host "vaulty-alarm-mail:1:$($TenantId):$($App.AppId):$($Mailbox.PrimarySmtpAddress):$Pfx"
Write-Host ''
Write-Host 'Exchange Online can take up to two hours before the new right is in effect; until then the test alarm is refused.'
Write-Host "The certificate is valid until $($NotAfter.ToString('yyyy-MM-dd')); vaulty doctor warns 30 days before."
$Certificate.Dispose()
$Rsa.Dispose()
