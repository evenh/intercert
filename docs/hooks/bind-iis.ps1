# bind-iis.ps1 binds the certificate that intercert put in LocalMachine\My to an IIS site.
# Use it as a hook of a windows-store output. intercert runs it after each new certificate.
# Change the site name and the port for your server.
param(
    [string]$Site = "Default Web Site",
    [int]$Port = 443
)
$ErrorActionPreference = "Stop"
Import-Module WebAdministration

# INTERCERT_THUMBPRINT identifies the new certificate in the store.
$thumbprint = $env:INTERCERT_THUMBPRINT
if (-not $thumbprint) { throw "INTERCERT_THUMBPRINT is not set" }

$binding = Get-WebBinding -Name $Site -Protocol https -Port $Port
if (-not $binding) {
    New-WebBinding -Name $Site -Protocol https -Port $Port -SslFlags 0
    $binding = Get-WebBinding -Name $Site -Protocol https -Port $Port
}
$binding.AddSslCertificate($thumbprint, "My")
Write-Output "bound $thumbprint to $Site on port $Port"
