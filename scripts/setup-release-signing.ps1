#Requires -Version 7
<#
.SYNOPSIS
    One-time setup so GitHub Actions signs and publishes a release on
    every merge to master (.github/workflows/release.yml).

.DESCRIPTION
    Run once by an Atlant Security Azure admin on a PC with the Azure CLI
    and gh signed in. Safe to run again: every step checks what exists.

      1. Finds the atlantsecurity-signing Artifact Signing account and its
         atlant-public-trust certificate profile.
      2. Creates (or reuses) the Entra app registration
         "atlantiraptor-github-release" and its service principal. No
         client secret is created.
      3. Adds a federated credential so only workflows running on this
         repository's master branch can sign in as that app (OIDC).
      4. Gives the app the "Artifact Signing Certificate Profile Signer"
         role on that one certificate profile, nothing else.
      5. Sets the repository variables AZURE_CLIENT_ID and AZURE_TENANT_ID.
      6. Starts the release workflow (-PublishVersion, default: the next
         patch version) so the first signed release goes out right away.

.EXAMPLE
    pwsh -File scripts/setup-release-signing.ps1
#>
[CmdletBinding()]
param(
    [string] $Repo = 'atlantsecurity/atlantiraptor',
    [string] $Tenant = 'atlantsecurity.com',
    [string] $Account = 'atlantsecurity-signing',
    [string] $CertProfile = 'atlant-public-trust',
    [string] $AppName = 'atlantiraptor-github-release',
    [ValidatePattern('^(\d+\.\d+\.\d+)?$')] [string] $PublishVersion = '',
    [switch] $NoRun
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

foreach ($cmd in 'az', 'gh') {
    if (-not (Get-Command $cmd -CommandType Application -ErrorAction SilentlyContinue)) { throw "$cmd not found on PATH" }
}

# Runs the Azure CLI and returns its JSON output as objects. Not named
# "Az": PowerShell picks a function before a program of the same name,
# so the call below would run this function again, forever.
function Invoke-AzJson {
    $out = & az @args --only-show-errors -o json
    if ($LASTEXITCODE -ne 0) { throw "az $($args -join ' ') failed" }
    if ($out) { return ($out | Out-String | ConvertFrom-Json) }
}
gh auth status *> $null
if ($LASTEXITCODE -ne 0) { throw 'gh is not signed in: run gh auth login' }

& az account show --only-show-errors *> $null
if ($LASTEXITCODE -ne 0) {
    & az login --tenant $Tenant --only-show-errors | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'az login failed' }
}
$tenantId = (Invoke-AzJson account show).tenantId

# 1. The certificate profile, in whichever subscription holds the account.
Write-Host "Looking for Artifact Signing account $Account..."
$accountId = $null
foreach ($sub in (Invoke-AzJson account list --query "[?tenantId=='$tenantId']")) {
    $found = Invoke-AzJson resource list --subscription $sub.id --resource-type Microsoft.CodeSigning/codeSigningAccounts --name $Account
    if ($found) { $accountId = $found[0].id; break }
}
if (-not $accountId) { throw "Artifact Signing account $Account not found in any subscription you can see." }
$profileId = "$accountId/certificateProfiles/$CertProfile"
Write-Host "  $profileId"

# 2. App registration and service principal.
$app = Invoke-AzJson ad app list --display-name $AppName --query '[0]'
if (-not $app) {
    Write-Host "Creating app registration $AppName..."
    $app = Invoke-AzJson ad app create --display-name $AppName --sign-in-audience AzureADMyOrg
}
$appId = $app.appId
$sp = Invoke-AzJson ad sp list --filter "appId eq '$appId'" --query '[0]'
if (-not $sp) { $sp = Invoke-AzJson ad sp create --id $appId }
Write-Host "  app $appId"

# 3. Federated credential for master. The subject must be exactly what
#    GitHub puts in the token: "repo:owner/name", or with immutable
#    subjects "repo:owner@id/name@id". GitHub says which one it uses.
$useDefault, $subPrefix = gh api "repos/$Repo/actions/oidc/customization/sub" --jq '(.use_default | tostring), (.sub_claim_prefix // "")'
if ($LASTEXITCODE -ne 0) { throw "could not read the OIDC subject settings of $Repo (repository admin rights are needed)" }
if ($useDefault -eq 'false') {
    throw "$Repo uses a customised OIDC subject, which this script can't predict. Add the federated credential by hand: the subject is printed by the release workflow's 'Sign in to Azure' step."
}
if (-not $subPrefix) { $subPrefix = "repo:$Repo" }
$subject = "${subPrefix}:ref:refs/heads/master"
$credName = 'github-master'
$creds = @(Invoke-AzJson ad app federated-credential list --id $appId)
if (-not ($creds | Where-Object { $_.subject -eq $subject })) {
    $fc = New-TemporaryFile
    try {
        @{
            name      = $credName
            issuer    = 'https://token.actions.githubusercontent.com'
            subject   = $subject
            audiences = @('api://AzureADTokenExchange')
        } | ConvertTo-Json | Set-Content $fc
        if ($creds | Where-Object { $_.name -eq $credName }) {
            Write-Host 'Correcting the federated credential for master...'
            Invoke-AzJson ad app federated-credential update --id $appId --federated-credential-id $credName --parameters "@$fc" | Out-Null
        } else {
            Write-Host 'Adding federated credential for master...'
            Invoke-AzJson ad app federated-credential create --id $appId --parameters "@$fc" | Out-Null
        }
    } finally {
        Remove-Item $fc -ErrorAction SilentlyContinue
    }
}
Write-Host "  $subject"

# 4. Signer role on the profile only (older tenants still use the
#    Trusted Signing name for the same role).
$assigned = Invoke-AzJson role assignment list --assignee $sp.id --scope $profileId
if (-not $assigned) {
    Write-Host 'Granting the signer role on the certificate profile...'
    $ok = $false
    foreach ($role in 'Artifact Signing Certificate Profile Signer', 'Trusted Signing Certificate Profile Signer') {
        & az role assignment create --assignee-object-id $sp.id --assignee-principal-type ServicePrincipal `
            --role $role --scope $profileId --only-show-errors -o none 2>$null
        if ($LASTEXITCODE -eq 0) { $ok = $true; Write-Host "  $role"; break }
    }
    if (-not $ok) { throw "Could not assign the signer role on $profileId (do you have Owner or User Access Administrator there?)" }
}

# 5. Repository variables (not secrets: they identify, they don't authenticate).
gh variable set AZURE_CLIENT_ID --repo $Repo --body $appId
gh variable set AZURE_TENANT_ID --repo $Repo --body $tenantId
if ($LASTEXITCODE -ne 0) { throw 'gh variable set failed' }

Write-Host ''
Write-Host 'Done. Every merge to master now publishes a signed release.'

# 6. First release now.
if (-not $NoRun) {
    Write-Host 'Waiting a minute for the role assignment to take effect...'
    Start-Sleep -Seconds 60
    $runArgs = @('workflow', 'run', 'release.yml', '--repo', $Repo, '--ref', 'master')
    if ($PublishVersion) { $runArgs += @('-f', "version=$PublishVersion") }
    gh @runArgs
    if ($LASTEXITCODE -ne 0) { throw 'could not start the release workflow' }
    Write-Host "Release started: https://github.com/$Repo/actions/workflows/release.yml"
}
