<#
.SYNOPSIS
  Creates (or rotates) the local `grafana-admin` Secret for the private-relay kind cluster.

.DESCRIPTION
  Generates a 32-character random password with a cryptographic RNG and applies it as a
  Kubernetes Secret. The password is never written to disk or committed to Git; it is
  printed once only when -ShowPassword is given. Refuses to run against any context other
  than the authorized local test cluster unless -Context is overridden explicitly.

.EXAMPLE
  pwsh scripts/new-grafana-admin-secret.ps1 -ShowPassword
#>
[CmdletBinding()]
param(
    [string]$Context = 'kind-private-relay',
    [string]$Namespace = 'private-relay',
    [string]$AdminUser = 'admin',
    [switch]$ShowPassword
)
$ErrorActionPreference = 'Stop'

$current = (kubectl config current-context).Trim()
if ($current -ne $Context) {
    throw "Refusing to continue: current kubectl context is '$current', expected '$Context'."
}

$alphabet = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
$bytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$password = -join ($bytes | ForEach-Object { $alphabet[$_ % $alphabet.Length] })

kubectl --context $Context create namespace $Namespace --dry-run=client -o yaml | kubectl --context $Context apply -f - | Out-Null
kubectl --context $Context -n $Namespace create secret generic grafana-admin `
    --from-literal=admin-user=$AdminUser `
    --from-literal=admin-password=$password `
    --dry-run=client -o yaml | kubectl --context $Context apply -f - | Out-Null

Write-Host "Secret '$Namespace/grafana-admin' applied (user '$AdminUser')."
if ($ShowPassword) { Write-Host "Grafana admin password: $password" }
else { Write-Host "Retrieve later with: kubectl -n $Namespace get secret grafana-admin -o jsonpath='{.data.admin-password}' (base64)" }
Write-Host "If Grafana is already running: kubectl -n $Namespace rollout restart deployment/grafana"
