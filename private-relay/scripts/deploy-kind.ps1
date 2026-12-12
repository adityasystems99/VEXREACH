<#
.SYNOPSIS
  Reproducible, non-destructive deployment of Private Relay to the authorized local kind cluster.

.DESCRIPTION
  1. Refuses to run unless the current kubectl context is exactly -Context.
  2. Optionally builds the image tagged from the current commit (private-relay:git-<sha12>);
     refuses to build from a dirty working tree unless -AllowDirty.
  3. Loads the image into the kind node and records its image ID.
  4. Runs scripts/check_manifests.py (static safety gates) and renders k8s/ with the image tag.
  5. Deletes a *finished* keygen Job only (Jobs are immutable). The keygen publisher is
     create-only and idempotent: with all seven identity objects present it changes nothing.
  6. Applies the render (no --prune), waits for every rollout, and verifies each relay container
     runs the expected image ID.
  Never deletes the namespace, Secrets, ConfigMaps or the cluster, and never rotates identities.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File private-relay/scripts/deploy-kind.ps1 -Build
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File private-relay/scripts/deploy-kind.ps1 -Image private-relay:git-c689c0f26b46
#>
[CmdletBinding()]
param(
    [string]$Context = 'kind-private-relay',
    [string]$KindCluster = 'private-relay',
    [string]$Namespace = 'private-relay',
    [string]$Image,
    [switch]$Build,
    [switch]$AllowDirty,
    [ValidateRange(30, 900)][int]$RolloutTimeoutSeconds = 240
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
$relayRoot = Split-Path -Parent $PSScriptRoot
$repoRoot = Split-Path -Parent $relayRoot

function Invoke-Native {
    param([string]$Exe, [string[]]$ArgList)
    # Windows PowerShell 5.1 turns redirected native stderr into terminating errors under
    # ErrorActionPreference=Stop (kind prints progress on stderr); judge by exit code only.
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $out = & $Exe @ArgList 2>&1 | ForEach-Object { "$_" } } finally { $ErrorActionPreference = $prev }
    if ($LASTEXITCODE -ne 0) { throw "$Exe $($ArgList -join ' ') failed ($LASTEXITCODE): $($out -join "`n")" }
    return $out
}

# ---- 1. Context guard ---------------------------------------------------------------------
$current = ((& kubectl config current-context) -join '').Trim()
if ($current -ne $Context) { throw "Refusing to deploy: current context '$current' is not '$Context'." }

# ---- 2. Image ---------------------------------------------------------------------------------
if ($Build) {
    $dirty = (& git -C $repoRoot status --porcelain --untracked-files=no) -join ''
    if ($dirty -and -not $AllowDirty) { throw 'Working tree has uncommitted changes; commit or pass -AllowDirty.' }
    $sha = ((& git -C $repoRoot rev-parse --short=12 HEAD) -join '').Trim()
    $Image = "private-relay:git-$sha"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    & docker build -t $Image $relayRoot
    if ($LASTEXITCODE -ne 0) { throw "docker build failed ($LASTEXITCODE)" }
    Write-Host "Built $Image in $([int]$sw.Elapsed.TotalSeconds)s"
}
if (-not $Image) { throw 'Pass -Image private-relay:<tag> or -Build.' }
if ($Image -notmatch '^private-relay:[A-Za-z0-9_.-]+$') { throw "Unexpected image reference '$Image'." }
$tag = $Image.Split(':')[1]
if ($tag -eq 'latest') { throw 'Refusing mutable tag latest.' }

$null = Invoke-Native kind @('load', 'docker-image', $Image, '--name', $KindCluster)
$node = ((Invoke-Native kubectl @('--context', $Context, 'get', 'nodes', '-o', 'jsonpath={.items[0].metadata.name}')) -join '').Trim()
$imageId = ((Invoke-Native docker @('exec', $node, 'crictl', 'inspecti', '-o', 'go-template', '--template', '{{.status.id}}', "docker.io/library/$Image")) -join '').Trim()
Write-Host "Image $Image on node: $imageId"

# ---- 3. Static gates and render -------------------------------------------------------------
$py = Join-Path $repoRoot '.venv/Scripts/python.exe'
if (-not (Test-Path $py)) { $py = 'python' }
$null = Invoke-Native $py @((Join-Path $PSScriptRoot 'check_manifests.py'), (Join-Path $relayRoot 'k8s'))
$rendered = (Invoke-Native kubectl @('kustomize', (Join-Path $relayRoot 'k8s'))) -join "`n"
$rendered = $rendered -replace '(?m)^(\s+image: )private-relay:v0\.1\s*$', "`$1$Image"
if ($rendered -match 'image: private-relay:v0\.1') { throw 'Image override did not apply to every container.' }
$renderPath = Join-Path ([IO.Path]::GetTempPath()) "private-relay-render-$tag.yaml"
[IO.File]::WriteAllText($renderPath, $rendered, (New-Object Text.UTF8Encoding $false))

# ---- 4. Finished keygen Job only (immutable spec) -------------------------------------------
$kg = (& kubectl --context $Context -n $Namespace get job private-relay-keygen -o json --ignore-not-found 2>$null) -join "`n"
if ($kg) {
    $job = $kg | ConvertFrom-Json
    $done = $false
    if ($job.status.PSObject.Properties.Name -contains 'conditions') {
        $done = [bool]($job.status.conditions | Where-Object { $_.type -in 'Complete', 'Failed' -and $_.status -eq 'True' })
    }
    if (-not $done) { throw 'keygen Job is still running; wait for it before redeploying.' }
    $null = Invoke-Native kubectl @('--context', $Context, '-n', $Namespace, 'delete', 'job', 'private-relay-keygen', '--wait=true')
}

# ---- 5. Apply and wait ------------------------------------------------------------------------
Invoke-Native kubectl @('--context', $Context, 'apply', '-f', $renderPath) | Write-Host
$null = Invoke-Native kubectl @('--context', $Context, '-n', $Namespace, 'wait', '--for=condition=complete', 'job/private-relay-keygen', "--timeout=$($RolloutTimeoutSeconds)s")
$kgLog = (& kubectl --context $Context -n $Namespace logs job/private-relay-keygen -c publish-k8s-objects 2>&1) -join ' '
Write-Host "keygen: $kgLog"
foreach ($d in 'private-relay-destination', 'private-relay-exit', 'private-relay-middle', 'private-relay-entry', 'prometheus', 'grafana') {
    $null = Invoke-Native kubectl @('--context', $Context, '-n', $Namespace, 'rollout', 'status', "deployment/$d", "--timeout=$($RolloutTimeoutSeconds)s")
}

# ---- 6. Verify running image IDs ---------------------------------------------------------------
$pods = (Invoke-Native kubectl @('--context', $Context, '-n', $Namespace, 'get', 'pods', '-l', 'app.kubernetes.io/name=private-relay', '-o', 'json')) -join "`n" | ConvertFrom-Json
$bad = @()
foreach ($p in $pods.items) {
    if ($p.status.phase -ne 'Running') { continue }
    foreach ($cs in $p.status.containerStatuses) {
        if ($cs.image -like '*private-relay:*' -and $cs.imageID -notlike "*$imageId*") { $bad += "$($p.metadata.name) $($cs.imageID)" }
    }
}
if ($bad) { throw "Pods not on ${imageId}: $($bad -join '; ')" }
Write-Host "DEPLOYED $Image ($imageId)"
Write-Host "Validate: powershell -File $PSScriptRoot\validate-live-e2e.ps1 -Image $Image"
