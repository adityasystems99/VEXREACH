<#
.SYNOPSIS
  Live three-hop end-to-end validation against the authorized local kind cluster.

.DESCRIPTION
  Runs N sequential, uniquely named client Jobs (Client -> Entry -> Middle -> Exit ->
  controlled destination) and verifies Prometheus counter deltas against the actual
  metric semantics of the relay implementation.

  Safety / honesty properties:
    * Refuses to run unless the current kubectl context is exactly -Context.
    * Jobs use backoffLimit=0 and restartPolicy=Never: no hidden retries.
    * A terminal Job failure is detected on the next poll and stops the run.
    * Every wait is bounded.
    * Logs are sanitized (IPv4/IPv6 addresses, circuit and request ids) before being saved.
    * Counter resets are detected via private_relay_process_uptime_seconds and reported;
      deltas across a reset are marked INVALID instead of being "corrected".
    * Prometheus is queried through `kubectl exec` inside the Prometheus pod, so the
      result reflects what Prometheus actually scraped through the NetworkPolicies.

    * -Image pins the client Job image and requires every running relay container to report
      that same image ID, so an older cached image cannot be validated by accident.
    * Denial probes (enabled by default) send requests for non-allowlisted destinations
      (cloud-metadata literal 169.254.169.254, loopback, and an unlisted port on the allowlisted
      host). The exit relay rejects them by policy before any connection is attempted; each must
      fail and move private_relay_destination_denials_total{reason="not_allowlisted"} by exactly 1.

  Exit code: 0 when every request succeeded and every exact-delta check passed, 1 otherwise.

.EXAMPLE
  # from the repository root
  powershell -ExecutionPolicy Bypass -File private-relay/scripts/validate-live-e2e.ps1
#>
[CmdletBinding()]
param(
    [string]$Context = 'kind-private-relay',
    [string]$Namespace = 'private-relay',
    [ValidateRange(1, 50)][int]$Requests = 5,
    [ValidateRange(10, 600)][int]$JobTimeoutSeconds = 120,
    [string]$EvidenceRoot,
    # Image reference for client Jobs, e.g. private-relay:git-<sha>. When set, every relay
    # Deployment container must already be running exactly this image.
    [string]$Image,
    [switch]$SkipDenialProbes
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$relayRoot = Split-Path -Parent $PSScriptRoot
if (-not $EvidenceRoot) { $EvidenceRoot = Join-Path $relayRoot 'evidence/live' }
$runId = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$evidenceDir = Join-Path $EvidenceRoot $runId
New-Item -ItemType Directory -Force -Path $evidenceDir | Out-Null

function Invoke-Kubectl {
    # Plain (non-advanced) function: $args passes flags like -o/-n through untouched.
    $kArgs = $args
    $out = & kubectl --context $Context @kArgs 2>&1
    if ($LASTEXITCODE -ne 0) { throw "kubectl $($kArgs -join ' ') failed: $out" }
    return $out
}

function Protect-Log {
    param([string]$Text)
    $t = $Text -replace '\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b', '[IPV4]'
    $t = $t -replace '\b([0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b', '[IPV6]'
    $t = $t -replace 'circuit_id=\d+', 'circuit_id=[REDACTED]'
    $t = $t -replace 'request_id: \d+', 'request_id: [REDACTED]'
    return $t
}

# ---- 1. Context guard -------------------------------------------------------------------
$current = (& kubectl config current-context).Trim()
if ($current -ne $Context) {
    throw "Refusing to run: current context '$current' is not the authorized '$Context'."
}

# ---- 2. Prometheus helpers ---------------------------------------------------------------
$promPod = (Invoke-Kubectl -n $Namespace get pod -l app.kubernetes.io/component=prometheus `
        -o jsonpath='{.items[0].metadata.name}').Trim()

function Invoke-PromQuery {
    param([string]$Query)
    $enc = [uri]::EscapeDataString($Query)
    $raw = Invoke-Kubectl -n $Namespace exec $promPod -c prometheus '--' `
        wget -qO- "http://127.0.0.1:9090/api/v1/query?query=$enc"
    $json = ($raw -join "`n") | ConvertFrom-Json
    if ($json.status -ne 'success') { throw "PromQL failed: $Query" }
    return $json.data.result
}

$metricNames = @(
    'private_relay_requests_total',
    'private_relay_requests_success_total',
    'private_relay_requests_failed_total',
    'private_relay_request_duration_seconds_count',
    'private_relay_circuits_created_total',
    'private_relay_circuits_destroyed_total',
    'private_relay_active_circuits',
    'private_relay_ssrf_denials_total',
    'private_relay_process_uptime_seconds'
)

function Get-MetricSnapshot {
    $snap = @{}
    foreach ($m in $metricNames) {
        foreach ($r in (Invoke-PromQuery "max by (role) ($m)")) {
            $snap["$m|$($r.metric.role)"] = [double]$r.value[1]
        }
    }
    return $snap
}

function Get-ScrapeTargets {
    $targets = @()
    foreach ($r in (Invoke-PromQuery 'up{job=~"private-relay-.*"}')) {
        $targets += [pscustomobject]@{ job = $r.metric.job; up = [int]$r.value[1] }
    }
    return $targets
}

# ---- 3. Pre-flight -----------------------------------------------------------------------
$targetsBefore = Get-ScrapeTargets
$restartsBefore = @{}
foreach ($p in ((Invoke-Kubectl -n $Namespace get pods -o json) -join "`n" | ConvertFrom-Json).items) {
    $restartsBefore[$p.metadata.name] = ($p.status.containerStatuses | Measure-Object -Property restartCount -Sum).Sum
}
$before = Get-MetricSnapshot

function Get-DenialSnapshot {
    $snap = @{}
    foreach ($r in (Invoke-PromQuery 'max by (role, reason) (private_relay_destination_denials_total)')) {
        $snap["$($r.metric.role)|$($r.metric.reason)"] = [double]$r.value[1]
    }
    return $snap
}

# ---- 3a. Deployed image identity -------------------------------------------------------
$imageRows = @()
$imageMismatch = $false
$expectedImageId = $null
if ($Image) {
    $nodeName = (Invoke-Kubectl get nodes -o jsonpath='{.items[0].metadata.name}').Trim()
    $expectedImageId = ((& docker exec $nodeName crictl inspecti -o go-template --template '{{.status.id}}' "docker.io/library/$Image") -join '').Trim()
    if (-not $expectedImageId) { throw "Image $Image is not loaded on node $nodeName." }
}
foreach ($p in ((Invoke-Kubectl -n $Namespace get pods -l app.kubernetes.io/name=private-relay -o json) -join "`n" | ConvertFrom-Json).items) {
    if ($p.status.phase -ne 'Running') { continue }
    if (@('entry', 'middle', 'exit', 'destination') -notcontains $p.metadata.labels.'app.kubernetes.io/component') { continue }
    foreach ($cs in $p.status.containerStatuses) {
        $ok = $true
        if ($Image) { $ok = ($cs.image -match [regex]::Escape($Image) + '$') -and ($cs.imageID -match [regex]::Escape($expectedImageId)) }
        if (-not $ok) { $imageMismatch = $true }
        $imageRows += [pscustomobject]@{
            component = $p.metadata.labels.'app.kubernetes.io/component'
            image = $cs.image; image_id = $cs.imageID; matches_expected = $ok
        }
    }
}
if ($imageMismatch) {
    $imageRows | Format-Table -AutoSize | Out-String | Write-Host
    throw "Refusing to validate: not every relay container runs $Image ($expectedImageId)."
}
$denialsBefore = Get-DenialSnapshot

# ---- 4. Sequential requests --------------------------------------------------------------
$template = Get-Content -Raw (Join-Path $relayRoot 'k8s/client-job.yaml')
$results = @()
$aborted = $false
for ($i = 1; $i -le $Requests; $i++) {
    $jobName = "pr-e2e-$($runId.ToLower())-$i"
    $manifest = $template `
        -replace '(?m)^  name: private-relay-client\s*$', "  name: $jobName" `
        -replace 'image: private-relay:\S+', $(if ($Image) { "image: $Image" } else { '$0' }) `
        -replace 'backoffLimit: \d+', 'backoffLimit: 0' `
        -replace 'restartPolicy: OnFailure', 'restartPolicy: Never'
    $manifestPath = Join-Path $evidenceDir "$jobName.yaml"
    Set-Content -Path $manifestPath -Value $manifest -Encoding utf8

    $start = Get-Date
    Invoke-Kubectl apply -f $manifestPath | Out-Null
    $state = 'Timeout'
    while (((Get-Date) - $start).TotalSeconds -lt $JobTimeoutSeconds) {
        $job = (Invoke-Kubectl -n $Namespace get job $jobName -o json) -join "`n" | ConvertFrom-Json
        $conds = @()
        if ($job.status.PSObject.Properties.Name -contains 'conditions') { $conds = @($job.status.conditions) }
        if ($conds | Where-Object { $_.type -eq 'Complete' -and $_.status -eq 'True' }) { $state = 'Complete'; break }
        if ($conds | Where-Object { $_.type -eq 'Failed' -and $_.status -eq 'True' }) { $state = 'Failed'; break }
        Start-Sleep -Milliseconds 500
    }
    $end = Get-Date
    $hostSuspendSuspected = (($end - $start).TotalSeconds -gt (2 * $JobTimeoutSeconds + 30))
    if ($state -eq 'Timeout') {
        # One final status read: if the host was suspended the deadline can pass between polls
        # even though the Job finished. This never retries the request itself.
        $job = (Invoke-Kubectl -n $Namespace get job $jobName -o json) -join "`n" | ConvertFrom-Json
        if ($job.status.PSObject.Properties.Name -contains 'conditions') {
            $conds = @($job.status.conditions)
            if ($conds | Where-Object { $_.type -eq 'Complete' -and $_.status -eq 'True' }) { $state = 'Complete' }
            elseif ($conds | Where-Object { $_.type -eq 'Failed' -and $_.status -eq 'True' }) { $state = 'Failed' }
        }
    }

    $podJson = (Invoke-Kubectl -n $Namespace get pods -l "job-name=$jobName" -o json) -join "`n" | ConvertFrom-Json
    $podRestarts = 0
    $logs = ''
    if ($podJson.items.Count -gt 0) {
        $pod = $podJson.items[0]
        $podRestarts = ($pod.status.containerStatuses | Measure-Object -Property restartCount -Sum).Sum
        $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        $logs = (& kubectl --context $Context -n $Namespace logs $pod.metadata.name 2>&1 | ForEach-Object { "$_" }) -join "`n"
        $ErrorActionPreference = $prevEap
    }
    $clean = Protect-Log $logs
    Set-Content -Path (Join-Path $evidenceDir "$jobName.log") -Value $clean -Encoding utf8

    $httpStatus = $null
    if ($clean -match 'http_status="([^"]+)"') { $httpStatus = $Matches[1] }
    $results += [pscustomobject]@{
        request      = $i
        job          = $jobName
        started_utc  = $start.ToUniversalTime().ToString('o')
        finished_utc = $end.ToUniversalTime().ToString('o')
        duration_s   = [math]::Round(($end - $start).TotalSeconds, 2)
        job_state    = $state
        http_status  = $httpStatus
        pod_restarts = $podRestarts
        host_suspend_suspected = $hostSuspendSuspected
    }
    Invoke-Kubectl -n $Namespace delete job $jobName --wait=false | Out-Null

    if ($state -ne 'Complete') {
        Write-Warning "Request $i terminal state '$state'; stopping (no retries)."
        $aborted = $true
        break
    }
}

# ---- 4b. Destination denial probes ---------------------------------------------------------
$probeRows = @()
if (-not $SkipDenialProbes -and -not $aborted) {
    $probes = @(
        @{ name = 'metadata'; url = 'http://169.254.169.254/latest/meta-data/' },
        @{ name = 'loopback'; url = 'http://127.0.0.1:9091/metrics' },
        @{ name = 'unlisted-port'; url = 'http://private-relay-destination.private-relay.svc.cluster.local:9001/health' }
    )
    foreach ($pr in $probes) {
        $jobName = "pr-deny-$($runId.ToLower())-$($pr.name)"
        $manifest = $template `
            -replace '(?m)^  name: private-relay-client\s*$', "  name: $jobName" `
            -replace 'backoffLimit: \d+', 'backoffLimit: 0' `
            -replace 'restartPolicy: OnFailure', 'restartPolicy: Never' `
            -replace 'http://private-relay-destination\.private-relay\.svc\.cluster\.local:9000/health', $pr.url
        if ($Image) { $manifest = $manifest -replace 'image: private-relay:\S+', "image: $Image" }
        $manifestPath = Join-Path $evidenceDir "$jobName.yaml"
        Set-Content -Path $manifestPath -Value $manifest -Encoding utf8
        $start = Get-Date
        Invoke-Kubectl apply -f $manifestPath | Out-Null
        $state = 'Timeout'
        while (((Get-Date) - $start).TotalSeconds -lt $JobTimeoutSeconds) {
            $job = (Invoke-Kubectl -n $Namespace get job $jobName -o json) -join "`n" | ConvertFrom-Json
            $conds = @()
            if ($job.status.PSObject.Properties.Name -contains 'conditions') { $conds = @($job.status.conditions) }
            if ($conds | Where-Object { $_.type -eq 'Complete' -and $_.status -eq 'True' }) { $state = 'Complete'; break }
            if ($conds | Where-Object { $_.type -eq 'Failed' -and $_.status -eq 'True' }) { $state = 'Failed'; break }
            Start-Sleep -Milliseconds 500
        }
        $podJson = (Invoke-Kubectl -n $Namespace get pods -l "job-name=$jobName" -o json) -join "`n" | ConvertFrom-Json
        $logs = ''
        if ($podJson.items.Count -gt 0) {
            $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
            $logs = (& kubectl --context $Context -n $Namespace logs $podJson.items[0].metadata.name 2>&1 | ForEach-Object { "$_" }) -join "`n"
            $ErrorActionPreference = $prevEap
        }
        $clean = Protect-Log $logs
        Set-Content -Path (Join-Path $evidenceDir "$jobName.log") -Value $clean -Encoding utf8
        $probeRows += [pscustomobject]@{
            probe = $pr.name; job_state = $state
            policy_denied_in_log = [bool]($clean -match '(?i)policy|denied|not allowed')
            leaked_http_200 = [bool]($clean -match 'HTTP/[0-9.]+ 200')
        }
        Invoke-Kubectl -n $Namespace delete job $jobName --wait=false | Out-Null
    }
}
$denied = @($probeRows).Count

# ---- 5. Wait for scrapes to cover the run (bounded) ---------------------------------------
$completed = @($results | Where-Object { $_.job_state -eq 'Complete' }).Count
$after = $null
$deadline = (Get-Date).AddSeconds(60)
Start-Sleep -Seconds 12   # > 2 x 5s scrape_interval
do {
    $after = Get-MetricSnapshot
    $seen = $after['private_relay_requests_total|exit'] - $before['private_relay_requests_total|exit']
    if ($seen -ge ($completed + $denied)) { break }
    Start-Sleep -Seconds 5
} while ((Get-Date) -lt $deadline)
$targetsAfter = Get-ScrapeTargets
$denialsAfter = Get-DenialSnapshot

# ---- 6. Delta evaluation against actual metric semantics ---------------------------------
$resetRoles = @()
foreach ($role in 'entry', 'middle', 'exit') {
    $k = "private_relay_process_uptime_seconds|$role"
    if ($before.ContainsKey($k) -and $after.ContainsKey($k) -and $after[$k] -lt $before[$k]) { $resetRoles += $role }
}

# Expected per successful request (denial probes add one request/failure/circuit each): exactly one exit request, success, latency observation,
# and one circuit created on each hop. Readiness probes perform Noise link handshakes only and
# do not create circuits or requests, so these deltas are expected to be exact.
$checks = @(
    @{ metric = 'private_relay_requests_total'; role = 'exit'; expected = $completed + $denied },
    @{ metric = 'private_relay_requests_success_total'; role = 'exit'; expected = $completed },
    @{ metric = 'private_relay_requests_failed_total'; role = 'exit'; expected = $denied },
    # Latency is observed for every finished exit request, including policy denials.
    @{ metric = 'private_relay_request_duration_seconds_count'; role = 'exit'; expected = $completed + $denied },
    @{ metric = 'private_relay_circuits_created_total'; role = 'entry'; expected = $completed + $denied },
    @{ metric = 'private_relay_circuits_created_total'; role = 'middle'; expected = $completed + $denied },
    @{ metric = 'private_relay_circuits_created_total'; role = 'exit'; expected = $completed + $denied },
    @{ metric = 'private_relay_ssrf_denials_total'; role = 'exit'; expected = $denied }
)
$deltaRows = @()
foreach ($c in $checks) {
    $k = "$($c.metric)|$($c.role)"
    $b = $before[$k]; $a = $after[$k]
    $status = 'PASS'
    if ($null -eq $b -or $null -eq $a) { $status = 'NO_DATA' }
    elseif ($resetRoles -contains $c.role) { $status = 'INVALID_COUNTER_RESET' }
    elseif (($a - $b) -ne $c.expected) { $status = 'MISMATCH' }
    $deltaRows += [pscustomobject]@{
        metric = $c.metric; role = $c.role; before = $b; after = $a
        delta = if ($null -ne $a -and $null -ne $b) { $a - $b } else { $null }
        expected = $c.expected; status = $status
    }
}
foreach ($reason in 'not_allowlisted', 'address_range', 'malformed') {
    $k = "exit|$reason"
    $b = $denialsBefore[$k]; $a = $denialsAfter[$k]
    $exp = if ($reason -eq 'not_allowlisted') { $denied } else { 0 }
    $status = 'PASS'
    if ($null -eq $b -or $null -eq $a) { $status = 'NO_DATA' }
    elseif ($resetRoles -contains 'exit') { $status = 'INVALID_COUNTER_RESET' }
    elseif (($a - $b) -ne $exp) { $status = 'MISMATCH' }
    $deltaRows += [pscustomobject]@{
        metric = "private_relay_destination_denials_total{reason=$reason}"; role = 'exit'; before = $b; after = $a
        delta = if ($null -ne $a -and $null -ne $b) { $a - $b } else { $null }
        expected = $exp; status = $status
    }
}

# Circuit cleanup: destroyed delta is informational (destroy is asynchronous after close).
$cleanup = foreach ($role in 'entry', 'middle', 'exit') {
    [pscustomobject]@{
        role = $role
        destroyed_delta = $after["private_relay_circuits_destroyed_total|$role"] - $before["private_relay_circuits_destroyed_total|$role"]
        active_after = $after["private_relay_active_circuits|$role"]
    }
}

$restartsAfter = @{}
foreach ($p in ((Invoke-Kubectl -n $Namespace get pods -o json) -join "`n" | ConvertFrom-Json).items) {
    $restartsAfter[$p.metadata.name] = ($p.status.containerStatuses | Measure-Object -Property restartCount -Sum).Sum
}
$relayRestartDelta = foreach ($name in $restartsBefore.Keys) {
    if ($restartsAfter.ContainsKey($name)) {
        [pscustomobject]@{ pod = ($name -replace '-[a-z0-9]{8,10}-[a-z0-9]{5}$', ''); delta = $restartsAfter[$name] - $restartsBefore[$name] }
    }
}

$allOk = (-not $aborted) -and ($completed -eq $Requests) -and
    (@($results | Where-Object { $_.http_status -notmatch '^HTTP/[0-9.]+ 200( |$)' }).Count -eq 0) -and
    (@($deltaRows | Where-Object { $_.status -ne 'PASS' }).Count -eq 0) -and
    (@($probeRows | Where-Object { $_.job_state -ne 'Failed' -or $_.leaked_http_200 }).Count -eq 0)

$summary = [pscustomobject]@{
    run_id              = $runId
    context             = $Context
    requests_planned    = $Requests
    requests_completed  = $completed
    aborted             = $aborted
    requests            = $results
    image               = $Image
    expected_image_id   = $expectedImageId
    relay_images        = $imageRows
    denial_probes       = $probeRows
    scrape_targets_before = $targetsBefore
    scrape_targets_after  = $targetsAfter
    counter_resets      = $resetRoles
    deltas              = $deltaRows
    circuit_cleanup     = $cleanup
    pod_restart_deltas  = $relayRestartDelta
    verdict             = if ($allOk) { 'PASS' } else { 'FAIL' }
}
$summaryPath = Join-Path $evidenceDir 'summary.json'
$summary | ConvertTo-Json -Depth 6 | Set-Content -Path $summaryPath -Encoding utf8

$results | Format-Table -AutoSize | Out-String | Write-Host
$deltaRows | Format-Table -AutoSize | Out-String | Write-Host
$cleanup | Format-Table -AutoSize | Out-String | Write-Host
$probeRows | Format-Table -AutoSize | Out-String | Write-Host
$imageRows | Format-Table -AutoSize | Out-String | Write-Host
Write-Host "Scrape targets after: $(($targetsAfter | ForEach-Object { "$($_.job)=$($_.up)" }) -join ', ')"
Write-Host "Evidence: $evidenceDir"
Write-Host "VERDICT: $($summary.verdict)"
if ($allOk) { exit 0 } else { exit 1 }
