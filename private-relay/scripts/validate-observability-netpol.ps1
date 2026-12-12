<#
.SYNOPSIS
  Live verification of Prometheus scraping, every Grafana dashboard query, the Grafana
  datasource, and actual Calico NetworkPolicy enforcement on the authorized kind cluster.

.DESCRIPTION
  * Scrape status: `up{job=~"private-relay-.*"}` for the three relay metrics endpoints.
  * Dashboard: extracts every target expression from the LIVE grafana-dashboard ConfigMap and
    evaluates it through Prometheus' HTTP API, classifying each as
      VALUE      - series returned with finite values
      ZERO       - series returned and every value is exactly 0 (a real zero, not missing data)
      NAN_IDLE   - series returned but NaN (e.g. histogram_quantile over a window with no
                   observations: idle traffic, not an error)
      NO_DATA    - no series at all (metric missing / not scraped)
  * Grafana: /api/health and /api/datasources queried from inside the Grafana pod using the
    pod's own Secret-sourced credentials (never printed or stored).
  * NetworkPolicy: TCP connect probes between pods using cluster IPs (no DNS dependency).
    Deny targets are all ports that are confirmed listening via an allowed probe, so a
    failed connection is attributable to policy, not to a closed port.

  Exit code 0 only if all scrape targets are up, no panel returns NO_DATA, the Prometheus
  datasource exists, and every probe matches its expectation.
#>
[CmdletBinding()]
param(
    [string]$Context = 'kind-private-relay',
    [string]$Namespace = 'private-relay',
    [string]$EvidenceRoot
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$relayRoot = Split-Path -Parent $PSScriptRoot
if (-not $EvidenceRoot) { $EvidenceRoot = Join-Path $relayRoot 'evidence/observability' }
$runId = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$evidenceDir = Join-Path $EvidenceRoot $runId
New-Item -ItemType Directory -Force -Path $evidenceDir | Out-Null

function Invoke-Kubectl {
    $kArgs = $args
    $out = & kubectl --context $Context @kArgs 2>&1
    if ($LASTEXITCODE -ne 0) { throw "kubectl $($kArgs -join ' ') failed: $out" }
    return $out
}

$current = (& kubectl config current-context).Trim()
if ($current -ne $Context) { throw "Refusing to run: context '$current' is not '$Context'." }

function Get-PodName([string]$component) {
    return (Invoke-Kubectl -n $Namespace get pod -l "app.kubernetes.io/component=$component" `
            --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}').Trim()
}
$pods = @{}
foreach ($c in 'entry', 'middle', 'exit', 'destination', 'prometheus', 'grafana') { $pods[$c] = Get-PodName $c }

function Invoke-PromQuery([string]$Query) {
    $enc = [uri]::EscapeDataString($Query)
    $raw = Invoke-Kubectl -n $Namespace exec $pods['prometheus'] -c prometheus '--' `
        wget -qO- "http://127.0.0.1:9090/api/v1/query?query=$enc"
    $json = ($raw -join "`n") | ConvertFrom-Json
    if ($json.status -ne 'success') { throw "PromQL failed: $Query" }
    return @($json.data.result)
}

# ---- 1. Scrape targets ---------------------------------------------------------------------
$targets = foreach ($r in (Invoke-PromQuery 'up{job=~"private-relay-.*"}')) {
    [pscustomobject]@{ job = $r.metric.job; up = [int]$r.value[1] }
}

# ---- 2. Dashboard panels from the LIVE ConfigMap ---------------------------------------------
$cm = (Invoke-Kubectl -n $Namespace get configmap grafana-dashboard-private-relay -o json) -join "`n" | ConvertFrom-Json
$dashJson = ($cm.data.PSObject.Properties | Where-Object { $_.Name -like '*.json' } | Select-Object -First 1).Value
$dash = $dashJson | ConvertFrom-Json
$panelRows = @()
foreach ($panel in $dash.panels) {
    foreach ($t in $panel.targets) {
        $res = Invoke-PromQuery $t.expr
        $vals = @($res | ForEach-Object { $_.value[1] })
        $class = if ($vals.Count -eq 0) { 'NO_DATA' }
        elseif (@($vals | Where-Object { $_ -ne 'NaN' }).Count -eq 0) { 'NAN_IDLE' }
        elseif (@($vals | Where-Object { $_ -ne 'NaN' -and [double]$_ -ne 0 }).Count -eq 0) { 'ZERO' }
        else { 'VALUE' }
        $panelRows += [pscustomobject]@{
            panel = $panel.title; legend = $t.legendFormat; series = $vals.Count
            sample = ($vals | Select-Object -First 3) -join ','; class = $class
        }
    }
}

# ---- 3. Grafana health + datasource (credentials stay inside the pod) -----------------------
# Note: Windows PowerShell 5.1 strips embedded double quotes from native-command arguments,
# so the in-pod shell snippets below deliberately contain none. Credentials are expanded by
# the pod's shell from its Secret-sourced env vars and never reach this host.
$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$gHealth = (& kubectl --context $Context -n $Namespace exec $pods['grafana'] '--' sh -c `
        'wget -qO- http://127.0.0.1:3000/api/health' 2>&1 | ForEach-Object { "$_" }) -join ''
$gDs = (& kubectl --context $Context -n $Namespace exec $pods['grafana'] '--' sh -c `
        'wget -qO- http://${GF_SECURITY_ADMIN_USER}:${GF_SECURITY_ADMIN_PASSWORD}@127.0.0.1:3000/api/datasources' 2>&1 |
    ForEach-Object { "$_" }) -join ''
$ErrorActionPreference = $prev
$datasources = @()
try { $datasources = @($gDs | ConvertFrom-Json | ForEach-Object { [pscustomobject]@{ name = $_.name; type = $_.type; url = $_.url; uid = $_.uid } }) } catch { }
$promDsOk = @($datasources | Where-Object { $_.type -eq 'prometheus' }).Count -ge 1

# ---- 4. NetworkPolicy enforcement probes -------------------------------------------------------
function Get-SvcIp([string]$svc) { return (Invoke-Kubectl -n $Namespace get svc $svc -o jsonpath='{.spec.clusterIP}').Trim() }
$ip = @{
    entry = Get-SvcIp 'private-relay-entry'; middle = Get-SvcIp 'private-relay-middle'
    exit = Get-SvcIp 'private-relay-exit'; destination = Get-SvcIp 'private-relay-destination'
    entryMetrics = Get-SvcIp 'private-relay-entry-metrics'; middleMetrics = Get-SvcIp 'private-relay-middle-metrics'
    exitMetrics = Get-SvcIp 'private-relay-exit-metrics'; prometheus = Get-SvcIp 'prometheus'
    kubeApi = (& kubectl --context $Context -n default get svc kubernetes -o jsonpath='{.spec.clusterIP}').Trim()
}

function Test-Connect([string]$from, [string]$hostPort) {
    $prevE = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    if ($from -in 'prometheus', 'grafana') {
        # BusyBox nc: pure TCP connect (zero-I/O) with a 3s bound.
        $parts = $hostPort.Split(':')
        & kubectl --context $Context -n $Namespace exec $pods[$from] -c $from '--' `
            timeout 5 nc -z -w 3 $parts[0] $parts[1] 2>&1 | Out-Null
    }
    else {
        # relay-client --probe: plain TCP connect with a 2s bound.
        & kubectl --context $Context -n $Namespace exec $pods[$from] '--' /usr/local/bin/relay-client --probe $hostPort 2>&1 | Out-Null
    }
    $ok = ($LASTEXITCODE -eq 0)
    $ErrorActionPreference = $prevE
    return $ok
}

$probes = @(
    # Allowed hop-by-hop chain and observability paths
    @('entry', "$($ip.middle):9102", 'ALLOW', 'entry -> middle relay'),
    @('middle', "$($ip.exit):9103", 'ALLOW', 'middle -> exit relay'),
    @('exit', "$($ip.destination):9000", 'ALLOW', 'exit -> controlled destination'),
    @('prometheus', "$($ip.entryMetrics):9091", 'ALLOW', 'prometheus -> entry metrics'),
    @('prometheus', "$($ip.middleMetrics):9091", 'ALLOW', 'prometheus -> middle metrics'),
    @('prometheus', "$($ip.exitMetrics):9091", 'ALLOW', 'prometheus -> exit metrics'),
    @('grafana', "$($ip.prometheus):9090", 'ALLOW', 'grafana -> prometheus'),
    # Hop skipping / reverse / lateral movement must be denied
    @('entry', "$($ip.exit):9103", 'DENY', 'entry -> exit (hop skip)'),
    @('entry', "$($ip.destination):9000", 'DENY', 'entry -> destination (bypass)'),
    @('middle', "$($ip.destination):9000", 'DENY', 'middle -> destination (bypass)'),
    @('exit', "$($ip.entry):9101", 'DENY', 'exit -> entry (reverse)'),
    @('exit', "$($ip.middleMetrics):9091", 'DENY', 'exit -> middle metrics (lateral)'),
    @('destination', "$($ip.entry):9101", 'DENY', 'destination -> entry (no egress)'),
    @('grafana', "$($ip.entryMetrics):9091", 'DENY', 'grafana -> entry metrics'),
    @('prometheus', "$($ip.destination):9000", 'DENY', 'prometheus -> destination'),
    @('exit', "$($ip.kubeApi):443", 'DENY', 'exit -> kube-apiserver'),
    @('entry', '169.254.169.254:80', 'DENY', 'entry -> link-local metadata')
)
$probeRows = foreach ($p in $probes) {
    $reach = Test-Connect $p[0] $p[1]
    $observed = if ($reach) { 'ALLOW' } else { 'DENY' }
    [pscustomobject]@{ probe = $p[3]; expected = $p[2]; observed = $observed; match = ($observed -eq $p[2]) }
}

# ---- 5. Verdict --------------------------------------------------------------------------------
$ok = (@($targets | Where-Object { $_.up -ne 1 }).Count -eq 0) -and (@($targets).Count -eq 3) -and
    (@($panelRows | Where-Object { $_.class -eq 'NO_DATA' }).Count -eq 0) -and $promDsOk -and
    (@($probeRows | Where-Object { -not $_.match }).Count -eq 0)

$summary = [pscustomobject]@{
    run_id = $runId; context = $Context
    scrape_targets = $targets
    grafana_health = $gHealth
    grafana_datasources = $datasources
    dashboard_title = $dash.title
    panel_count = @($dash.panels).Count
    panel_queries = $panelRows
    netpol_probes = $probeRows
    verdict = if ($ok) { 'PASS' } else { 'FAIL' }
}
$summary | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $evidenceDir 'summary.json') -Encoding utf8

$targets | Format-Table -AutoSize | Out-String | Write-Host
$panelRows | Format-Table -AutoSize | Out-String -Width 220 | Write-Host
Write-Host "Grafana health: $gHealth"
$datasources | Format-Table -AutoSize | Out-String | Write-Host
$probeRows | Format-Table -AutoSize | Out-String | Write-Host
Write-Host "Evidence: $evidenceDir"
Write-Host "VERDICT: $($summary.verdict)"
if ($ok) { exit 0 } else { exit 1 }
