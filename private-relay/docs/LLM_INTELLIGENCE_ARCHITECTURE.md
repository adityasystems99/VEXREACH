# VEXREACH Private Relay — LLM Observability & Security Intelligence Architecture

**Crate:** `crates/intelligence` (`private-relay-intelligence`)  
**Document ID:** `LLM_INTELLIGENCE_ARCHITECTURE`  
**Classification:** `IMPLEMENTED` & `VERIFIED OFFLINE`

---

## 1. Architectural Role & Safety Boundary

The LLM Security Intelligence Service is designed as an **out-of-band operational copilot** that analyzes structured operational telemetry to assist human operators during incidents. 

> [!CAUTION]
> **Fundamental Safety Invariant:** The LLM service is strictly decoupled from the relay data plane. It possesses **zero access** to cryptographic keys, **zero access** to raw user traffic, and **no authority** to autonomously modify network routing, terminate circuits, or mutate cluster infrastructure.

```
+---------------------------------------------------------------------------------+
|                                RELAY DATA PLANE                                 |
|                                                                                 |
|   [Client] ===(Noise_NK)===> [Entry] ===(Noise_IK)===> [Middle] ===(Noise_IK)===> [Exit] ===> [Dest]
|                                 |                        |                     |
|                                 +------------+-----------+                     |
|                                              | (Filtered Telemetry Only)       |
+----------------------------------------------|----------------------------------+
                                               v
+---------------------------------------------------------------------------------+
|                       INTELLIGENCE & OBSERVABILITY PLANE                        |
|                                                                                 |
|   1. Structured Event Generation (Allowlisted Schemas, No Raw Traffic)         |
|                                  |                                              |
|   2. Sensitive Data Redaction Engine (Hex Keys, PEM, Bearer, IPs Stripped)      |
|                                  |                                              |
|   3. Deterministic Incident Correlation (Rule Engine Detects Anomaly Facts)     |
|                                  |                                              |
|   4. Provider Interface (Offline Mock / Configurable External LLM)              |
|                                  |                                              |
|   5. Evidence-Linked Advisory Report (Observed Facts + Labeled Model Hypothesis) |
|                                  |                                              |
|   6. Operator Dashboard (Human Review & Acknowledgment Workflow)                |
+---------------------------------------------------------------------------------+
```

---

## 2. Event Telemetry & Schema Allowlisting

Rather than streaming arbitrary raw logs to an external model, telemetry is captured into strictly typed, allowlisted `StructuredEvent` schemas (`crates/intelligence/src/events.rs`):

| Category | Description | Permitted Data | Prohibited Data |
| :--- | :--- | :--- | :--- |
| `RelayHealth` | Component boot & liveness | Role, uptime, memory RSS, status | Host environment secrets, credentials |
| `CircuitLifecycle` | Establishment & tear-down | Opaque circuit ID, hop index, duration | Client IP, user destination, session keys |
| `RequestFailure` | Routing / forwarding failure | Error code (`ERR_SSRF`, `ERR_TIMEOUT`) | Request URL, payload body, headers |
| `Timeout` | Egress or link timeout | Timeout threshold, role | Destination hostname, client ID |
| `ResourcePressure` | Memory / CPU threshold hit | Cgroup memory usage, RSS MiB | Process memory dumps, RAM contents |
| `AuthFailure` | Handshake or Noise tag error | Error code, role, failure timestamp | Key bytes, cipher state, raw frame |
| `SsrfRejection` | Blocked loopback / private IP | Block reason, target port | Client identity, internal network topology |
| `RekeyEvent` | Coordinated Noise link rekey | Frame count, rekey duration, role | New key bytes, PRK/OKM secrets |
| `PodRestart` | Kubernetes crash / OOM | Container exit code, restart count | Environment variables, container secrets |

---

## 3. Privacy & Redaction Pipeline (`EventSanitizer`)

Before any event or summary text reaches the model provider, it passes through `EventSanitizer` (`crates/intelligence/src/redaction.rs`):

1. **Cryptographic Key Scrubbing:** Detects 64-character (32-byte) hex strings (X25519 public/private keys) and replaces them with `[REDACTED_KEY_HEX]`. Detects 32-character hex blocks and replaces with `[REDACTED_HEX_SECRET]`.
2. **PEM & Certificate Scrubbing:** Blocks containing `BEGIN PRIVATE KEY` or `BEGIN OPENSSH PRIVATE KEY` are replaced with `[REDACTED_KEY_PEM]`.
3. **Token & Secret Scrubbing:** Patterns like `Bearer <token>`, `password=<secret>`, `token=<secret>`, `api_key=<key>` are replaced with safe redacted placeholders.
4. **Network Identifier Redaction:** IPv4 addresses (including IP:port combinations like `10.0.0.1:80`) and IPv6 strings are replaced with `[REDACTED_IP]`.
5. **Prompt Injection Defense:** Neutralizes markdown fences (`'''`), delimiters (` - - `, ` # # `), control characters, and adversarial override phrases (`ignore previous instructions`, `developer mode`, `system override`) by replacing them with `[PROMPT_INJECTION_FILTERED]`.

---

## 4. Model Provider Abstraction (`LlmProvider`)

The platform defines a vendor-neutral asynchronous trait:

```rust
pub trait LlmProvider: Send + Sync {
    fn analyze<'a>(
        &'a self,
        prompt: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ProviderResponse, ProviderError>> + Send + 'a>>;

    fn name(&self) -> &str;
    fn is_mock(&self) -> bool;
}
```

### 4.1 Offline-Safe `MockProvider`
- **Default Operational Mode:** Operates 100% offline without external network or API keys.
- **Deterministic Explanations:** Evaluates sanitized telemetry against heuristic pattern matching to output structured advisory summaries.
- **Failure Simulation:** Capable of simulating provider timeouts, rate limits (HTTP 429), and auth failures for automated resilience testing.

### 4.2 `ConfigurableProvider`
- **External Model Connectivity:** Supports external HTTP inference endpoints (e.g. OpenAI / Gemini / local vLLM sidecar).
- **Graceful Offline Degradation:** If the configured API key environment variable is missing or the external network is unreachable, it logs a warning and automatically degrades to `MockProvider` evaluation. **Relay traffic is never blocked or delayed by provider outages.**

---

## 5. Incident Correlation & Hybrid Analysis (`IncidentAnalyzer`)

Incident detection employs a two-tier hybrid architecture:

1. **Deterministic Rule Engine (Fact Finding):**
   - Evaluates a sliding window of sanitized events against concrete thresholds:
     - `RuleSsrfProbeBurst`: ≥ 2 SSRF rejection events within evaluation window.
     - `RuleTimeoutCluster`: ≥ 2 outbound destination timeout events.
     - `RulePodInstability`: ≥ 1 Pod restart or container crash events.
     - `RuleRekeyStall`: Sustained traffic volume with zero rekey events.
2. **AI Advisory Hypothesis Generation:**
   - The deterministic facts are compiled into a sanitized, bounded prompt.
   - The model generates an advisory hypothesis explaining possible causes and recommending non-destructive operator investigations.
   - If the model times out or errors, the deterministic facts are preserved in the incident report with a fallback explanation.

### 5.1 Incident Report Structure
Every generated incident contains strictly separated sections:
- `incident_id`: Unique tracking ID (`INC-SSRF-<timestamp>`).
- `severity`: `Info`, `Warning`, `Error`, `Critical`.
- `rule_name`: The triggering deterministic rule.
- `observed_evidence`: List of verified telemetry facts (e.g. `Event evt-01: DestinationPolicy blocked connection to [REDACTED_IP]`).
- `model_hypothesis`: Advisory explanation labeled explicitly as AI hypothesis.
- `confidence`: `Certain`, `High`, `Medium`, or `Low`.
- `recommended_investigation`: Specific non-destructive debug commands (e.g. `kubectl describe pod`).
- `suggested_operator_action`: Remediation suggestions for human review.
- `operator_acknowledgment_required`: Boolean flag enforcing human-in-the-loop.

---

## 6. Operator Dashboard & Acknowledgment Workflow

`OperatorDashboard` (`crates/intelligence/src/dashboard.rs`) aggregates active incidents and provides an audit log of human acknowledgments:

- `record_incident(report)`: Ingests new reports.
- `acknowledge(incident_id, operator_id, notes)`: Records human operator acknowledgment.
- `unacknowledged_incidents()`: Surfaces actionable alerts.
- `render_summary()`: Formats human-readable CLI/dashboard views without leaking internal key material or raw application traffic.
