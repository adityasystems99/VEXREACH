//! Incident correlation and root-cause intelligence engine.
//!
//! Pairs deterministic threshold rules with LLM explanations to generate
//! evidence-backed, advisory-only operator incident reports.

use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::events::{EventCategory, Severity, StructuredEvent};
use crate::provider::{LlmProvider, MockProvider};
use crate::redaction::EventSanitizer;

/// Confidence level of model interpretation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfidenceLevel {
    Certain,
    High,
    Medium,
    Low,
}

/// Consolidated incident report linking deterministic evidence with AI explanations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentReport {
    /// Unique incident report ID.
    pub incident_id: String,
    /// Short human-readable title.
    pub title: String,
    /// Severity classification.
    pub severity: Severity,
    /// Name of the deterministic rule that triggered detection.
    pub rule_name: String,
    /// Verified deterministic telemetry facts.
    pub observed_evidence: Vec<String>,
    /// Model-generated hypothesis (labeled advisory interpretation).
    pub model_hypothesis: String,
    /// Model confidence level.
    pub confidence: ConfidenceLevel,
    /// Recommended investigative steps.
    pub recommended_investigation: Vec<String>,
    /// Suggested non-destructive operator remediation.
    pub suggested_operator_action: Vec<String>,
    /// Whether explicit human operator acknowledgment is required.
    pub operator_acknowledgment_required: bool,
    /// Report creation epoch timestamp in seconds.
    pub generated_at_epoch_s: u64,
}

/// Incident analysis engine combining rule detection and LLM advisory explanations.
pub struct IncidentAnalyzer {
    sanitizer: EventSanitizer,
    provider: Arc<dyn LlmProvider>,
}

impl IncidentAnalyzer {
    /// Constructs an analyzer with a given provider and default sanitizer.
    pub fn new(provider: Arc<dyn LlmProvider>) -> Self {
        Self {
            sanitizer: EventSanitizer::new(),
            provider,
        }
    }

    /// Constructs an offline analyzer with the default mock provider.
    pub fn with_mock_provider() -> Self {
        Self::new(Arc::new(MockProvider::new()))
    }

    /// Evaluates a window of operational events, sanitizes them, and produces advisory incident reports.
    pub async fn evaluate_window(&self, raw_events: &[StructuredEvent]) -> Vec<IncidentReport> {
        // Step 1: Pre-process and sanitize all raw events before evaluation
        let sanitized_events: Vec<StructuredEvent> = raw_events
            .iter()
            .map(|e| self.sanitizer.sanitize_event(e))
            .collect();

        let mut reports = Vec::new();
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        // Rule 1: SSRF Probe Detection
        let ssrf_events: Vec<&StructuredEvent> = sanitized_events
            .iter()
            .filter(|e| e.category == EventCategory::SsrfRejection)
            .collect();

        if ssrf_events.len() >= 2 {
            let evidence: Vec<String> = ssrf_events
                .iter()
                .map(|e| {
                    format!(
                        "Event {} at t={}: {}",
                        e.event_id, e.timestamp_epoch_s, e.details
                    )
                })
                .collect();

            let prompt = format!(
                "Analyze SSRF security events in Private Relay. Events observed:\n{}",
                evidence.join("\n")
            );

            let model_hypothesis = match self.provider.analyze(&prompt).await {
                Ok(resp) => resp.content,
                Err(err) => format!("[Provider Fallback - {}] Destination policy successfully denied restricted egress.", err),
            };

            reports.push(IncidentReport {
                incident_id: format!("INC-SSRF-{}", now_s),
                title: "Repeated SSRF Probing Detected at Exit Node".to_string(),
                severity: Severity::Warning,
                rule_name: "RuleSsrfProbeBurst".to_string(),
                observed_evidence: evidence,
                model_hypothesis,
                confidence: ConfidenceLevel::High,
                recommended_investigation: vec![
                    "Verify client destination target configuration.".to_string(),
                    "Confirm Exit relay destination allowlist enforcement.".to_string(),
                ],
                suggested_operator_action: vec![
                    "Review client credentials if authentication is configured.".to_string(),
                    "Monitor Exit node SSRF drop counters in Prometheus dashboard.".to_string(),
                ],
                operator_acknowledgment_required: true,
                generated_at_epoch_s: now_s,
            });
        }

        // Rule 2: Egress Timeout Burst
        let timeout_events: Vec<&StructuredEvent> = sanitized_events
            .iter()
            .filter(|e| e.category == EventCategory::Timeout)
            .collect();

        if timeout_events.len() >= 2 {
            let evidence: Vec<String> = timeout_events
                .iter()
                .map(|e| format!("Event {} on {:?}: {}", e.event_id, e.source, e.details))
                .collect();

            let prompt = format!(
                "Analyze network timeout cluster. Events observed:\n{}",
                evidence.join("\n")
            );

            let model_hypothesis = match self.provider.analyze(&prompt).await {
                Ok(resp) => resp.content,
                Err(err) => format!(
                    "[Provider Fallback - {}] Outbound egress latency elevated.",
                    err
                ),
            };

            reports.push(IncidentReport {
                incident_id: format!("INC-TIMEOUT-{}", now_s),
                title: "Cluster of Outbound Request Timeouts".to_string(),
                severity: Severity::Warning,
                rule_name: "RuleTimeoutCluster".to_string(),
                observed_evidence: evidence,
                model_hypothesis,
                confidence: ConfidenceLevel::Medium,
                recommended_investigation: vec![
                    "Check target destination health and response latency.".to_string(),
                    "Inspect egress network connectivity from Exit relay Pod.".to_string(),
                ],
                suggested_operator_action: vec![
                    "Verify destination service endpoints.".to_string(),
                    "Check network egress policy and upstream NAT gateway.".to_string(),
                ],
                operator_acknowledgment_required: false,
                generated_at_epoch_s: now_s,
            });
        }

        // Rule 3: Pod Instability / Crash
        let restart_events: Vec<&StructuredEvent> = sanitized_events
            .iter()
            .filter(|e| {
                e.category == EventCategory::PodRestart
                    || e.category == EventCategory::DeploymentFailure
            })
            .collect();

        if !restart_events.is_empty() {
            let evidence: Vec<String> = restart_events
                .iter()
                .map(|e| {
                    format!(
                        "Event {} (severity {:?}): {}",
                        e.event_id, e.severity, e.details
                    )
                })
                .collect();

            let prompt = format!(
                "Analyze Kubernetes Pod failure events. Events observed:\n{}",
                evidence.join("\n")
            );

            let model_hypothesis = match self.provider.analyze(&prompt).await {
                Ok(resp) => resp.content,
                Err(err) => format!(
                    "[Provider Fallback - {}] Pod restart or rescheduling event detected.",
                    err
                ),
            };

            reports.push(IncidentReport {
                incident_id: format!("INC-POD-{}", now_s),
                title: "Kubernetes Relay Pod Instability or Restart".to_string(),
                severity: Severity::Critical,
                rule_name: "RulePodInstability".to_string(),
                observed_evidence: evidence,
                model_hypothesis,
                confidence: ConfidenceLevel::High,
                recommended_investigation: vec![
                    "Run 'kubectl describe pod' and inspect termination reason / exit code."
                        .to_string(),
                    "Inspect cgroup memory utilization against pod memory limits.".to_string(),
                ],
                suggested_operator_action: vec![
                    "If OOMKilled, tune memory limit requests in deployment manifest.".to_string(),
                    "Verify node scheduling constraints and node memory pressure.".to_string(),
                ],
                operator_acknowledgment_required: true,
                generated_at_epoch_s: now_s,
            });
        }

        reports
    }
}
