//! Operator dashboard and incident presentation layer.
//!
//! Exposes evidence-linked advisory summaries to human operators while
//! strictly omitting raw application traffic and cryptographic key bytes.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::analysis::IncidentReport;

/// Acknowledgment tracking record for human operator decisions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcknowledgmentRecord {
    pub operator_id: String,
    pub acknowledged_at_epoch_s: u64,
    pub notes: Option<String>,
}

/// In-memory operator incident dashboard.
#[derive(Debug, Default)]
pub struct OperatorDashboard {
    incidents: HashMap<String, IncidentReport>,
    acknowledgments: HashMap<String, AcknowledgmentRecord>,
}

impl OperatorDashboard {
    /// Constructs a clean operator dashboard.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records an advisory incident report into the dashboard.
    pub fn record_incident(&mut self, report: IncidentReport) {
        self.incidents.insert(report.incident_id.clone(), report);
    }

    /// Records operator acknowledgment of a specific incident.
    pub fn acknowledge(
        &mut self,
        incident_id: &str,
        operator_id: impl Into<String>,
        notes: Option<String>,
    ) -> bool {
        if self.incidents.contains_key(incident_id) {
            let now_s = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);

            self.acknowledgments.insert(
                incident_id.to_string(),
                AcknowledgmentRecord {
                    operator_id: operator_id.into(),
                    acknowledged_at_epoch_s: now_s,
                    notes,
                },
            );
            true
        } else {
            false
        }
    }

    /// Returns unacknowledged incident reports requiring operator attention.
    pub fn unacknowledged_incidents(&self) -> Vec<&IncidentReport> {
        self.incidents
            .values()
            .filter(|inc| !self.acknowledgments.contains_key(&inc.incident_id))
            .collect()
    }

    /// Total count of unacknowledged incident alerts.
    pub fn unacknowledged_count(&self) -> usize {
        self.unacknowledged_incidents().len()
    }

    /// Renders a human-readable CLI/dashboard summary.
    pub fn render_summary(&self) -> String {
        let mut out = String::new();
        out.push_str("=====================================================\n");
        out.push_str("  VEXREACH PRIVATE RELAY — OPERATOR INTELLIGENCE\n");
        out.push_str("=====================================================\n");

        if self.incidents.is_empty() {
            out.push_str("All relay components operating normally. No active incidents.\n");
            return out;
        }

        for inc in self.incidents.values() {
            let ack_status = if let Some(ack) = self.acknowledgments.get(&inc.incident_id) {
                format!(
                    "ACKNOWLEDGED by {} at t={}",
                    ack.operator_id, ack.acknowledged_at_epoch_s
                )
            } else {
                "PENDING OPERATOR REVIEW".to_string()
            };

            out.push_str(&format!(
                "\n[{:?}] {} (ID: {})\n",
                inc.severity, inc.title, inc.incident_id
            ));
            out.push_str(&format!("  Status:     {}\n", ack_status));
            out.push_str(&format!("  Rule:       {}\n", inc.rule_name));
            out.push_str(&format!("  Confidence: {:?}\n", inc.confidence));
            out.push_str("  Observed Evidence:\n");
            for ev in &inc.observed_evidence {
                out.push_str(&format!("    - {}\n", ev));
            }
            out.push_str(&format!(
                "  Model Hypothesis (Advisory):\n    {}\n",
                inc.model_hypothesis
            ));
            out.push_str("  Recommended Operator Actions:\n");
            for act in &inc.suggested_operator_action {
                out.push_str(&format!("    * {}\n", act));
            }
        }

        out.push_str("\n-----------------------------------------------------\n");
        out.push_str(&format!(
            "Total Incidents: {} | Pending Ack: {}\n",
            self.incidents.len(),
            self.unacknowledged_count()
        ));
        out
    }
}
