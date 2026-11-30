//! Structured event definitions for Private Relay observability and LLM incident analysis.
//!
//! All events conform to strict allowlisted schemas to prevent untrusted log injection
//! and ensure zero sensitive user traffic or private keys enter the analytics pipeline.

use serde::{Deserialize, Serialize};

/// Approved operational event categories for the Private Relay platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventCategory {
    /// General relay component health indicator.
    RelayHealth,
    /// Circuit establishment, extension, and teardown lifecycle.
    CircuitLifecycle,
    /// In-flight request routing or forwarding failure.
    RequestFailure,
    /// Destination or link-level timeout event.
    Timeout,
    /// Memory or CPU pressure warning.
    ResourcePressure,
    /// Cryptographic handshake or Noise authentication failure.
    AuthFailure,
    /// Destination policy SSRF denial event.
    SsrfRejection,
    /// Coordinated Noise link rekeying epoch.
    RekeyEvent,
    /// Kubernetes deployment or rescheduling issue.
    DeploymentFailure,
    /// Kubernetes Pod restart or liveness failure.
    PodRestart,
}

/// Event severity classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Warning,
    Error,
    Critical,
}

/// Relay topology role generating the event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RelayRole {
    Entry,
    Middle,
    Exit,
    System,
    Kubernetes,
}

/// Structured operational event for telemetry and incident evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredEvent {
    /// Unique identifier for the event.
    pub event_id: String,
    /// Unix timestamp in seconds.
    pub timestamp_epoch_s: u64,
    /// Event category.
    pub category: EventCategory,
    /// Severity level.
    pub severity: Severity,
    /// Source role in the 3-hop topology.
    pub source: RelayRole,
    /// Locally-scoped circuit identifier (never client IP or destination).
    pub circuit_id: Option<u32>,
    /// Optional standardized error code (e.g. "ERR_SSRF_DENIED", "ERR_NOISE_REKEY_TIMEOUT").
    pub error_code: Option<String>,
    /// Descriptive event details (guaranteed to be sanitized before LLM transmission).
    pub details: String,
    /// Flag indicating whether this event has completed privacy redaction.
    pub sanitized: bool,
}

impl StructuredEvent {
    /// Constructs a new unsanitized operational event.
    pub fn new(
        event_id: impl Into<String>,
        timestamp_epoch_s: u64,
        category: EventCategory,
        severity: Severity,
        source: RelayRole,
        details: impl Into<String>,
    ) -> Self {
        Self {
            event_id: event_id.into(),
            timestamp_epoch_s,
            category,
            severity,
            source,
            circuit_id: None,
            error_code: None,
            details: details.into(),
            sanitized: false,
        }
    }

    /// Associates an opaque locally-scoped circuit ID with the event.
    pub fn with_circuit(mut self, circuit_id: u32) -> Self {
        self.circuit_id = Some(circuit_id);
        self
    }

    /// Associates a standardized error code with the event.
    pub fn with_error(mut self, error_code: impl Into<String>) -> Self {
        self.error_code = Some(error_code.into());
        self
    }
}
