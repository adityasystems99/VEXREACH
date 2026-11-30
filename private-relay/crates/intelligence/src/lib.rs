//! Private Relay Operational Intelligence & Observability Assistant.
//!
//! Provides structured event telemetry, privacy-preserving redaction,
//! model provider abstraction (with offline mock support), and evidence-linked
//! incident analysis.
//!
//! # Architecture & Security Principles
//! - **Non-invasive**: The intelligence service sits strictly in the observability plane.
//! - **No Secret Access**: Private keys, Noise session tokens, and plaintext traffic
//!   never enter the intelligence pipeline.
//! - **Advisory Only**: Model findings are non-authoritative hypotheses requiring
//!   human operator acknowledgment before any operational intervention.

pub mod analysis;
pub mod dashboard;
pub mod events;
pub mod provider;
pub mod redaction;

pub use analysis::{ConfidenceLevel, IncidentAnalyzer, IncidentReport};
pub use dashboard::OperatorDashboard;
pub use events::{EventCategory, RelayRole, Severity, StructuredEvent};
pub use provider::{LlmProvider, MockProvider, ProviderError, ProviderResponse};
pub use redaction::EventSanitizer;
