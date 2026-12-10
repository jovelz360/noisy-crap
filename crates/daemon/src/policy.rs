use noisy_crap_ipc::{AppConfig, SecurityLevel, SecurityMode, TransitionReason};

/// Context-Aware State Machine (Level 0 Dormant / Level 1 Public Shield / Level 2 Phantom Mode).
/// Full event-driven transition logic will be wired in Stage 1.2.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct PolicyEngineState {
    pub active_level: SecurityLevel,
    pub mode: SecurityMode,
    pub last_reason: TransitionReason,
}

impl PolicyEngineState {
    pub fn from_config(config: &AppConfig) -> Self {
        let active_level = match config.security_mode {
            SecurityMode::ManualOverride(level) => level,
            SecurityMode::AutoContext => SecurityLevel::Level0Dormant,
        };
        Self {
            active_level,
            mode: config.security_mode,
            last_reason: TransitionReason::StartupDefault,
        }
    }
}
