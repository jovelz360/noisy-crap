use serde::{Deserialize, Serialize};

/// Security posture levels managed by the daemon's Context-Aware State Machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityLevel {
    Level0Dormant = 0,
    Level1PublicShield = 1,
    Level2PhantomMode = 2,
}

/// Controls whether the daemon transitions automatically or holds a user-locked level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "level", rename_all = "snake_case")]
pub enum SecurityMode {
    AutoContext,
    ManualOverride(SecurityLevel),
}

/// Audit reason describing why the Policy Engine entered the current security level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TransitionReason {
    ManualLock,
    ManualHotkey,
    TrustedNetwork { ssid: String },
    UntrustedNetwork { ssid: Option<String> },
    SensitiveAppFocused {
        process_name: String,
        window_title: String,
    },
    SensitiveAppUnfocused,
    StartupDefault,
}

/// Rule matching foreground windows that automatically escalate Auto-Context mode to Level 2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensitiveAppRule {
    pub id: String,
    /// Case-insensitive executable name match (e.g., "keepassxc.exe", "1password").
    pub process_name: Option<String>,
    /// Optional case-insensitive substring match against window title (e.g., "Banking").
    pub title_contains: Option<String>,
    pub enabled: bool,
}

/// Screen coordinates of a window or display region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

/// Snapshot of the currently focused foreground window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveWindowInfo {
    pub pid: u32,
    pub process_name: String,
    pub executable_path: Option<String>,
    pub window_title: String,
    pub native_handle: u64,
    pub rect: WindowRect,
}

/// Target surface for the Soft TEMPEST GPU shader overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OverlayTarget {
    FullDisplay,
    Window {
        native_handle: u64,
        rect: WindowRect,
    },
}
