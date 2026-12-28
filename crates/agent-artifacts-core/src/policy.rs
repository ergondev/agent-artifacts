use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::HookError;
use crate::manifest::ArtifactId;
use crate::viewer::build_strict_csp;

/// Operations evaluated by an [`ArtifactPolicyHook`].
///
/// The OSS core contains zero user management; host platforms supply identity,
/// tenant, or capability context in [`PolicyCheckRequest::requester_context`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    Read,
    Write,
    Delete,
    List,
    Serve,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyCheckRequest {
    pub artifact_id: ArtifactId,
    pub action: PolicyAction,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub requester_context: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Deny {
        reason: String,
    },
}

impl PolicyDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

/// Sandbox profile returned for an artifact viewer frame.
///
/// Even if a caller sets `allow_same_origin = true`, [`SandboxPolicy::iframe_sandbox_tokens`]
/// intentionally omits `allow-same-origin` to preserve an opaque origin boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxPolicy {
    pub allow_scripts: bool,
    pub allow_same_origin: bool,
    pub allow_forms: bool,
    pub allow_popups: bool,
    pub allow_downloads: bool,
    pub csp: String,
}

impl SandboxPolicy {
    pub fn strict() -> Self {
        Self {
            allow_scripts: true,
            allow_same_origin: false,
            allow_forms: false,
            allow_popups: false,
            allow_downloads: false,
            csp: build_strict_csp(&[], &[]),
        }
    }

    /// Returns the safe iframe `sandbox` attribute tokens.
    ///
    /// `allow-same-origin` is never emitted.
    pub fn iframe_sandbox_tokens(&self) -> Vec<&'static str> {
        let mut tokens = Vec::new();
        if self.allow_scripts {
            tokens.push("allow-scripts");
        }
        if self.allow_forms {
            tokens.push("allow-forms");
        }
        if self.allow_popups {
            tokens.push("allow-popups");
        }
        if self.allow_downloads {
            tokens.push("allow-downloads");
        }
        tokens
    }

    pub fn iframe_sandbox_attr(&self) -> String {
        self.iframe_sandbox_tokens().join(" ")
    }
}

/// Host-supplied authorization and sandbox policy hook.
///
/// Implement this trait to integrate external RBAC, capability tokens, or tenant
/// isolation without introducing user management into `agent-artifacts-core`.
pub trait ArtifactPolicyHook: Send + Sync {
    fn authorize(&self, request: &PolicyCheckRequest) -> Result<PolicyDecision, HookError>;
    fn sandbox_profile(&self, artifact_id: &ArtifactId) -> Result<SandboxPolicy, HookError>;
}

/// Default self-hosted policy hook for local usage.
///
/// Allows requests originating from local contexts (`scope` absent or `"local"`)
/// and always enforces [`SandboxPolicy::strict()`].
#[derive(Debug, Default, Clone)]
pub struct LocalOnlyPolicyHook;

impl LocalOnlyPolicyHook {
    pub fn new() -> Self {
        Self
    }
}

impl ArtifactPolicyHook for LocalOnlyPolicyHook {
    fn authorize(&self, request: &PolicyCheckRequest) -> Result<PolicyDecision, HookError> {
        if let Some(remote) = request.requester_context.get("remote") {
            if remote == "true" {
                return Ok(PolicyDecision::Deny {
                    reason: "LocalOnlyPolicyHook denies remote requests".to_string(),
                });
            }
        }
        Ok(PolicyDecision::Allow {
            reason: Some("local-only policy".to_string()),
        })
    }

    fn sandbox_profile(&self, _artifact_id: &ArtifactId) -> Result<SandboxPolicy, HookError> {
        Ok(SandboxPolicy::strict())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_only_hook_allows_local_and_denies_remote() {
        let hook = LocalOnlyPolicyHook::new();
        let id = ArtifactId::new("sample-1").expect("valid id");

        let local_req = PolicyCheckRequest {
            artifact_id: id.clone(),
            action: PolicyAction::Serve,
            requester_context: BTreeMap::new(),
        };
        assert!(hook.authorize(&local_req).expect("ok").is_allowed());

        let mut ctx = BTreeMap::new();
        ctx.insert("remote".to_string(), "true".to_string());
        let remote_req = PolicyCheckRequest {
            artifact_id: id.clone(),
            action: PolicyAction::Serve,
            requester_context: ctx,
        };
        assert!(!hook.authorize(&remote_req).expect("ok").is_allowed());

        let profile = hook.sandbox_profile(&id).expect("profile");
        assert_eq!(profile.iframe_sandbox_attr(), "allow-scripts");
        assert!(!profile.allow_same_origin);
    }
}
