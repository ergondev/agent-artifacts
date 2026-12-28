use std::collections::BTreeMap;
use std::net::IpAddr;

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
    Publish,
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
/// **Default-deny:** requires an explicit `peer_ip` entry in `requester_context`
/// that parses as a loopback [`IpAddr`] (`127.0.0.0/8` or `::1`), and denies any
/// request with `remote = "true"` or a non-`"local"` `scope`.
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
            if remote.eq_ignore_ascii_case("true") {
                return Ok(PolicyDecision::Deny {
                    reason: "LocalOnlyPolicyHook denies remote requests".to_string(),
                });
            }
        }
        if let Some(scope) = request.requester_context.get("scope") {
            if !scope.eq_ignore_ascii_case("local") {
                return Ok(PolicyDecision::Deny {
                    reason: format!("LocalOnlyPolicyHook denies scope '{scope}'"),
                });
            }
        }
        let Some(raw_ip) = request.requester_context.get("peer_ip") else {
            return Ok(PolicyDecision::Deny {
                reason: "LocalOnlyPolicyHook requires verified loopback peer_ip".to_string(),
            });
        };
        let Ok(ip) = raw_ip.parse::<IpAddr>() else {
            return Ok(PolicyDecision::Deny {
                reason: "LocalOnlyPolicyHook rejected unparseable peer_ip".to_string(),
            });
        };
        if !ip.is_loopback() {
            return Ok(PolicyDecision::Deny {
                reason: format!("LocalOnlyPolicyHook denies non-loopback peer_ip '{ip}'"),
            });
        }
        Ok(PolicyDecision::Allow {
            reason: Some("verified loopback peer".to_string()),
        })
    }

    fn sandbox_profile(&self, _artifact_id: &ArtifactId) -> Result<SandboxPolicy, HookError> {
        Ok(SandboxPolicy::strict())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req_with_ctx(ctx: Vec<(&str, &str)>, action: PolicyAction) -> PolicyCheckRequest {
        PolicyCheckRequest {
            artifact_id: ArtifactId::new("sample-1").expect("valid id"),
            action,
            requester_context: ctx
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn local_only_hook_default_denies_missing_or_remote_peer() {
        let hook = LocalOnlyPolicyHook::new();
        for action in [
            PolicyAction::Read,
            PolicyAction::List,
            PolicyAction::Publish,
            PolicyAction::Delete,
            PolicyAction::Serve,
        ] {
            assert!(!hook
                .authorize(&req_with_ctx(vec![], action))
                .expect("ok")
                .is_allowed());
            assert!(!hook
                .authorize(&req_with_ctx(vec![("peer_ip", "203.0.113.10")], action))
                .expect("ok")
                .is_allowed());
            assert!(!hook
                .authorize(&req_with_ctx(vec![("peer_ip", "not-an-ip")], action))
                .expect("ok")
                .is_allowed());
            assert!(!hook
                .authorize(&req_with_ctx(
                    vec![("peer_ip", "127.0.0.1"), ("remote", "true")],
                    action
                ))
                .expect("ok")
                .is_allowed());
            assert!(!hook
                .authorize(&req_with_ctx(
                    vec![("peer_ip", "127.0.0.1"), ("scope", "public")],
                    action
                ))
                .expect("ok")
                .is_allowed());
        }
    }

    #[test]
    fn local_only_hook_allows_verified_loopback_peer() {
        let hook = LocalOnlyPolicyHook::new();
        let id = ArtifactId::new("sample-1").expect("valid id");

        assert!(hook
            .authorize(&req_with_ctx(
                vec![("peer_ip", "127.0.0.1")],
                PolicyAction::Serve
            ))
            .expect("ok")
            .is_allowed());
        assert!(hook
            .authorize(&req_with_ctx(
                vec![("peer_ip", "::1"), ("scope", "local")],
                PolicyAction::List
            ))
            .expect("ok")
            .is_allowed());

        let profile = hook.sandbox_profile(&id).expect("profile");
        assert_eq!(profile.iframe_sandbox_attr(), "allow-scripts");
        assert!(!profile.allow_same_origin);
        assert!(profile.csp.contains("sandbox allow-scripts"));
    }
}
