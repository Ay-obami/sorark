//! Stellar SEP-0050 NFT Interface Conformance Checker (`ARK-SEP-050`).
//!
//! Verifies that a [`ContractModule`] (loaded from either Rust `.rs` source or a compiled
//! `.wasm` binary's `contractspecv0` section) implements the standard Stellar SEP-50 NFT
//! interface with exact parameter types and return types.

use super::{ContractModule, TypeRef};
use crate::config::SorarkConfig;
use crate::diagnostic::{Confidence, Diagnostic, RuleCategory, Severity, SourceSpan};

/// Specification of a required SEP-50 NFT interface function.
struct Sep050Entrypoint {
    name: &'static str,
    params: &'static [(&'static str, TypeRef)],
    return_type: TypeRef,
}

/// Returns the 11 standard Stellar SEP-50 NFT interface methods (`NftInterface`).
fn required_sep050_entrypoints() -> Vec<Sep050Entrypoint> {
    vec![
        Sep050Entrypoint {
            name: "name",
            params: &[],
            return_type: TypeRef::String,
        },
        Sep050Entrypoint {
            name: "symbol",
            params: &[],
            return_type: TypeRef::String,
        },
        Sep050Entrypoint {
            name: "total_supply",
            params: &[],
            return_type: TypeRef::U64,
        },
        Sep050Entrypoint {
            name: "token_uri",
            params: &[("token_id", TypeRef::U64)],
            return_type: TypeRef::String,
        },
        Sep050Entrypoint {
            name: "balance_of",
            params: &[("owner", TypeRef::Address)],
            return_type: TypeRef::U64,
        },
        Sep050Entrypoint {
            name: "owner_of",
            params: &[("token_id", TypeRef::U64)],
            return_type: TypeRef::Address,
        },
        Sep050Entrypoint {
            name: "approve",
            params: &[("spender", TypeRef::Address), ("token_id", TypeRef::U64)],
            return_type: TypeRef::Void,
        },
        Sep050Entrypoint {
            name: "get_approved",
            params: &[("token_id", TypeRef::U64)],
            return_type: TypeRef::Option(Box::new(TypeRef::Address)),
        },
        Sep050Entrypoint {
            name: "set_approval_for_all",
            params: &[
                ("operator", TypeRef::Address),
                ("approved", TypeRef::Bool),
            ],
            return_type: TypeRef::Void,
        },
        Sep050Entrypoint {
            name: "is_approved_for_all",
            params: &[
                ("owner", TypeRef::Address),
                ("operator", TypeRef::Address),
            ],
            return_type: TypeRef::Bool,
        },
        Sep050Entrypoint {
            name: "transfer_from",
            params: &[
                ("from", TypeRef::Address),
                ("to", TypeRef::Address),
                ("token_id", TypeRef::U64),
            ],
            return_type: TypeRef::Void,
        },
    ]
}

/// Checks a [`ContractModule`] against the Stellar SEP-50 NFT interface specification (`ARK-SEP-050`).
#[must_use]
pub fn check_sep050_conformance(module: &ContractModule, config: &SorarkConfig) -> Vec<Diagnostic> {
    if !config.is_rule_enabled("ARK-SEP-050") {
        return Vec::new();
    }

    let mut out = Vec::new();
    let origin_path = module.origin.path();

    for expected in required_sep050_entrypoints() {
        let expected_sig = format_sep050_signature(&expected);
        let Some(actual) = module.find_function(expected.name) else {
            out.push(
                Diagnostic::builder(
                    "ARK-SEP-050",
                    "Missing or Non-Conformant SEP-50 NFT Interface Entrypoint",
                    RuleCategory::AbiCompatibility,
                    Severity::Error,
                )
                .confidence(Confidence::High)
                .message(format!(
                    "Contract `{}` is missing required Stellar SEP-50 NFT entrypoint `{expected_sig}`.",
                    module.name
                ))
                .help(format!(
                    "Implement `pub fn {expected_sig}` in `#[contractimpl]`."
                ))
                .span(SourceSpan::new(origin_path, 1, 1))
                .contract_item(expected.name)
                .build(),
            );
            continue;
        };

        let expected_param_types: Vec<&TypeRef> =
            expected.params.iter().map(|(_, t)| t).collect();
        let actual_param_types = actual.param_types();

        if actual_param_types != expected_param_types || actual.return_type != expected.return_type
        {
            let actual_sig = format!(
                "{}(env: Env{}{}) -> {}",
                actual.name,
                if actual.params.is_empty() { "" } else { ", " },
                actual.params_signature(),
                actual.return_type
            );
            out.push(
                Diagnostic::builder(
                    "ARK-SEP-050",
                    "Missing or Non-Conformant SEP-50 NFT Interface Entrypoint",
                    RuleCategory::AbiCompatibility,
                    Severity::Error,
                )
                .confidence(Confidence::High)
                .message(format!(
                    "Entrypoint `{}` has signature `{actual_sig}`, which does not match the SEP-50 specification `{expected_sig}`.",
                    actual.name
                ))
                .help(format!(
                    "Update `{}` to match the exact SEP-50 signature: `pub fn {expected_sig}`.",
                    actual.name
                ))
                .maybe_span(SourceSpan::from_optional_file(
                    actual.file.as_deref(),
                    actual.line,
                ))
                .contract_item(actual.name.clone())
                .build(),
            );
        }
    }

    config.apply_severity_overrides(&mut out);
    out
}

/// Formats an expected [`Sep050Entrypoint`] as an idiomatic Soroban Rust method signature.
fn format_sep050_signature(ep: &Sep050Entrypoint) -> String {
    let params_str = ep
        .params
        .iter()
        .map(|(name, ty)| format!("{name}: {ty}"))
        .collect::<Vec<_>>()
        .join(", ");
    let env_sep = if params_str.is_empty() { "" } else { ", " };
    if ep.return_type == TypeRef::Void {
        format!("{}(env: Env{env_sep}{params_str})", ep.name)
    } else {
        format!(
            "{}(env: Env{env_sep}{params_str}) -> {}",
            ep.name, ep.return_type
        )
    }
}
