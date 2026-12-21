//! Two-pass Rust AST static analyzer for Soroban smart contracts (`sorark-ast`).
//!
//! - **Pass 1 (`parser`):** Collects `#[contracttype]` structs/enums, computes transitive
//!   unbounded types, resolves module constants, and builds an intra-module helper function
//!   call graph for `extend_ttl` and `require_auth`.
//! - **Pass 2 (`rules`):** Executes registered [`AstRule`] implementations against
//!   [`AstAnalysisContext`].

pub mod error;
pub mod parser;
pub mod rules;
pub mod scanner;

pub use error::AstEngineError;
pub use parser::{
    AstAnalysisContext, ParsedFunction, StorageOp, StorageOpKind, SymbolLiteralCall,
    WasmUpgradeCall, parse_inline_suppressions, parse_rust_source_into_context,
    parse_single_source, syn_type_to_typeref,
};
pub use rules::{
    AstRule, CriticalStateInTempStorageRule, CustomAccountCheckAuthRule,
    InvalidSymbolLiteralRule, InvalidTtlBoundsRule, LargeFixedStructFootprintRule,
    LoopStorageAccessRule, MissingExtendTtlRule, MissingUpgradeMechanismRule,
    RedundantHasBeforeGetRule, UnboundedInstanceStorageRule, UnprotectedInitializeRule,
    UnprotectedWasmUpgradeRule, WeakLedgerRandomnessRule,
    default_ast_rules,
};
pub use rules::{
    MissingPrivilegedEventRule, StateMutationAfterExternalCallRule, StorageGetUnwrapRule,
    UncheckedFinancialArithmeticRule,
};
pub use scanner::{AstScanReport, run_rules_on_context, scan_rust_path};

#[cfg(test)]
mod tests {
    use super::*;
    use sorark_ir::SorarkConfig;

    #[test]
    fn detects_transitive_unbounded_instance_storage_and_missing_ttl() {
        let src = r#"
            use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, Map};

            #[contracttype]
            pub struct VaultRegistry {
                pub admin: Address,
                pub balances: Map<Address, i128>,
            }

            #[contracttype]
            pub enum DataKey {
                Registry,
                TempAdmin,
            }

            #[contract]
            pub struct VaultContract;

            #[contractimpl]
            impl VaultContract {
                pub fn set_registry(env: Env, reg: VaultRegistry) {
                    env.storage().instance().set(&DataKey::Registry, &reg);
                    env.storage().temporary().set(&DataKey::TempAdmin, &reg.admin);
                }
            }
        "#;

        let ctx = parse_single_source("vault", "src/lib.rs", src).unwrap();
        let diags = run_rules_on_context(&ctx, &SorarkConfig::default());

        assert!(diags.iter().any(|d| d.rule_id == "ARK-STOR-001"));
        assert!(diags.iter().any(|d| d.rule_id == "ARK-STOR-002"));
        assert!(diags.iter().any(|d| d.rule_id == "ARK-STOR-003"));
    }

    #[test]
    fn two_pass_helper_call_graph_suppresses_false_positives_for_ttl_and_auth() {
        let src = r#"
            use soroban_sdk::{contract, contractimpl, contracttype, Address, BytesN, Env};

            const DAY_IN_LEDGERS: u32 = 17_280;

            #[contracttype]
            pub enum DataKey {
                Admin,
                Balance(Address),
            }

            #[contract]
            pub struct SafeVault;

            #[contractimpl]
            impl SafeVault {
                pub fn deposit(env: Env, user: Address, amount: i128) {
                    env.storage().persistent().set(&DataKey::Balance(user.clone()), &amount);
                    bump_balance_ttl(&env, &user);
                }

                pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
                    assert_admin(&env);
                    env.events().publish((soroban_sdk::symbol_short!("upgrade"),), new_wasm_hash.clone());
                    env.deployer().update_current_contract_wasm(new_wasm_hash);
                }
            }

            fn bump_balance_ttl(env: &Env, user: &Address) {
                env.storage().persistent().extend_ttl(
                    &DataKey::Balance(user.clone()),
                    DAY_IN_LEDGERS,
                    DAY_IN_LEDGERS * 30,
                );
            }

            fn assert_admin(env: &Env) {
                let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
                admin.require_auth();
            }
        "#;

        let ctx = parse_single_source("safe_vault", "src/lib.rs", src).unwrap();
        let diags = run_rules_on_context(&ctx, &SorarkConfig::default());

        assert!(
            diags.is_empty(),
            "Expected zero false positives with helper call-graph, got: {diags:#?}"
        );
    }

    #[test]
    fn detects_invalid_ttl_bounds_and_unprotected_upgrade() {
        let src = r#"
            use soroban_sdk::{contract, contractimpl, BytesN, Env};

            #[contract]
            pub struct BadContract;

            #[contractimpl]
            impl BadContract {
                pub fn bad_ttl(env: Env) {
                    // threshold (50_000) > extend_to (10_000) -> host trap!
                    env.storage().instance().extend_ttl(50_000, 10_000);
                }

                pub fn open_upgrade(env: Env, hash: BytesN<32>) {
                    env.deployer().update_current_contract_wasm(hash);
                }
            }
        "#;

        let ctx = parse_single_source("bad", "src/lib.rs", src).unwrap();
        let diags = run_rules_on_context(&ctx, &SorarkConfig::default());

        assert!(diags.iter().any(|d| d.rule_id == "ARK-STOR-004"));
        assert!(diags.iter().any(|d| d.rule_id == "ARK-UPG-001"));
    }

    #[test]
    fn respects_inline_sorark_ignore_comments() {
        let src = r#"
            use soroban_sdk::{contract, contractimpl, BytesN, Env};

            #[contract]
            pub struct IgnoredContract;

            #[contractimpl]
            impl IgnoredContract {
                pub fn open_upgrade(env: Env, hash: BytesN<32>) {
                    // sorark-ignore: ARK-UPG-001
                    env.deployer().update_current_contract_wasm(hash);
                }
            }
        "#;

        let ctx = parse_single_source("ignored", "src/lib.rs", src).unwrap();
        let diags = run_rules_on_context(&ctx, &SorarkConfig::default());
        assert!(!diags.iter().any(|d| d.rule_id == "ARK-UPG-001"));
    }

    #[test]
    fn detects_redundant_has_loop_storage_and_invalid_symbol_literals() {
        let src = r#"
            use soroban_sdk::{contract, contractimpl, contracttype, symbol_short, Address, Env, Symbol, Vec};

            #[contracttype]
            pub enum DataKey {
                Balance(Address),
            }

            #[contract]
            pub struct TokenOps;

            #[contractimpl]
            impl TokenOps {
                pub fn batch_airdrop(env: Env, users: Vec<Address>, amount: i128) {
                    let bad_short = symbol_short!("TOO_LONG_SHORT_SYMBOL");
                    let bad_chars = Symbol::new(&env, "invalid-hyphen-symbol");
                    let _ = (bad_short, bad_chars);

                    for user in users.iter() {
                        let key = DataKey::Balance(user);
                        if env.storage().persistent().has(&key) {
                            let prev: i128 = env.storage().persistent().get(&key).unwrap();
                            env.storage().persistent().set(&key, &(prev + amount));
                        }
                    }
                }
            }
        "#;

        let ctx = parse_single_source("token_ops", "src/lib.rs", src).unwrap();
        let diags = run_rules_on_context(&ctx, &SorarkConfig::default());

        assert!(
            diags.iter().any(|d| d.rule_id == "ARK-STOR-005"),
            "Expected ARK-STOR-005, got: {diags:#?}"
        );
        assert!(
            diags.iter().any(|d| d.rule_id == "ARK-STOR-006"),
            "Expected ARK-STOR-006, got: {diags:#?}"
        );
        let sym_error_count = diags.iter().filter(|d| d.rule_id == "ARK-STOR-007").count();
        assert_eq!(sym_error_count, 2, "Expected 2 ARK-STOR-007 findings");
    }

    #[test]
    fn resolves_cross_file_module_qualified_calls_and_parses_contractevent() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();

        std::fs::write(
            src_dir.join("lib.rs"),
            r#"
            use soroban_sdk::{contract, contractevent, contractimpl, contracttype, Address, BytesN, Env};
            mod auth;
            mod storage;

            #[contracttype]
            pub enum DataKey {
                Admin,
                Balance(Address),
            }

            #[contractevent]
            pub struct DepositEvent {
                #[topic]
                pub user: Address,
                pub amount: i128,
            }

            #[contract]
            pub struct ModularVault;

            #[contractimpl]
            impl ModularVault {
                pub fn deposit(env: Env, user: Address, amount: i128) {
                    env.storage().persistent().set(&DataKey::Balance(user.clone()), &amount);
                    storage::extend_balance_ttl(&env, &user);
                }

                pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
                    crate::auth::require_admin(&env);
                    env.events().publish((soroban_sdk::symbol_short!("upgrade"),), new_wasm_hash.clone());
                    env.deployer().update_current_contract_wasm(new_wasm_hash);
                }
            }
            "#,
        )
        .unwrap();

        std::fs::write(
            src_dir.join("storage.rs"),
            r#"
            use crate::DataKey;
            use soroban_sdk::{Address, Env};

            pub fn extend_balance_ttl(env: &Env, user: &Address) {
                env.storage().persistent().extend_ttl(&DataKey::Balance(user.clone()), 17_280, 518_400);
            }
            "#,
        )
        .unwrap();

        std::fs::write(
            src_dir.join("auth.rs"),
            r#"
            use crate::DataKey;
            use soroban_sdk::{Address, Env};

            pub fn require_admin(env: &Env) {
                let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
                admin.require_auth();
            }
            "#,
        )
        .unwrap();

        let report = scan_rust_path(tmp.path(), &SorarkConfig::default()).unwrap();
        assert_eq!(report.files_scanned, 3);
        assert!(
            report.diagnostics.is_empty(),
            "Expected 0 false positives across multi-file module calls, got: {:#?}",
            report.diagnostics
        );
        assert_eq!(report.context.module.events.len(), 1);
        let ev = &report.context.module.events[0];
        assert_eq!(ev.name, "DepositEvent");
        assert_eq!(ev.prefix_topics, vec!["deposit_event".to_string()]);
        assert!(ev.params[0].is_topic);
        assert!(!ev.params[1].is_topic);
    }

    #[test]
    fn detects_oversized_fixed_struct_xdr_footprint() {
        let src = r#"
            use soroban_sdk::{contracttype, BytesN};

            #[contracttype]
            pub struct HugeSnapshot {
                pub chunk_a: BytesN<2048>,
                pub chunk_b: BytesN<2048>,
                pub chunk_c: BytesN<2048>,
            }
        "#;
        let ctx = parse_single_source("snapshot", "src/lib.rs", src).unwrap();
        let diags = run_rules_on_context(&ctx, &SorarkConfig::default());
        assert!(
            diags.iter().any(|d| d.rule_id == "ARK-FOOT-001"),
            "Expected ARK-FOOT-001 for >4 KiB fixed struct, got: {diags:#?}"
        );
    }

    #[test]
    fn sep41_event_detection_supports_contractevent_structs_and_legacy_publishes() {
        use sorark_ir::check_sep41_conformance;

        let src = r#"
            use soroban_sdk::{contract, contractevent, contractimpl, symbol_short, Env};

            #[contractevent]
            pub struct Transfer {
                pub amount: i128,
            }

            #[contractevent]
            pub struct Approve {
                pub amount: i128,
            }

            #[contract]
            pub struct LegacyToken;

            #[contractimpl]
            impl LegacyToken {
                pub fn burn(env: Env, amount: i128) {
                    env.events().publish((symbol_short!("burn"), amount), ());
                }
            }
        "#;

        let ctx = parse_single_source("legacy_token", "src/lib.rs", src).unwrap();
        let event_names: Vec<String> = ctx
            .module
            .events
            .iter()
            .map(|ev| ev.name.to_lowercase())
            .collect();
        assert!(event_names.contains(&"transfer".to_string()));
        assert!(event_names.contains(&"approve".to_string()));
        assert!(
            event_names.contains(&"burn".to_string()),
            "Legacy events().publish(symbol_short!(\"burn\")) must be detected"
        );

        let diags = check_sep41_conformance(&ctx.module, &SorarkConfig::default());
        assert!(
            !diags.iter().any(|d| d.message.contains("event")),
            "Expected no missing-event warnings, got: {diags:#?}"
        );
    }

    #[test]
    fn detects_check_auth_without_crypto_verification() {
        let src = r#"
            use soroban_sdk::{contract, contractimpl, Env, Val, Vec};

            #[contract]
            pub struct StubAccount;

            #[contractimpl]
            impl StubAccount {
                pub fn __check_auth(
                    env: Env,
                    _sig_payload: soroban_sdk::auth::Hash<32>,
                    _sigs: Val,
                    _auth_contexts: Vec<soroban_sdk::auth::Context>,
                ) -> Result<(), ()> {
                    // No crypto verification — always passes!
                    Ok(())
                }
            }
        "#;
        let ctx = parse_single_source("stub_account", "src/lib.rs", src).unwrap();
        let diags = run_rules_on_context(&ctx, &SorarkConfig::default());
        assert!(
            diags.iter().any(|d| d.rule_id == "ARK-AUTH-003"),
            "Expected ARK-AUTH-003 for __check_auth without crypto, got: {diags:#?}"
        );
    }

    #[test]
    fn flags_check_auth_with_invalid_parameter_arity() {
        let src = r#"
            use soroban_sdk::{contract, contractimpl, BytesN, Env, Vec};

            #[contract]
            pub struct BadArityAccount;

            #[contractimpl]
            impl BadArityAccount {
                pub fn __check_auth(env: Env, payload: BytesN<32>) -> Result<(), ()> {
                    env.crypto().ed25519_verify(&payload, &payload);
                    Ok(())
                }
            }
        "#;
        let ctx = parse_single_source("bad_arity", "src/lib.rs", src).unwrap();
        let diags = run_rules_on_context(&ctx, &SorarkConfig::default());
        assert!(
            diags
                .iter()
                .any(|d| d.rule_id == "ARK-AUTH-003"
                    && d.message.contains("non-`Env` parameter")),
            "Expected an ARK-AUTH-003 arity diagnostic, got: {diags:#?}"
        );
    }

    #[test]
    fn allows_conformant_check_auth_with_direct_ed25519_verify() {
        let src = r#"
            use soroban_sdk::{contract, contractimpl, BytesN, Env, Vec};

            #[contract]
            pub struct StandardAccount;

            #[contractimpl]
            impl StandardAccount {
                pub fn __check_auth(
                    env: Env,
                    payload: BytesN<32>,
                    signatures: BytesN<64>,
                    auth_contexts: Vec<BytesN<32>>,
                ) -> Result<(), ()> {
                    env.crypto().ed25519_verify(&payload, &signatures);
                    Ok(())
                }
            }
        "#;
        let ctx = parse_single_source("standard_account", "src/lib.rs", src).unwrap();
        let diags = run_rules_on_context(&ctx, &SorarkConfig::default());
        assert!(
            !diags.iter().any(|d| d.rule_id == "ARK-AUTH-003"),
            "Expected no ARK-AUTH-003 for conformant __check_auth, got: {diags:#?}"
        );
    }

    #[test]
    fn allows_check_auth_with_ed25519_verify_via_helper() {
        let src = r#"
            use soroban_sdk::{contract, contractimpl, Env, Val, Vec};

            #[contract]
            pub struct SecureAccount;

            #[contractimpl]
            impl SecureAccount {
                pub fn __check_auth(
                    env: Env,
                    sig_payload: soroban_sdk::auth::Hash<32>,
                    sigs: Val,
                    _auth_contexts: Vec<soroban_sdk::auth::Context>,
                ) -> Result<(), ()> {
                    verify_signatures(&env, sig_payload, sigs);
                    Ok(())
                }
            }

            fn verify_signatures(env: &Env, payload: soroban_sdk::auth::Hash<32>, sigs: Val) {
                env.crypto().ed25519_verify(&payload, &sigs);
            }
        "#;
        let ctx = parse_single_source("secure_account", "src/lib.rs", src).unwrap();
        let diags = run_rules_on_context(&ctx, &SorarkConfig::default());
        assert!(
            !diags.iter().any(|d| d.rule_id == "ARK-AUTH-003"),
            "Expected no ARK-AUTH-003 for __check_auth with ed25519_verify helper, got: {diags:#?}"
        );
    }

    #[test]
    fn detects_unprotected_initialize_vulnerability() {
        let src = r#"
            use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

            #[contracttype]
            pub enum DataKey {
                Admin,
                Config,
            }

            #[contract]
            pub struct VulnerableVault;

            #[contractimpl]
            impl VulnerableVault {
                pub fn initialize(env: Env, admin: Address) {
                    // Missing initialization check! Attacker can call this again.
                    env.storage().instance().set(&DataKey::Admin, &admin);
                }
            }
        "#;
        let ctx = parse_single_source("vulnerable_vault", "src/lib.rs", src).unwrap();
        let diags = run_rules_on_context(&ctx, &SorarkConfig::default());
        assert!(
            diags.iter().any(|d| d.rule_id == "ARK-INIT-001"),
            "Expected ARK-INIT-001 for unprotected initialize, got: {diags:#?}"
        );
    }

    #[test]
    fn allows_protected_initialize_with_guard() {
        let src = r#"
            use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

            #[contracttype]
            pub enum DataKey {
                Admin,
            }

            #[contract]
            pub struct SafeVault;

            #[contractimpl]
            impl SafeVault {
                pub fn initialize(env: Env, admin: Address) {
                    if env.storage().instance().has(&DataKey::Admin) {
                        panic!("Already initialized");
                    }
                    env.storage().instance().set(&DataKey::Admin, &admin);
                    env.storage().instance().extend_ttl(17_280, 518_400);
                }
            }
        "#;
        let ctx = parse_single_source("safe_vault", "src/lib.rs", src).unwrap();
        let diags = run_rules_on_context(&ctx, &SorarkConfig::default());
        assert!(
            !diags.iter().any(|d| d.rule_id == "ARK-INIT-001"),
            "Expected no ARK-INIT-001 for protected initialize with has() check, got: {diags:#?}"
        );
    }

    #[test]
    fn allows_protected_initialize_with_get_check() {
        let src = r#"
            use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

            #[contracttype]
            pub enum DataKey {
                Admin,
            }

            #[contract]
            pub struct SafeVault;

            #[contractimpl]
            impl SafeVault {
                pub fn initialize(env: Env, admin: Address) {
                    let existing: Option<Address> = env.storage().instance().get(&DataKey::Admin);
                    if existing.is_some() {
                        panic!("Already initialized");
                    }
                    env.storage().instance().set(&DataKey::Admin, &admin);
                }
            }
        "#;
        let ctx = parse_single_source("safe_vault", "src/lib.rs", src).unwrap();
        let diags = run_rules_on_context(&ctx, &SorarkConfig::default());
        assert!(
            !diags.iter().any(|d| d.rule_id == "ARK-INIT-001"),
            "Expected no ARK-INIT-001 for protected initialize with get() check, got: {diags:#?}"
        );
    }

    #[test]
    fn allows_protected_initialize_via_helper_function() {
        let src = r#"
            use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

            #[contracttype]
            pub enum DataKey {
                Admin,
            }

            #[contract]
            pub struct SafeVault;

            #[contractimpl]
            impl SafeVault {
                pub fn initialize(env: Env, admin: Address) {
                    ensure_not_initialized(&env);
                    env.storage().instance().set(&DataKey::Admin, &admin);
                }
            }

            fn ensure_not_initialized(env: &Env) {
                if env.storage().instance().has(&DataKey::Admin) {
                    panic!("Already initialized");
                }
            }
        "#;
        let ctx = parse_single_source("safe_vault", "src/lib.rs", src).unwrap();
        let diags = run_rules_on_context(&ctx, &SorarkConfig::default());
        assert!(
            !diags.iter().any(|d| d.rule_id == "ARK-INIT-001"),
            "Expected no ARK-INIT-001 for protected initialize with helper function check, got: {diags:#?}"
        );
    }

    #[test]
    fn detects_weak_ledger_randomness_and_ignores_deadline_checks() {
        let src = r#"
            use soroban_sdk::{contract, contractimpl, Env};

            #[contract]
            pub struct Lottery;

            #[contractimpl]
            impl Lottery {
                pub fn pick_winner(env: Env, count: u64) -> u64 {
                    env.ledger().timestamp() % count
                }

                pub fn roll_via_local(env: Env, sides: u32) -> u32 {
                    let seq = env.ledger().sequence();
                    seq % sides
                }

                pub fn is_open(env: Env, deadline: u64, exp: u32) -> bool {
                    env.ledger().timestamp() < deadline && exp > env.ledger().sequence()
                }

                pub fn suppressed(env: Env, n: u64) -> u64 {
                    // sorark-ignore: ARK-CRYPTO-001
                    env.ledger().timestamp() % n
                }
            }
        "#;

        let ctx = parse_single_source("lottery", "src/lib.rs", src).unwrap();
        let diags = run_rules_on_context(&ctx, &SorarkConfig::default());
        let crypto_diags: Vec<_> = diags
            .iter()
            .filter(|d| d.rule_id == "ARK-CRYPTO-001")
            .collect();

        assert_eq!(crypto_diags.len(), 2);
        assert!(crypto_diags.iter().any(|d| d.message.contains("pick_winner")));
        assert!(crypto_diags.iter().any(|d| d.message.contains("roll_via_local")));
    }
}
