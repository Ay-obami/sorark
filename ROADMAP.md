# SORARK Engineering Roadmap

This document tracks completed releases and upcoming engineering milestones (`v0.5.0` – `v1.0.0`) for **SORARK** (`sorark`), organized so contributors can work on isolated modules in parallel across Stellar ecosystem releases.

---

## Completed Milestones

### Milestone `v0.2.0` — Deeper AST Semantics & CLI Filtering (Completed)

- [x] **Severity Filtering (`--min-severity`):** Add `--min-severity <info|warning|error>` to `sorark lint` and `sorark diff` along with per-rule severity overrides (`[rules.<RULE_ID>]`) in `sorark.toml`.
- [x] **Rule Explanations (`sorark rules --explain <RULE_ID>`):** Print detailed vulnerability rationales alongside vulnerable vs. remediated Soroban code snippets directly in the terminal.
- [x] **`ARK-STOR-005` (Redundant Ledger Read-Before-Write):** Detect `env.storage().<tier>().has(&k)` immediately followed by `.get(&k)` on the identical key within the same control-flow block.
- [x] **`ARK-STOR-006` (Unbounded Loops Over Storage Operations):** Flag `persistent()` or `temporary()` reads/writes inside `for` and `while` loops that risk exceeding Soroban per-transaction footprint limits.
- [x] **`ARK-STOR-007` (`Symbol` Key Length & Character Validation):** Statically validate `symbol_short!` (<= 9 chars, `[a-zA-Z0-9_]`) and `Symbol::new` (<= 32 chars) literals.
- [x] **GitHub Actions Annotation Formatter (`--format github`):** Emit native GitHub Actions workflow commands (`::error file=...,line=...,col=...,title=...::...`) for inline PR annotations without requiring SARIF upload permissions.

### Milestone `v0.3.0` — Multi-File Call Graphs, SEP-41 & Event Diffing (Completed)

- [x] **Cross-File Workspace Call-Graph Resolution (`sorark-ast`):** Resolve module-qualified helper functions (e.g., `storage::bump_instance(&env)`, `auth::require_admin(&env)`) across multi-file Soroban contract crates.
- [x] **`ARK-SEP-041` (SEP-41 Token Interface Conformance):** Verify whether a contract (from `.rs` or `.wasm`) implements the Stellar SEP-41 token specification (`allowance`, `approve`, `balance`, `transfer`, `transfer_from`, `burn`, `burn_from`, `decimals`, `name`, `symbol`) with exact parameter and return types.
- [x] **`ARK-DIFF-006` (`#[contractevent]` / `ScSpecEntry::EventV0` Schema Compatibility):** Decode Soroban contract event specifications from AST and WASM XDR sections and detect breaking event topic or payload changes between `v1` and `v2`.
- [x] **`ARK-UPG-003` (`__constructor` Upgrade Assumption Detection):** Warn when a `v2` upgrade modifies `__constructor` parameters without introducing a dedicated `migrate` entrypoint (since `update_current_contract_wasm` does not re-run `__constructor`).
- [x] **`ARK-WASM-002` (WASM Linear Memory & Export Footprint):** Flag excessive initial WASM linear memory pages or exported entrypoint counts in `sorark-wasm`.

### Milestone `v0.4.0` — Git Revision Diffing, Auto-Fixes & Ecosystem Benchmarks (Completed)

- [x] **Git Revision Diffing (`sorark diff --old-rev <ref> --new-rev <ref>`):** Compare two git commits, tags, or branches directly without checking out separate working trees.
- [x] **XDR Ledger Entry Byte Estimator (`ARK-FOOT-001`):** Statically estimate serialized `ScVal` / `ScMap` byte overhead for fixed-size `#[contracttype]` structs and keys.
- [x] **Auto-Remediation Suggestions (`sorark lint --suggest-patch`):** Output unified diffs suggesting `extend_ttl` insertions for `ARK-STOR-002` findings.
- [x] **Turnkey Composite GitHub Action (`action.yml`):** Allow Soroban repositories to run `sorark lint` and `sorark diff` in CI with a single workflow step.
- [x] **SEP-41 Compliant `#![no_std]` Reference Token (`examples/sep41-token`):** Bundle and continuously verify a complete Stellar SEP-41 token contract in CI.
- [x] **Real-World Ecosystem Corpus Benchmarks (`docs/BENCHMARKS.md`):** Benchmark `sorark` across all 36 official `stellar/soroban-examples` contract workspaces.

---

## Upcoming Milestones

### Milestone `v0.5.0` — Security Rule Expansion & CLI Ergonomics

- [ ] **`ARK-AUTH-001` (Missing `require_auth()` on State-Mutating Entrypoints):** Flag public `#[contractimpl]` functions mutating `persistent()` or `instance()` storage without a direct or helper-delegated `require_auth()` / `require_auth_for_args()`.
- [ ] **`ARK-AUTH-002` (`require_auth()` After State Mutation):** Detect authorization checks executed after storage writes in the same entrypoint.
- [ ] **`ARK-INIT-001` (Unprotected Re-Initialization):** Flag `initialize` / `init` entrypoints that write admin or config keys without guarding against repeated initialization (`has(&DataKey::Admin)` or `__constructor`).
- [ ] **`ARK-ARITH-001` (Unchecked Financial Arithmetic):** Detect unchecked `+`, `-`, `*` on `i128` / `u128` balance, amount, or supply expressions instead of `checked_*` / `saturating_*` with explicit `#[contracterror]` handling.
- [ ] **`ARK-PANIC-001` (Unchecked `.unwrap()` / `.expect()` on Storage Reads):** Warn when public entrypoints call `.unwrap()` directly on `env.storage().<tier>().get(...)` instead of returning a `#[contracterror]`.
- [ ] **`ARK-TTL-001` (Sub-Minimum Persistent TTL Thresholds):** Flag `extend_ttl` calls with `extend_to` below `config.min_persistent_ttl` (4,096 ledgers) or `threshold == 0`.
- [ ] **`ARK-XCALL-001` (State Mutation After Cross-Contract Invocation):** Flag storage mutations occurring after `env.invoke_contract(...)` or generated contract client calls (checks-effects-interactions violation).
- [ ] **`ARK-EVT-001` (Missing Audit Events on Privileged State Transitions):** Warn when `upgrade`, `set_admin`, or `pause` entrypoints mutate privileged storage without publishing a contract event.
- [ ] **Enhanced CLI Flags & Profiles:** Add `sorark init --profile strict|balanced`, `--exclude <GLOB>`, `--fail-on-severity <SEV>`, `sorark completions <SHELL>`, and extended `contractmetav0` / memory metrics in `sorark inspect --format markdown`.
- [ ] **Enhanced Composite GitHub Action (`action.yml`):** Combine `$GITHUB_STEP_SUMMARY`, `report-path`, and `exit-code` outputs with `--old-rev`/`--new-rev` and `--sep41`, self-tested in CI.
- [x] **WASM Parser Fuzz Target (`crates/sorark-wasm/fuzz`):** `cargo-fuzz` / libFuzzer target (`parse_wasm_bytes`) feeding arbitrary byte slices to `inspect_wasm_bytes`; CI smoke-runs for 15 s on nightly to catch panics on malformed WASM inputs.

### Milestone `v0.6.0` — On-Chain Soroban RPC Diffing & SEP Conformance Suites

- [ ] **Direct On-Chain Contract Diffing (`sorark diff --old-contract <C...> --network mainnet|testnet`):** Fetch live deployed contract WASM bytecode directly from Stellar Soroban RPC and diff against a local `v2` source or `.wasm` candidate.
- [ ] **`ARK-SEP-041` Event Verification:** Extend SEP-41 conformance checking to verify standard token events (`transfer`, `approve`, `mint`, `burn`).
- [ ] **`ARK-SEP-040` (SEP-40 Price Feed Oracle Conformance):** Verify Stellar SEP-40 oracle interface entrypoints (`base`, `assets`, `decimals`, `resolution`, `price`, `lastprice`) plus an `examples/sep40-oracle` reference contract.
- [ ] **`ARK-SEP-050` & Custom Account (`__check_auth`) Conformance:** Validate Soroban NFT and Account Abstraction (`__check_auth`) contract signatures.
- [ ] **Deep WASM Analysis (`ARK-WASM-003` & `ARK-WASM-004`):** Detect floating-point opcodes, panic/debug string bloat in data segments, and host-function import budgets in compiled `.wasm` binaries.
- [ ] **`ARK-DIFF-007` (Authorization Regression Diff):** Detect when an existing entrypoint drops `require_auth()` between `v1` and `v2`.

### Milestone `v0.7.0` — Auditor Reports, Baselines & Auto-Remediation

- [ ] **Baseline Snapshot Support (`--write-baseline` / `--baseline .sorark-baseline.json`):** Fingerprint existing diagnostics so mature Soroban protocols can gate CI strictly on newly introduced findings.
- [ ] **Standalone HTML Audit Report (`--format html`):** Generate self-contained, shareable security & upgrade-readiness reports with rule breakdowns and severity summaries.
- [ ] **Live Watch Mode (`sorark watch [PATH]`):** Incrementally re-run `sorark lint` on `.rs` file saves during active contract development.
- [ ] **Expanded Auto-Remediation Patches (`--suggest-patch`):** Extend unified diff patch suggestions to `ARK-STOR-005` (`has`+`get` collapse) and `ARK-UPG-001` (`require_auth` guard scaffolding).
- [ ] **GitLab Code Quality & Checkstyle Formatters (`--format gitlab`, `--format checkstyle`):** Broaden CI/CD platform support beyond GitHub Actions.

### Milestone `v0.8.0` — IDE Language Server (`sorark-lsp`) & Editor Extensions

- [ ] **`crates/sorark-lsp` (`tower-lsp`):** Language Server Protocol daemon exposing `sorark-ast` diagnostics in real time.
- [ ] **Hover Rule Explanations & Quick-Fix Code Actions:** Show inline `ARK-*` vulnerability docs on hover and one-click `extend_ttl` / `// sorark-ignore:` code actions.
- [ ] **VS Code Extension (`editors/vscode`):** Lightweight extension bundling `sorark-lsp` configuration and `sorark.toml` schema validation.

### Milestone `v0.9.0` — Interactive Browser WASM Playground

- [ ] **`crates/sorark-web` (`wasm-bindgen`):** Compile `sorark-ir`, `sorark-ast`, `sorark-wasm`, and `sorark-diff` to `wasm32-unknown-unknown` for zero-install client-side execution.
- [ ] **Browser UI (GitHub Pages):** Paste Soroban Rust code or drag-and-drop `.wasm` files to inspect SEP-0048 specs, run all `ARK-*` rules, and diff `v1` vs `v2` upgrades directly in the browser.

### Milestone `v1.0.0` — Stable Release, Packaging & Security Rule Book

- [ ] **Rule Reference Book (mdBook / GitHub Pages):** Full documentation site covering every `ARK-*` rule, Stellar State Archival mechanics, and safe upgrade playbooks.
- [ ] **Multi-Platform Release Binaries & Package Managers:** Automated Linux, macOS, and Windows release tarballs, Homebrew formula, and `.pre-commit-hooks.yaml`.
- [ ] **Continuous Ecosystem Corpus Benchmarks:** Automated benchmarking against `stellar/soroban-examples`, OpenZeppelin Stellar Contracts, and major Soroban DeFi protocols.
