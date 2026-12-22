use sorark_wasm::encode_soroban_wasm_with_specs;
use std::path::PathBuf;
use std::process::Command;
use stellar_xdr::{
    ScSpecEntry, ScSpecTypeDef, ScSpecUdtStructFieldV0, ScSpecUdtStructV0, StringM, VecM,
};
use tempfile;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn sorark_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sorark"))
}

#[test]
fn cli_lint_catches_all_hazards_in_vulnerable_vault_example() {
    let example_dir = workspace_root().join("examples/vulnerable-vault");
    let output = Command::new(sorark_bin())
        .args(["lint", example_dir.to_str().unwrap()])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ARK-STOR-001"), "stdout: {stdout}");
    assert!(stdout.contains("ARK-STOR-002"), "stdout: {stdout}");
    assert!(stdout.contains("ARK-STOR-003"), "stdout: {stdout}");
    assert!(stdout.contains("ARK-STOR-004"), "stdout: {stdout}");
    assert!(stdout.contains("ARK-UPG-001"), "stdout: {stdout}");
}

#[test]
fn cli_lint_passes_cleanly_on_upgrade_v1_example() {
    let example_dir = workspace_root().join("examples/upgrade-v1");
    let output = Command::new(sorark_bin())
        .args(["--deny-warnings", "lint", example_dir.to_str().unwrap()])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert!(
        stdout.contains("0 error(s), 0 warning(s)"),
        "stdout: {stdout}"
    );
}

#[test]
fn cli_diff_catches_storage_and_abi_breakages_between_v1_and_v2_examples() {
    let v1_dir = workspace_root().join("examples/upgrade-v1");
    let v2_dir = workspace_root().join("examples/upgrade-v2-broken");

    let output = Command::new(sorark_bin())
        .args([
            "diff",
            "--old",
            v1_dir.to_str().unwrap(),
            "--new",
            v2_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "stdout: {stdout}");
    assert!(stdout.contains("ARK-DIFF-001"), "stdout: {stdout}");
    assert!(stdout.contains("ARK-DIFF-002"), "stdout: {stdout}");
    assert!(stdout.contains("ARK-DIFF-003"), "stdout: {stdout}");
    assert!(stdout.contains("ARK-DIFF-004"), "stdout: {stdout}");
}

// Issue #213: snapshot of the JSON diagnostic produced by ARK-DIFF-004
#[test]
fn cli_diff_json_snapshot_for_ark_diff_004() {
    let root = workspace_root();
    let output = Command::new(sorark_bin())
        .current_dir(&root)
        .args([
            "diff",
            "--old",
            "examples/upgrade-v1",
            "--new",
            "examples/upgrade-v2-broken",
            "--format",
            "json",
        ])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "stdout: {stdout}");

    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], "1.0.0");
    assert_eq!(report["tool"], "sorark");
    assert_eq!(report["version"], env!("CARGO_PKG_VERSION"));

    let diagnostics = report["diagnostics"].as_array().unwrap();
    let diff_004: Vec<&serde_json::Value> = diagnostics
        .iter()
        .filter(|d| d["rule_id"] == "ARK-DIFF-004")
        .collect();
    assert_eq!(
        diff_004.len(),
        2,
        "expected two ARK-DIFF-004 diagnostics, got: {diff_004:#?}"
    );

    let actual = serde_json::to_string_pretty(&diff_004).unwrap() + "\n";
    let expected = include_str!("snapshots/ark-diff-004.json");
    assert_eq!(
        actual, expected,
        "ARK-DIFF-004 JSON diagnostic output changed; update the snapshot if the change is intended"
    );
}

#[test]
fn cli_sarif_and_wasm_binary_diff_work_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let v1_wasm_path = tmp.path().join("v1.wasm");
    let v2_wasm_path = tmp.path().join("v2.wasm");

    let v1_struct = ScSpecEntry::UdtStructV0(ScSpecUdtStructV0 {
        doc: StringM::default(),
        lib: StringM::default(),
        name: StringM::try_from("Position").unwrap(),
        fields: VecM::try_from(vec![ScSpecUdtStructFieldV0 {
            doc: StringM::default(),
            name: StringM::try_from("shares").unwrap(),
            type_: ScSpecTypeDef::I128,
        }])
        .unwrap(),
    });

    let v2_struct = ScSpecEntry::UdtStructV0(ScSpecUdtStructV0 {
        doc: StringM::default(),
        lib: StringM::default(),
        name: StringM::try_from("Position").unwrap(),
        fields: VecM::try_from(vec![ScSpecUdtStructFieldV0 {
            doc: StringM::default(),
            name: StringM::try_from("shares").unwrap(),
            type_: ScSpecTypeDef::U64,
        }])
        .unwrap(),
    });

    std::fs::write(
        &v1_wasm_path,
        encode_soroban_wasm_with_specs(22, &[v1_struct]).unwrap(),
    )
    .unwrap();
    std::fs::write(
        &v2_wasm_path,
        encode_soroban_wasm_with_specs(22, &[v2_struct]).unwrap(),
    )
    .unwrap();

    // 1. Inspect v1.wasm (text and markdown formats)
    let inspect_out = Command::new(sorark_bin())
        .args(["inspect", v1_wasm_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(inspect_out.status.code(), Some(0));
    let inspect_text = String::from_utf8_lossy(&inspect_out.stdout);
    assert!(
        inspect_text.contains("Protocol 22"),
        "inspect: {inspect_text}"
    );
    assert!(
        inspect_text.contains("struct Position"),
        "inspect: {inspect_text}"
    );

    let inspect_md_out = Command::new(sorark_bin())
        .args([
            "inspect",
            v1_wasm_path.to_str().unwrap(),
            "--format",
            "markdown",
        ])
        .output()
        .unwrap();
    assert_eq!(inspect_md_out.status.code(), Some(0));
    let inspect_md = String::from_utf8_lossy(&inspect_md_out.stdout);
    assert!(
        inspect_md.contains("### Summary Statistics")
            && inspect_md.contains("| Struct | Fields |")
            && inspect_md.contains("| `Position` | `shares: i128` |"),
        "inspect markdown: {inspect_md}"
    );

    // 2. Diff v1.wasm vs v2.wasm in SARIF format
    let diff_out = Command::new(sorark_bin())
        .args([
            "diff",
            "--old",
            v1_wasm_path.to_str().unwrap(),
            "--new",
            v2_wasm_path.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(diff_out.status.code(), Some(1));
    let sarif_json: serde_json::Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(sarif_json["version"], "2.1.0");
    assert_eq!(
        sarif_json["runs"][0]["results"][0]["ruleId"],
        "ARK-DIFF-001"
    );
}

#[test]
fn cli_supports_min_severity_filter_github_format_and_rule_explain() {
    let example_dir = workspace_root().join("examples/vulnerable-vault");

    // 1. `--min-severity error` filters out warning ARK-STOR-002
    let min_sev_out = Command::new(sorark_bin())
        .args([
            "lint",
            example_dir.to_str().unwrap(),
            "--min-severity",
            "error",
        ])
        .output()
        .unwrap();
    assert_eq!(min_sev_out.status.code(), Some(1));
    let min_sev_stdout = String::from_utf8_lossy(&min_sev_out.stdout);
    assert!(min_sev_stdout.contains("ARK-STOR-001"));
    assert!(
        !min_sev_stdout.contains("ARK-STOR-002"),
        "Expected warning ARK-STOR-002 to be filtered out: {min_sev_stdout}"
    );

    // 2. `--format github` emits GitHub Actions workflow commands
    let gh_out = Command::new(sorark_bin())
        .args(["lint", example_dir.to_str().unwrap(), "--format", "github"])
        .output()
        .unwrap();
    let gh_stdout = String::from_utf8_lossy(&gh_out.stdout);
    assert!(
        gh_stdout.contains("::error file="),
        "Expected ::error workflow command, got: {gh_stdout}"
    );
    assert!(
        gh_stdout.contains("ARK-STOR-001"),
        "Expected ARK-STOR-001 in github output, got: {gh_stdout}"
    );

    // 3. `sorark rules --explain ARK-STOR-005` prints vulnerable and remediated examples
    let explain_out = Command::new(sorark_bin())
        .args(["rules", "--explain", "ARK-STOR-005"])
        .output()
        .unwrap();
    assert_eq!(explain_out.status.code(), Some(0));
    let explain_stdout = String::from_utf8_lossy(&explain_out.stdout);
    assert!(explain_stdout.contains("ARK-STOR-005"));
    assert!(explain_stdout.contains("Vulnerable Example:"));
    assert!(explain_stdout.contains("Remediated Example:"));

    // 4. `sorark lint --sep41` flags missing SEP-41 token interface entrypoints on a non-token contract
    let sep41_out = Command::new(sorark_bin())
        .args([
            "lint",
            workspace_root()
                .join("examples/upgrade-v1")
                .to_str()
                .unwrap(),
            "--sep41",
        ])
        .output()
        .unwrap();
    assert_eq!(sep41_out.status.code(), Some(1));
    let sep41_stdout = String::from_utf8_lossy(&sep41_out.stdout);
    assert!(
        sep41_stdout.contains("ARK-SEP-041"),
        "Expected ARK-SEP-041 diagnostics, got: {sep41_stdout}"
    );

    // 5. `sorark --deny-warnings lint examples/sep41-token --sep41` passes with 0 errors and 0 warnings
    let sep41_pass = Command::new(sorark_bin())
        .args([
            "--deny-warnings",
            "lint",
            workspace_root()
                .join("examples/sep41-token")
                .to_str()
                .unwrap(),
            "--sep41",
        ])
        .output()
        .unwrap();
    let sep41_pass_stdout = String::from_utf8_lossy(&sep41_pass.stdout);
    assert_eq!(
        sep41_pass.status.code(),
        Some(0),
        "sep41-token failed lint: {sep41_pass_stdout}"
    );

    // 6. `sorark lint --suggest-patch` emits a unified diff patch for ARK-STOR-002
    let patch_out = Command::new(sorark_bin())
        .args(["lint", example_dir.to_str().unwrap(), "--suggest-patch"])
        .output()
        .unwrap();
    let patch_stdout = String::from_utf8_lossy(&patch_out.stdout);
    assert!(
        patch_stdout.contains("+++ b/") && patch_stdout.contains("+env.storage()."),
        "Expected unified diff patch in stdout, got: {patch_stdout}"
    );

    // 7. `sorark lint --suggest-patch` on a file with ARK-UPG-001 emits a require_auth guard patch
    let tmp_upg = tempfile::tempdir().unwrap();
    let upg_src = tmp_upg.path().join("lib.rs");
    std::fs::write(
        &upg_src,
        r#"
use soroban_sdk::{contract, contractimpl, Env, BytesN};
#[contract]
pub struct UpgContract;
#[contractimpl]
impl UpgContract {
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }
}
"#,
    )
    .unwrap();
    let upg_patch_out = Command::new(sorark_bin())
        .args(["lint", tmp_upg.path().to_str().unwrap(), "--suggest-patch"])
        .output()
        .unwrap();
    let upg_patch_stdout = String::from_utf8_lossy(&upg_patch_out.stdout);
    assert!(
        upg_patch_stdout.contains("require_auth"),
        "Expected require_auth guard in ARK-UPG-001 patch, got: {upg_patch_stdout}"
    );
}

#[test]
fn cli_diff_supports_git_revisions_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();

    let run_git = |args: &[&str]| {
        let status = Command::new("git")
            .current_dir(repo)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    };

    run_git(&["init"]);
    run_git(&["config", "user.email", "test@sorark.dev"]);
    run_git(&["config", "user.name", "SORARK Test"]);

    std::fs::write(
        repo.join("lib.rs"),
        r#"
        use soroban_sdk::{contracttype, Address};
        #[contracttype]
        pub struct Position {
            pub owner: Address,
            pub shares: i128,
        }
        "#,
    )
    .unwrap();
    run_git(&["add", "lib.rs"]);
    run_git(&["commit", "-m", "v1 baseline"]);

    std::fs::write(
        repo.join("lib.rs"),
        r#"
        use soroban_sdk::{contracttype, Address};
        #[contracttype]
        pub struct Position {
            pub owner: Address,
            pub locked_shares: u64,
        }
        "#,
    )
    .unwrap();
    run_git(&["add", "lib.rs"]);
    run_git(&["commit", "-m", "v2 breaking storage change"]);

    let diff_out = Command::new(sorark_bin())
        .args([
            "diff",
            "--old-rev",
            "HEAD~1",
            "--new-rev",
            "HEAD",
            "--path",
            repo.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&diff_out.stdout);
    assert_eq!(diff_out.status.code(), Some(1), "stdout: {stdout}");
    assert!(
        stdout.contains("ARK-DIFF-001"),
        "Expected ARK-DIFF-001 from git revision diff, got: {stdout}"
    );
}

// Issue #24: --profile flag for `sorark init`
#[test]
fn cli_init_profile_balanced_emits_default_template() {
    let tmp = tempfile::tempdir().unwrap();
    let out_path = tmp.path().join("sorark.toml");

    let status = Command::new(sorark_bin())
        .args([
            "init",
            "--output",
            out_path.to_str().unwrap(),
            "--profile",
            "balanced",
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let content = std::fs::read_to_string(&out_path).unwrap();
    assert!(
        content.contains("fail_on_warnings = false"),
        "balanced template should have fail_on_warnings = false: {content}"
    );
    assert!(
        !content.contains("fail_on_warnings = true"),
        "balanced template should not have fail_on_warnings = true: {content}"
    );
}

#[test]
fn cli_init_profile_strict_emits_strict_template() {
    let tmp = tempfile::tempdir().unwrap();
    let out_path = tmp.path().join("sorark.toml");

    let status = Command::new(sorark_bin())
        .args([
            "init",
            "--output",
            out_path.to_str().unwrap(),
            "--profile",
            "strict",
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let content = std::fs::read_to_string(&out_path).unwrap();
    assert!(
        content.contains("fail_on_warnings = true"),
        "strict template should have fail_on_warnings = true: {content}"
    );
    assert!(
        content.contains("[rules.ARK-STOR-002]"),
        "strict template should contain ARK-STOR-002 rule override: {content}"
    );
    assert!(
        content.contains("[rules.ARK-STOR-006]"),
        "strict template should contain ARK-STOR-006 rule override: {content}"
    );
}

// Issue #25: --exclude flag for `sorark lint`
#[test]
fn cli_lint_exclude_skips_matching_subdirectory() {
    let tmp = tempfile::tempdir().unwrap();

    // Create a subdir with a file containing a known bad pattern
    let excluded_dir = tmp.path().join("bad_subdir");
    std::fs::create_dir_all(&excluded_dir).unwrap();
    std::fs::write(
        excluded_dir.join("lib.rs"),
        r#"
        use soroban_sdk::{contracttype, Env};
        #[contracttype]
        pub enum DataKey { Counter }
        pub fn store(env: Env) {
            env.storage().instance().set(&DataKey::Counter, &0u64);
        }
        "#,
    )
    .unwrap();

    // Without --exclude the scan includes the subdir and may produce diagnostics;
    // with --exclude bad_subdir it should return 0 (the subdir is skipped).
    let excl_out = Command::new(sorark_bin())
        .args([
            "lint",
            tmp.path().to_str().unwrap(),
            "--exclude",
            "bad_subdir",
        ])
        .output()
        .unwrap();
    // Exit 0 because the offending directory was excluded
    assert_eq!(
        excl_out.status.code(),
        Some(0),
        "expected clean exit when offending dir is excluded: {}",
        String::from_utf8_lossy(&excl_out.stdout)
    );
}

// Issue #26: --fail-on-severity global flag
#[test]
fn cli_fail_on_severity_info_exits_nonzero_on_any_diagnostic() {
    let example_dir = workspace_root().join("examples/vulnerable-vault");

    let out = Command::new(sorark_bin())
        .args([
            "--fail-on-severity",
            "info",
            "lint",
            example_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "--fail-on-severity info should exit 1 when diagnostics exist: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn cli_fail_on_severity_warning_behaves_like_deny_warnings() {
    let example_dir = workspace_root().join("examples/vulnerable-vault");

    let deny_out = Command::new(sorark_bin())
        .args(["--deny-warnings", "lint", example_dir.to_str().unwrap()])
        .output()
        .unwrap();

    let sev_out = Command::new(sorark_bin())
        .args([
            "--fail-on-severity",
            "warning",
            "lint",
            example_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert_eq!(
        deny_out.status.code(),
        sev_out.status.code(),
        "--fail-on-severity warning and --deny-warnings should produce the same exit code"
    );
}

#[test]
fn cli_deny_warnings_flag_still_works() {
    let example_dir = workspace_root().join("examples/vulnerable-vault");

    let out = Command::new(sorark_bin())
        .args(["--deny-warnings", "lint", example_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "--deny-warnings should exit 1 when warnings exist: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

// Issue #27: WASM metrics in `sorark inspect --format markdown`
#[test]
fn cli_inspect_markdown_surfaces_wasm_metrics() {
    let tmp = tempfile::tempdir().unwrap();
    let wasm_path = tmp.path().join("test.wasm");

    let spec_entry = ScSpecEntry::UdtStructV0(ScSpecUdtStructV0 {
        doc: StringM::default(),
        lib: StringM::default(),
        name: StringM::try_from("Vault").unwrap(),
        fields: VecM::try_from(vec![ScSpecUdtStructFieldV0 {
            doc: StringM::default(),
            name: StringM::try_from("balance").unwrap(),
            type_: ScSpecTypeDef::I128,
        }])
        .unwrap(),
    });

    std::fs::write(
        &wasm_path,
        encode_soroban_wasm_with_specs(22, &[spec_entry]).unwrap(),
    )
    .unwrap();

    let md_out = Command::new(sorark_bin())
        .args([
            "inspect",
            wasm_path.to_str().unwrap(),
            "--format",
            "markdown",
        ])
        .output()
        .unwrap();
    assert_eq!(md_out.status.code(), Some(0));
    let md = String::from_utf8_lossy(&md_out.stdout);

    assert!(
        md.contains("Initial Memory Pages"),
        "markdown inspect should contain 'Initial Memory Pages': {md}"
    );
    assert!(
        md.contains("**Exports**"),
        "markdown inspect should contain '**Exports**': {md}"
    );
    assert!(
        md.contains("**Host Imports**"),
        "markdown inspect should contain '**Host Imports**': {md}"
    );
}

#[test]
fn cli_inspect_text_surfaces_wasm_metrics() {
    let tmp = tempfile::tempdir().unwrap();
    let wasm_path = tmp.path().join("test2.wasm");

    let spec_entry = ScSpecEntry::UdtStructV0(ScSpecUdtStructV0 {
        doc: StringM::default(),
        lib: StringM::default(),
        name: StringM::try_from("Token").unwrap(),
        fields: VecM::try_from(vec![ScSpecUdtStructFieldV0 {
            doc: StringM::default(),
            name: StringM::try_from("amount").unwrap(),
            type_: ScSpecTypeDef::U64,
        }])
        .unwrap(),
    });

    std::fs::write(
        &wasm_path,
        encode_soroban_wasm_with_specs(22, &[spec_entry]).unwrap(),
    )
    .unwrap();

    let txt_out = Command::new(sorark_bin())
        .args(["inspect", wasm_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(txt_out.status.code(), Some(0));
    let txt = String::from_utf8_lossy(&txt_out.stdout);

    assert!(
        txt.contains("Initial Memory Pages:"),
        "text inspect should contain 'Initial Memory Pages:': {txt}"
    );
    assert!(
        txt.contains("Exports:"),
        "text inspect should contain 'Exports:': {txt}"
    );
    assert!(
        txt.contains("Host Imports:"),
        "text inspect should contain 'Host Imports:': {txt}"
    );
}

#[test]
fn rules_explain_ark_diff_006_output_is_accurate() {
    let out = Command::new(sorark_bin())
        .args(["rules", "--explain", "ARK-DIFF-006"])
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0), "rules --explain should exit 0");

    let stdout = String::from_utf8_lossy(&out.stdout);

    assert!(
        stdout.contains("ARK-DIFF-006"),
        "explain output must include the rule ID: {stdout}"
    );
    assert!(
        stdout.contains("Vulnerable Example:"),
        "explain output must include a Vulnerable Example section: {stdout}"
    );
    assert!(
        stdout.contains("Remediated Example:"),
        "explain output must include a Remediated Example section: {stdout}"
    );
    assert!(
        stdout.contains("contractevent"),
        "explain output must reference #[contractevent] from the rule description: {stdout}"
    );
    assert!(
        stdout.contains("DepositEvent"),
        "explain output must include the DepositEvent example from the catalog: {stdout}"
    );
}


fn minimal_wasm_no_sections() -> Vec<u8> {
    // valid wasm header only; missing contractspecv0/contractenvmetav0 and tiny
    vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
}

#[test]
fn cli_rules_explain_ark_wasm_001_matches_implementation() {
    let out = Command::new(sorark_bin())
        .args(["rules", "--explain", "ARK-WASM-001"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    // must match catalog/implementation facts
    assert!(stdout.contains("ARK-WASM-001"), "{stdout}");
    assert!(stdout.contains("WASM Binary Ledger Size Budget & SEP-0048 Metadata Check"), "{stdout}");
    assert!(stdout.contains("64 KiB"), "{stdout}");
    assert!(stdout.contains("48 KiB"), "{stdout}");
    assert!(stdout.contains("contractspecv0"), "{stdout}");
    assert!(stdout.contains("contractenvmetav0"), "{stdout}");
    assert!(stdout.contains("opt-level = \"z\""), "{stdout}");
    assert!(stdout.contains("lto = true"), "{stdout}");
    assert!(stdout.contains("strip = \"symbols\""), "{stdout}");
    // remediation aligned with budget.rs help
    assert!(stdout.contains("stellar contract build"), "{stdout}");
}

#[test]
fn cli_lint_wasm_sarif_reports_ark_wasm_001() {
    let tmp = tempfile::tempdir().unwrap();
    let wasm_path = tmp.path().join("tiny.wasm");
    std::fs::write(&wasm_path, minimal_wasm_no_sections()).unwrap();

    // config to force size error deterministically
    let cfg_path = tmp.path().join("sorark.toml");
    std::fs::write(&cfg_path, "wasm_max_bytes = 1\nwasm_warn_bytes = 0\n").unwrap();

    let out = Command::new(sorark_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "lint",
            wasm_path.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let wasm001: Vec<_> = results.iter().filter(|r| r["ruleId"] == "ARK-WASM-001").collect();
    assert!(!wasm001.is_empty(), "results: {results:?}");
    // level/message/location present
    let first = &wasm001[0];
    assert!(first["level"].is_string());
    assert!(first["message"]["text"].as_str().unwrap().contains("Remediation:"));
    let loc = &first["locations"][0]["physicalLocation"];
    assert!(loc["artifactLocation"]["uri"].as_str().unwrap().ends_with("tiny.wasm"));
    assert_eq!(loc["region"]["startLine"], 1);
    assert_eq!(loc["region"]["startColumn"], 1);
    // rule descriptor present in driver
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["id"] == "ARK-WASM-001"));
}

#[test]
fn cli_lint_wasm_respects_disabled_rules_and_severity_override_for_ark_wasm_001() {
    let tmp = tempfile::tempdir().unwrap();
    let wasm_path = tmp.path().join("tiny.wasm");
    std::fs::write(&wasm_path, minimal_wasm_no_sections()).unwrap();

    // disabled
    let cfg_disabled = tmp.path().join("disabled.toml");
    std::fs::write(
        &cfg_disabled,
        "wasm_max_bytes = 1\nwasm_warn_bytes = 0\ndisabled_rules = [\"ARK-WASM-001\"]\n",
    )
    .unwrap();
    let out = Command::new(sorark_bin())
        .args(["--config", cfg_disabled.to_str().unwrap(), "lint", wasm_path.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    // no ARK-WASM-001 diagnostics => success (no other rules fire on this wasm)
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let diags = json["diagnostics"].as_array().unwrap();
    assert!(diags.iter().all(|d| d["rule_id"] != "ARK-WASM-001"), "diags: {diags:?}");
    assert_eq!(out.status.code(), Some(0), "stdout: {}", String::from_utf8_lossy(&out.stdout));

    // severity override: missing sections become errors (size under thresholds)
    let cfg_override = tmp.path().join("override.toml");
    std::fs::write(
        &cfg_override,
        "wasm_max_bytes = 100000\nwasm_warn_bytes = 100000\n[rules.ARK-WASM-001]\nseverity = \"error\"\n",
    )
    .unwrap();
    let out2 = Command::new(sorark_bin())
        .args(["--config", cfg_override.to_str().unwrap(), "lint", wasm_path.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(1));
    let json2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    let diags2: Vec<_> = json2["diagnostics"].as_array().unwrap().iter().filter(|d| d["rule_id"] == "ARK-WASM-001").collect();
    assert!(!diags2.is_empty());
    assert!(diags2.iter().all(|d| d["severity"] == "error"), "diags2: {diags2:?}");
}

#[test]
fn cli_lint_wasm_json_snapshot_for_ark_wasm_001() {
    let tmp = tempfile::tempdir().unwrap();
    let wasm_path = tmp.path().join("tiny.wasm");
    std::fs::write(&wasm_path, minimal_wasm_no_sections()).unwrap();
    let cfg_path = tmp.path().join("sorark.toml");
    std::fs::write(&cfg_path, "wasm_max_bytes = 1\nwasm_warn_bytes = 0\n").unwrap();

    let out = Command::new(sorark_bin())
        .args([
            "--config", cfg_path.to_str().unwrap(),
            "lint", wasm_path.to_str().unwrap(),
            "--format", "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["schema_version"], "1.0.0");
    assert_eq!(report["tool"], "sorark");

    let diagnostics = report["diagnostics"].as_array().unwrap();
    let mut wasm001: Vec<serde_json::Value> = diagnostics
        .iter()
        .filter(|d| d["rule_id"] == "ARK-WASM-001")
        .cloned()
        .collect();
    // normalize path to basename for stable snapshot
    for d in &mut wasm001 {
        let file = d.get("span").and_then(|s| s.get("file")).and_then(|v| v.as_str()).map(|s| s.to_string());
        if let Some(file) = file {
            let base = std::path::Path::new(&file).file_name().unwrap().to_str().unwrap().to_string();
            if let Some(span) = d.get_mut("span") {
                span["file"] = serde_json::Value::String(base.clone());
            }
            if let Some(msg) = d.get("message").and_then(|v| v.as_str()).map(|s| s.to_string()) {
                d["message"] = serde_json::Value::String(msg.replace(&file, &base));
            }
        }
    }
    // stable order by title then message
    wasm001.sort_by(|a,b| {
        let ka = (a["title"].as_str().unwrap_or(""), a["message"].as_str().unwrap_or(""));
        let kb = (b["title"].as_str().unwrap_or(""), b["message"].as_str().unwrap_or(""));
        ka.cmp(&kb)
    });

    let actual = serde_json::to_string_pretty(&wasm001).unwrap() + "\n";
    let expected = include_str!("snapshots/ark-wasm-001.json");
    assert_eq!(actual, expected, "ARK-WASM-001 JSON snapshot changed; update if intended");
}

#[test]
fn rules_explain_ark_sep_041_output_matches_implementation() {
    let out = Command::new(sorark_bin())
        .args(["rules", "--explain", "ARK-SEP-041"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "rules --explain should exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);

    assert!(stdout.contains("ARK-SEP-041"), "{stdout}");
    assert!(stdout.contains("SEP-41"), "{stdout}");
    // All 10 TokenInterface entrypoints enforced by the checker are listed.
    for method in [
        "allowance",
        "approve",
        "balance",
        "transfer",
        "transfer_from",
        "burn",
        "burn_from",
        "decimals",
        "name",
        "symbol",
    ] {
        assert!(
            stdout.contains(method),
            "explain output must list the `{method}` entrypoint: {stdout}"
        );
    }
    // The warning-level event check and the recommended fix are described.
    assert!(stdout.contains("#[contractevent]"), "{stdout}");
    assert!(stdout.contains("TokenInterface"), "{stdout}");
    // Examples come from the catalog: a mistyped `balance` and a conformant one.
    assert!(stdout.contains("Vulnerable Example:"), "{stdout}");
    assert!(stdout.contains("Remediated Example:"), "{stdout}");
    assert!(stdout.contains("-> u64"), "{stdout}");
    assert!(stdout.contains("-> i128"), "{stdout}");
}

#[test]
fn cli_lint_sep41_sarif_reports_rule_id_level_message_and_location() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("lib.rs"),
        r#"
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Token;
#[contractimpl]
impl Token {
    pub fn balance(env: Env, id: Address) -> u64 {
        0
    }
}
"#,
    )
    .unwrap();

    let out = Command::new(sorark_bin())
        .args([
            "lint",
            tmp.path().to_str().unwrap(),
            "--sep41",
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");

    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let sep41: Vec<_> = results
        .iter()
        .filter(|r| r["ruleId"] == "ARK-SEP-041")
        .collect();
    // `balance` is mistyped and the other 9 entrypoints are missing (errors);
    // the transfer, approve and burn events are missing (warnings).
    let errors: Vec<_> = sep41.iter().filter(|r| r["level"] == "error").collect();
    let warnings: Vec<_> = sep41.iter().filter(|r| r["level"] == "warning").collect();
    assert_eq!(errors.len(), 10, "results: {sep41:?}");
    assert_eq!(warnings.len(), 3, "results: {sep41:?}");
    assert!(sep41.iter().all(|r| r["message"]["text"]
        .as_str()
        .unwrap()
        .contains("Remediation:")));

    // Mistyped entrypoint: message names the mismatch and the location points at the source file.
    let mismatch = errors
        .iter()
        .find(|r| {
            r["message"]["text"]
                .as_str()
                .unwrap()
                .contains("does not match the SEP-41 specification")
        })
        .unwrap_or_else(|| panic!("no mismatch result in {errors:?}"));
    let loc = &mismatch["locations"][0]["physicalLocation"];
    assert!(loc["artifactLocation"]["uri"]
        .as_str()
        .unwrap()
        .ends_with("lib.rs"));
    assert!(loc["region"]["startLine"].as_u64().unwrap() >= 1);
    assert!(loc["region"]["startColumn"].as_u64().unwrap() >= 1);

    // Missing entrypoint and missing event messages.
    assert!(errors.iter().any(|r| r["message"]["text"]
        .as_str()
        .unwrap()
        .contains("missing required Stellar SEP-41 token entrypoint `transfer(")));
    assert!(warnings.iter().any(|r| r["message"]["text"]
        .as_str()
        .unwrap()
        .contains("required SEP-41 `transfer` event")));

    // The driver advertises the rule with its default level.
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    let descriptor = rules.iter().find(|r| r["id"] == "ARK-SEP-041").unwrap();
    assert_eq!(descriptor["defaultConfiguration"]["level"], "error");
}

