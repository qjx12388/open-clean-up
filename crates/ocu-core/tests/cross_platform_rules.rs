//! Cross-platform smoke & safety-policy tests for `ocu-core` (runs on macOS, Linux, Windows).

use ocu_core::config::AppConfig;
use ocu_core::maintenance::{MaintenanceAction, run_doctor, run_maintenance};
use ocu_core::rules::{builtin_rule_declared_paths, builtin_rules};
use ocu_safety::PolicyRoots;
use std::collections::HashSet;

#[test]
fn builtin_rules_non_empty_unique_and_safe() {
    let rules = builtin_rules();
    assert!(!rules.is_empty(), "builtin_rules() must not be empty");
    let mut ids = HashSet::new();
    for rule in &rules {
        assert!(ids.insert(rule.id), "duplicate rule id: {}", rule.id);
    }

    let declared = builtin_rule_declared_paths();
    assert!(!declared.is_empty());
    let forbidden_substrings = [
        ".ssh",
        ".gnupg",
        ".aws",
        "keychains",
        "cargo/bin",
        "cargo/credentials",
        "credentials",
        "cookies",
        "login data",
    ];
    for (rule_id, path) in declared {
        let lower = path.to_ascii_lowercase();
        for bad in forbidden_substrings {
            assert!(
                !lower.contains(bad),
                "rule {rule_id} must never declare forbidden path {path:?} (matched {bad})"
            );
        }
        // Guard against the XDG_DATA_HOME / LOCALAPPDATA root bugs!
        assert!(
            !lower.ends_with("$xdg_data_home (fallback ~/.local/share)"),
            "rule {rule_id} must include Trash/files suffix, got {path}"
        );
        assert!(
            !lower.ends_with("$localappdata (fallback ~/appdata/local)"),
            "rule {rule_id} must include Temp/cache suffix, got {path}"
        );
    }
}

#[test]
fn doctor_and_maintenance_dry_run_are_safe() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let roots = PolicyRoots::for_sandbox(tmp.path(), vec![]).expect("for_sandbox");
    let cfg = AppConfig::default();
    let doc = run_doctor(&roots, &cfg);
    assert!(!doc.platform.is_empty());
    assert!(!doc.arch.is_empty());

    let actions = MaintenanceAction::available_for_platform();
    assert!(!actions.is_empty());
    for action in actions {
        let res = run_maintenance(*action, false).expect("dry-run maintenance");
        assert!(!res.applied);
        assert!(res.success);
        assert!(!res.command.is_empty());
    }
}
