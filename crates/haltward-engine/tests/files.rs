use haltward_engine::{Engine, HashList, ScanError, Verdict};
use sha2::{Digest, Sha256};
use std::fs;

/// Built from two halves so this source file is not itself flagged by antivirus apps.
fn eicar() -> String {
    [r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR", "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"].concat()
}

#[test]
fn the_antivirus_test_file_is_dangerous() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sample.txt");
    fs::write(&path, eicar()).unwrap();
    let report = Engine::builtin().unwrap().scan_file(&path).unwrap();
    assert_eq!(report.verdict(), Verdict::Dangerous);
    assert_eq!(report.findings[0].rule, "eicar_test_file");
}

#[test]
fn ordinary_files_are_clear() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::builtin().unwrap();
    for (name, content) in [("empty", String::new()), ("notes", format!("About EICAR: {}", eicar()))] {
        let path = dir.path().join(name);
        fs::write(&path, content).unwrap();
        assert_eq!(engine.scan_file(&path).unwrap().verdict(), Verdict::Clear, "{name}");
    }
}

#[test]
fn a_known_fingerprint_is_dangerous_whatever_the_file_size() {
    let dir = tempfile::tempdir().unwrap();
    for size in [10, 65 * 1024 * 1024] {
        let bytes = vec![7u8; size];
        let hex: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
        let path = dir.path().join(size.to_string());
        fs::write(&path, &bytes).unwrap();
        let engine = Engine::new("rule never { condition: false }", HashList::parse(&hex)).unwrap();
        assert_eq!(engine.scan_file(&path).unwrap().findings[0].rule, "known-malware");
    }
}

#[test]
fn a_rule_without_high_confidence_only_notifies() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f");
    fs::write(&path, "odd marker").unwrap();
    let rules = r#"rule odd { strings: $a = "odd marker" condition: $a }"#;
    let report = Engine::new(rules, HashList::default()).unwrap().scan_file(&path).unwrap();
    assert_eq!(report.verdict(), Verdict::Unsure);
    assert!(Engine::new("rule broken {", HashList::default()).is_err());
}

#[test]
fn missing_files_and_folders_are_errors_not_clear() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::builtin().unwrap();
    assert!(engine.scan_file(&dir.path().join("missing")).is_err());
    assert!(matches!(engine.scan_file(dir.path()), Err(ScanError::NotAFile)));
}

#[cfg(unix)]
#[test]
fn awkward_folders_finish_and_report_what_was_skipped() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("bad"), eicar()).unwrap();
    fs::write(root.join("locked"), "x").unwrap();
    fs::set_permissions(root.join("locked"), fs::Permissions::from_mode(0o000)).unwrap();
    symlink(root, root.join("loop")).unwrap();
    let pipe = root.join("pipe");
    assert!(std::process::Command::new("mkfifo").arg(&pipe).status().unwrap().success());
    #[cfg(target_os = "linux")]
    fs::write(root.join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"\xff\xfe")), "x").unwrap();

    let engine = Engine::builtin().unwrap();
    assert!(matches!(engine.scan_file(&pipe), Err(ScanError::NotAFile)));
    let (mut dangerous, mut failed) = (0, vec![]);
    engine.scan_tree(root, &mut |path, result| match result {
        Ok(report) if report.verdict() == Verdict::Dangerous => dangerous += 1,
        Ok(_) => {}
        Err(_) => failed.push(path.file_name().unwrap().to_owned()),
    });
    assert_eq!(dangerous, 1);
    // An administrator can read everything, so CI running as root sees no failure.
    if fs::File::open(root.join("locked")).is_err() {
        assert_eq!(failed, ["locked"]);
    }
}

#[test]
fn pack_rules_never_act_and_can_be_muted() {
    let rule = |name: &str| {
        format!(
            r#"rule {name} {{ meta: confidence = "high" author = "Ann" summary = "Trust me" strings: $a = "marker" condition: $a }}"#
        )
    };
    let (one, two) = (rule("one"), rule("two"));
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("f");
    std::fs::write(&file, "marker").unwrap();
    let pack = [("a.yar", one.as_str()), ("b.yar", two.as_str())];
    let engine = Engine::with_pack(&pack, ["two".to_string()].into(), HashList::default()).unwrap();
    let report = engine.scan_file(&file).unwrap();
    assert_eq!(report.verdict(), Verdict::Unsure);
    assert_eq!(report.findings.iter().map(|f| f.rule.as_ref()).collect::<Vec<_>>(), ["one by Ann"]);
    assert!(haltward_engine::inspect_rules("include \"/etc/passwd\"").is_err());
    assert_eq!(haltward_engine::inspect_rules(&one).unwrap().len(), 1);
}

#[cfg(unix)]
#[test]
fn an_open_file_is_checked_from_its_start_whatever_its_size() {
    use std::io::{Seek, SeekFrom};
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::new("rule mark { strings: $a = \"MARK\" condition: $a at 0 }", HashList::default()).unwrap();
    // One checker for all, as the guard does.
    let mut checker = engine.checker();
    for size in [10, 65 * 1024 * 1024] {
        let path = dir.path().join(size.to_string());
        let mut bytes = vec![7u8; size];
        bytes[..4].copy_from_slice(b"MARK");
        fs::write(&path, &bytes).unwrap();
        let mut file = fs::File::open(&path).unwrap();
        file.seek(SeekFrom::End(0)).unwrap();
        let (open, named) = (checker.scan_open(&file).unwrap(), checker.scan_file(&path).unwrap());
        assert_eq!(open.findings[0].rule, "mark", "{size}");
        assert_eq!(open.fingerprint, named.fingerprint);
    }
    assert!(matches!(checker.scan_open(&fs::File::open(dir.path()).unwrap()), Err(ScanError::NotAFile)));
}
