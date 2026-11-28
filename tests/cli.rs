use assert_cmd::Command;
use predicates::prelude::*;

#[test]
fn help_lists_all_options() {
    Command::cargo_bin("aws-sigv4-proxy")
        .unwrap()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("--forward-to"))
        .stdout(predicate::str::contains("--assume-role"))
        .stdout(predicate::str::contains("--signature-lifetime"))
        .stdout(predicate::str::contains("--request-id-header"));
}

#[test]
fn version_matches_package_version() {
    Command::cargo_bin("aws-sigv4-proxy")
        .unwrap()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn forward_to_is_required() {
    Command::cargo_bin("aws-sigv4-proxy")
        .unwrap()
        .assert()
        .failure()
        .stderr(predicate::str::contains("--forward-to"));
}

#[test]
fn invalid_options_are_rejected() {
    let cases: [&[&str]; 5] = [
        &["--forward-to", "http://localhost", "--utility-port", "0"],
        &["--forward-to", "http://localhost", "--connect-timeout", "0"],
        &["--forward-to", "http://localhost", "--request-timeout", "3601"],
        &["--forward-to", "http://localhost", "--listen-on", "127.0.0.1:0"],
        &["--forward-to", "http://localhost", "--request-id-header", "bad header"],
    ];

    for args in cases {
        Command::cargo_bin("aws-sigv4-proxy")
            .unwrap()
            .args(args)
            .assert()
            .failure();
    }
}

#[test]
fn certificate_and_key_are_required_together() {
    for option in ["--cert", "--key"] {
        Command::cargo_bin("aws-sigv4-proxy")
            .unwrap()
            .args(["--forward-to", "http://localhost", option, "file.pem"])
            .assert()
            .failure();
    }
}
