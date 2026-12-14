use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_TEMPORARY: AtomicUsize = AtomicUsize::new(0);

fn temporary() -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "pithos-cli-keypair-{}-{}",
        std::process::id(),
        NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir(&path).unwrap();
    path
}

fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pithos"))
}

#[test]
fn keypair_private_file_is_created_with_mode_0600() {
    let temporary = temporary();
    let output = command()
        .arg("--output")
        .arg(&temporary)
        .arg("keypair")
        .arg("--prefix")
        .arg("secure")
        .output()
        .unwrap();

    assert!(output.status.success(), "{:?}", output.stderr);
    let mode = fs::metadata(temporary.join("secure.sec.pem"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let _ = fs::remove_dir_all(temporary);
}

#[test]
fn keypair_rejects_escaping_prefix_before_writing() {
    let temporary = temporary();
    let output_directory = temporary.join("keys");
    fs::create_dir(&output_directory).unwrap();
    let output = command()
        .arg("--output")
        .arg(&output_directory)
        .arg("keypair")
        .arg("--prefix")
        .arg("../escaped")
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(!temporary.join("escaped.sec.pem").exists());
    assert!(!temporary.join("escaped.pub.pem").exists());
    let _ = fs::remove_dir_all(temporary);
}

#[test]
fn keypair_writes_a_combined_no_clobber_file_with_private_permissions() {
    let temporary = temporary();
    let output_path = temporary.join("combined.pem");
    let output = command()
        .arg("--output")
        .arg(&output_path)
        .arg("keypair")
        .output()
        .unwrap();

    assert!(output.status.success(), "{:?}", output.stderr);
    let bytes = fs::read(&output_path).unwrap();
    let pem = String::from_utf8(bytes).unwrap();
    assert!(pem.contains("BEGIN PRIVATE KEY"));
    assert!(pem.contains("BEGIN PUBLIC KEY"));
    assert_eq!(
        fs::metadata(&output_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    fs::write(&output_path, b"unchanged").unwrap();
    let collision = command()
        .arg("--output")
        .arg(&output_path)
        .arg("keypair")
        .output()
        .unwrap();
    assert!(!collision.status.success());
    assert_eq!(fs::read(&output_path).unwrap(), b"unchanged");
    let _ = fs::remove_dir_all(temporary);
}

#[test]
fn keypair_does_not_follow_an_existing_private_key_symlink() {
    let temporary = temporary();
    let output_directory = temporary.join("keys");
    fs::create_dir(&output_directory).unwrap();
    let victim = temporary.join("victim");
    fs::write(&victim, b"unchanged").unwrap();
    symlink(&victim, output_directory.join("secure.sec.pem")).unwrap();

    let output = command()
        .arg("--output")
        .arg(&output_directory)
        .arg("keypair")
        .arg("--prefix")
        .arg("secure")
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert_eq!(fs::read(&victim).unwrap(), b"unchanged");
    let _ = fs::remove_dir_all(temporary);
}

#[test]
fn post_quantum_keypair_creates_and_reads_a_hybrid_archive() {
    let temporary = temporary();
    let keypair = command()
        .arg("--output")
        .arg(&temporary)
        .arg("keypair")
        .arg("--post-quantum")
        .arg("--prefix")
        .arg("hybrid")
        .output()
        .unwrap();
    assert!(keypair.status.success(), "{:?}", keypair.stderr);
    let private = temporary.join("hybrid.sec.pem");
    let public = temporary.join("hybrid.pub.pem");
    let private_pem = fs::read_to_string(&private).unwrap();
    assert_eq!(private_pem.matches("BEGIN PRIVATE KEY").count(), 2);
    assert_eq!(
        fs::read_to_string(&public)
            .unwrap()
            .matches("BEGIN PUBLIC KEY")
            .count(),
        2
    );

    let input = temporary.join("input.txt");
    fs::write(&input, b"hybrid input").unwrap();
    let archive = temporary.join("hybrid.pith");
    let create = command()
        .arg("--secret-key")
        .arg(&private)
        .arg("--public-keys")
        .arg(&public)
        .arg("--output")
        .arg(&archive)
        .arg("create")
        .arg(&input)
        .output()
        .unwrap();
    assert!(create.status.success(), "{:?}", create.stderr);
    let read = command()
        .arg("--secret-key")
        .arg(&private)
        .arg("read")
        .arg("data")
        .arg(&archive)
        .arg("input.txt")
        .output()
        .unwrap();
    assert!(read.status.success(), "{:?}", read.stderr);
    assert_eq!(read.stdout, b"hybrid input");
    let _ = fs::remove_dir_all(temporary);
}
