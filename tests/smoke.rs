use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_shld"))
        .args(args)
        .output()
        .expect("shld starts")
}

#[test]
fn version_prints_name_and_version() {
    let out = run(&["--version"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"shld 0.0.0\n");
    assert_eq!(out.stderr, b"");
}

#[test]
fn unknown_use_fails() {
    let out = run(&[]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(out.stdout, b"");
    assert_eq!(out.stderr, b"usage: shld [options] [user@]host [command]\n");
}
