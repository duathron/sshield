//! Tests of the host key helper. A test that says "null control" runs the same steps with the good input and must see
//! the good result, so that a red test is red for the fault and not for the set-up.

use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink};
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use super::*;
use crate::pty::sys;

fn uid() -> u32 {
    sys::geteuid()
}

fn fp(c: char) -> String {
    format!("SHA256:{}", c.to_string().repeat(43))
}

fn os(text: &str) -> OsString {
    OsString::from(text)
}

/// Runs `body` in a thread and fails when it takes longer than `seconds` (a helper must never hold a login up).
fn within<T: Send + 'static>(seconds: u64, body: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(body());
    });
    rx.recv_timeout(Duration::from_secs(seconds))
        .unwrap_or_else(|_| panic!("no result within {seconds} s"))
}

/// A runtime directory as the tool makes it (name, mode) with the file of the helper in it; removed at the end.
struct Runtime {
    base: PathBuf,
    dir: PathBuf,
    file: PathBuf,
}

impl Runtime {
    fn new() -> Runtime {
        let base = crate::testdir::fresh("shl-hk-");
        let dir = base.join(format!("sshield-{}-abcdef12", uid()));
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.join(FILE_NAME);
        fs::write(&file, b"").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        Runtime { base, dir, file }
    }

    fn text(&self) -> String {
        fs::read_to_string(&self.file).unwrap()
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

/// The five values that `ssh` gives the helper: the file, `%I`, `%H`, `%t`, `%f`.
fn five(file: &Path, kind: &str, host: &str, key_type: &str, print: &str) -> Vec<OsString> {
    vec![
        file.as_os_str().to_owned(),
        os(kind),
        os(host),
        os(key_type),
        os(print),
    ]
}

fn good(file: &Path) -> Vec<OsString> {
    five(file, "HOSTNAME", "web01", "ssh-ed25519", &fp('A'))
}

fn good_line() -> String {
    format!("ssh-ed25519 {} web01\n", fp('A'))
}

fn mkfifo(path: &Path) {
    assert!(Command::new("mkfifo").arg(path).status().unwrap().success());
}

// --- the five values

#[test]
fn five_good_values_store_one_line_and_the_reader_gives_it_back() {
    let rt = Runtime::new();
    assert_eq!(store(&good(&rt.file), uid()), Ok(()));
    assert_eq!(rt.text(), good_line());
    let target = Target::new("web01", 22, None);
    assert_eq!(
        offered_as(&rt.file, &target, uid()),
        Some(Offered {
            key_type: "ssh-ed25519".to_string(),
            fingerprint: fp('A')
        })
    );
}

#[test]
fn a_call_that_is_not_exactly_five_values_of_the_right_shape_stores_nothing() {
    let rt = Runtime::new();
    // Null control: the good call is stored; every call below leaves exactly this text.
    assert_eq!(store(&good(&rt.file), uid()), Ok(()));
    let only = good_line();
    let f = &rt.file;
    let with = |kind: &str, host: &str, t: &str, p: &str| five(f, kind, host, t, p);
    let mut cases: Vec<(&str, Vec<OsString>, Skip)> = vec![
        ("no value", vec![], Skip::Count),
        ("four values", good(f)[..4].to_vec(), Skip::Count),
        (
            "six values (an alias with a blank splits in two)",
            {
                let mut six = good(f);
                six.push(os("b"));
                six
            },
            Skip::Count,
        ),
        (
            "the first call of ssh",
            with("ORDER", "web01", "NONE", "NONE"),
            Skip::Kind,
        ),
        (
            "kind in lower case",
            with("hostname", "web01", "ssh-ed25519", &fp('A')),
            Skip::Kind,
        ),
        (
            "kind with a blank",
            with("HOSTNAME ", "web01", "ssh-ed25519", &fp('A')),
            Skip::Kind,
        ),
        (
            "empty host",
            with("HOSTNAME", "", "ssh-ed25519", &fp('A')),
            Skip::Shape,
        ),
        (
            "host with a blank",
            with("HOSTNAME", "a b", "ssh-ed25519", &fp('A')),
            Skip::Shape,
        ),
        (
            "host with a line break (a forged line)",
            with("HOSTNAME", "a\nssh-rsa x y", "ssh-ed25519", &fp('A')),
            Skip::Shape,
        ),
        (
            "host with a tab",
            with("HOSTNAME", "a\tb", "ssh-ed25519", &fp('A')),
            Skip::Shape,
        ),
        (
            "host with an escape",
            with("HOSTNAME", "a\u{1b}[2J", "ssh-ed25519", &fp('A')),
            Skip::Shape,
        ),
        (
            "host that is not ASCII",
            with("HOSTNAME", "w\u{e9}b", "ssh-ed25519", &fp('A')),
            Skip::Shape,
        ),
        (
            "host of 256 bytes",
            with("HOSTNAME", &"h".repeat(256), "ssh-ed25519", &fp('A')),
            Skip::Shape,
        ),
        (
            "host that is not UTF-8",
            {
                let mut v = good(f);
                v[2] = OsString::from_vec(vec![0xff, 0xfe]);
                v
            },
            Skip::Shape,
        ),
        (
            "empty type",
            with("HOSTNAME", "web01", "", &fp('A')),
            Skip::Shape,
        ),
        (
            "type with a blank",
            with("HOSTNAME", "web01", "ssh ed25519", &fp('A')),
            Skip::Shape,
        ),
        (
            "type with a line break",
            with("HOSTNAME", "web01", "ssh-ed25519\n", &fp('A')),
            Skip::Shape,
        ),
        (
            "type of 65 bytes",
            with("HOSTNAME", "web01", &"t".repeat(65), &fp('A')),
            Skip::Shape,
        ),
        (
            "type that is only the suffix of a certificate",
            with("HOSTNAME", "web01", "-cert-v01@openssh.com", &fp('A')),
            Skip::Shape,
        ),
        (
            "fingerprint NONE",
            with("HOSTNAME", "web01", "ssh-ed25519", "NONE"),
            Skip::Shape,
        ),
        (
            "fingerprint one character short",
            with("HOSTNAME", "web01", "ssh-ed25519", &fp('A')[..49]),
            Skip::Shape,
        ),
        (
            "fingerprint one character long",
            with("HOSTNAME", "web01", "ssh-ed25519", &format!("{}A", fp('A'))),
            Skip::Shape,
        ),
        (
            "fingerprint with padding",
            with(
                "HOSTNAME",
                "web01",
                "ssh-ed25519",
                &format!("SHA256:{}=", "A".repeat(42)),
            ),
            Skip::Shape,
        ),
        (
            "fingerprint with MD5",
            with(
                "HOSTNAME",
                "web01",
                "ssh-ed25519",
                "MD5:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff",
            ),
            Skip::Shape,
        ),
        (
            "fingerprint with a second line inside",
            with(
                "HOSTNAME",
                "web01",
                "ssh-ed25519",
                &format!("{}\nssh-rsa {} evil", fp('A'), fp('B')),
            ),
            Skip::Shape,
        ),
    ];
    // A value that is not a known shape can still be a path problem: the path is judged after the values.
    cases.push((
        "good values, path outside",
        five(
            Path::new("/etc/hostkey"),
            "HOSTNAME",
            "web01",
            "ssh-ed25519",
            &fp('A'),
        ),
        Skip::Path,
    ));
    for (name, args, expected) in cases {
        assert_eq!(store(&args, uid()), Err(expected), "{name}");
        assert_eq!(rt.text(), only, "{name}: the file must stay as it was");
    }
}

#[test]
fn a_type_that_is_not_known_is_kept_as_its_own_type_and_a_certificate_is_its_base_type() {
    let rt = Runtime::new();
    let target = Target::new("web01", 22, None);
    let one = |kind: &str| {
        let f = OpenOptions::new().write(true).open(&rt.file).unwrap();
        f.set_len(0).unwrap();
        assert_eq!(
            store(&five(&rt.file, "HOSTNAME", "web01", kind, &fp('A')), uid()),
            Ok(()),
            "{kind}"
        );
        offered_as(&rt.file, &target, uid()).map(|o| o.key_type)
    };
    // Null control: a plain type comes back as it is.
    assert_eq!(one("ssh-ed25519").as_deref(), Some("ssh-ed25519"));
    for (given, base) in [
        ("ssh-ed25519-cert-v01@openssh.com", "ssh-ed25519"),
        ("ssh-rsa-cert-v01@openssh.com", "ssh-rsa"),
        ("ssh-dss-cert-v01@openssh.com", "ssh-dss"),
        (
            "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            "ecdsa-sha2-nistp256",
        ),
        (
            "sk-ssh-ed25519-cert-v01@openssh.com",
            "sk-ssh-ed25519@openssh.com",
        ),
        (
            "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
            "sk-ecdsa-sha2-nistp256@openssh.com",
        ),
        ("sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519@openssh.com"),
        // A type of the future: its own type, not one of the known ones, and not lost.
        ("ssh-future-9000", "ssh-future-9000"),
        ("ssh-future-9000-cert-v01@openssh.com", "ssh-future-9000"),
    ] {
        assert_eq!(one(given).as_deref(), Some(base), "{given}");
        assert_eq!(base_type(given), base, "{given}");
    }
    assert_ne!(base_type("ssh-future-9000"), base_type("ssh-ed25519"));
}

// --- the file

#[test]
fn only_the_file_of_a_runtime_directory_is_taken() {
    let rt = Runtime::new();
    // Null control.
    assert_eq!(store(&good(&rt.file), uid()), Ok(()));
    let only = good_line();
    let base = &rt.base;
    let mk = |dir: &str, mode: u32| {
        let d = base.join(dir);
        DirBuilder::new().mode(0o700).create(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(mode)).unwrap();
        fs::write(d.join(FILE_NAME), b"").unwrap();
        fs::set_permissions(d.join(FILE_NAME), fs::Permissions::from_mode(0o600)).unwrap();
        d
    };
    let me = uid();
    let mut bad: Vec<(&str, PathBuf)> = Vec::new();
    bad.push(("relative path", PathBuf::from(FILE_NAME)));
    bad.push(("no directory part", PathBuf::from("/hostkey")));
    let other = rt.dir.join("other");
    fs::write(&other, b"").unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).unwrap();
    bad.push(("another file name", other));
    bad.push((
        "a directory that is not named like a runtime directory",
        mk("sshield-x", 0o700).join(FILE_NAME),
    ));
    bad.push((
        "seven hex digits",
        mk(&format!("sshield-{me}-abcdef1"), 0o700).join(FILE_NAME),
    ));
    bad.push((
        "upper case hex",
        mk(&format!("sshield-{me}-ABCDEF13"), 0o700).join(FILE_NAME),
    ));
    bad.push((
        "another user in the name",
        mk(&format!("sshield-{}-abcdef12", me + 1), 0o700).join(FILE_NAME),
    ));
    bad.push((
        "a directory that others can write to",
        mk(&format!("sshield-{me}-00000001"), 0o770).join(FILE_NAME),
    ));
    bad.push((
        "a directory with a write bit for others only",
        mk(&format!("sshield-{me}-00000002"), 0o702).join(FILE_NAME),
    ));
    let link = base.join(format!("sshield-{me}-00000003"));
    symlink(&rt.dir, &link).unwrap();
    bad.push(("the directory is a link", link.join(FILE_NAME)));
    for (name, path) in bad {
        let args = five(&path, "HOSTNAME", "web01", "ssh-ed25519", &fp('A'));
        assert_eq!(store(&args, me), Err(Skip::Path), "{name}");
    }
    // Another user: the directory of the good one is not named for him, and is not his.
    assert_eq!(store(&good(&rt.file), me + 1), Err(Skip::Path));
    assert_eq!(rt.text(), only, "nothing reached the good file");
}

#[test]
fn a_relative_path_to_a_real_runtime_directory_is_refused_and_nothing_is_written() {
    let rt = Runtime::new();
    let me = uid();
    let name = format!("sshield-{me}-0badc0de");
    let folder = rt.base.join(&name);
    DirBuilder::new().mode(0o700).create(&folder).unwrap();
    let file = folder.join(FILE_NAME);
    fs::write(&file, b"").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let relative = PathBuf::from(&name).join(FILE_NAME);
    let base = rt.base.clone();
    let args = five(&relative, "HOSTNAME", "web01", "ssh-ed25519", &fp('A'));
    // Null control, in a process of its own (the working directory is the folder of the runtime directory): the same
    // file by its absolute path is written.
    let absolute = five(&file, "HOSTNAME", "web01", "ssh-ed25519", &fp('A'));
    let pid = crate::pty::support::in_child(move || {
        std::env::set_current_dir(&base).is_ok()
            && store(&args, me) == Err(Skip::Path)
            && fs::read(&relative).is_ok_and(|bytes| bytes.is_empty())
            && store(&absolute, me) == Ok(())
    });
    crate::pty::support::ok_child(pid);
    assert_eq!(fs::read_to_string(&file).unwrap(), good_line());
}

#[test]
fn a_file_that_is_missing_a_link_a_directory_or_a_pipe_is_refused_and_nothing_is_made() {
    let rt = Runtime::new();
    let dir = &rt.dir;
    // Missing: not made by the helper.
    let missing = dir.join("nothing-here");
    assert_eq!(
        store(
            &five(&missing, "HOSTNAME", "web01", "ssh-ed25519", &fp('A')),
            uid()
        ),
        Err(Skip::Path),
        "another name is refused first"
    );
    fs::remove_file(&rt.file).unwrap();
    assert_eq!(store(&good(&rt.file), uid()), Err(Skip::Open));
    assert!(!rt.file.exists(), "the helper never makes the file");
    // A link, even one that leads to a good file.
    let target = rt.base.join("elsewhere");
    fs::write(&target, b"").unwrap();
    symlink(&target, &rt.file).unwrap();
    assert_eq!(store(&good(&rt.file), uid()), Err(Skip::Open));
    assert_eq!(
        fs::read(&target).unwrap(),
        b"",
        "nothing was written through the link"
    );
    fs::remove_file(&rt.file).unwrap();
    // A directory.
    DirBuilder::new().mode(0o700).create(&rt.file).unwrap();
    assert_eq!(store(&good(&rt.file), uid()), Err(Skip::Open));
    fs::remove_dir(&rt.file).unwrap();
    // A pipe, without a reader and with one: no call is held up.
    mkfifo(&rt.file);
    let args = good(&rt.file);
    assert_eq!(within(10, move || store(&args, uid())), Err(Skip::Open));
    let reader = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&rt.file)
        .unwrap();
    let args = good(&rt.file);
    assert_eq!(within(10, move || store(&args, uid())), Err(Skip::Path));
    drop(reader);
    fs::remove_file(&rt.file).unwrap();
    // Null control: the same file as a regular file of ours takes the line.
    fs::write(&rt.file, b"").unwrap();
    fs::set_permissions(&rt.file, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(store(&good(&rt.file), uid()), Ok(()));
}

#[test]
fn a_file_is_ours_when_it_is_regular_belongs_to_us_and_others_cannot_write() {
    let rt = Runtime::new();
    let meta = |mode: u32| {
        fs::set_permissions(&rt.file, fs::Permissions::from_mode(mode)).unwrap();
        fs::metadata(&rt.file).unwrap()
    };
    // Null control.
    assert!(own_regular_file(&meta(0o600), uid()));
    assert!(own_regular_file(&meta(0o644), uid()), "readable is fine");
    for mode in [0o666, 0o620, 0o602, 0o660, 0o606] {
        assert!(!own_regular_file(&meta(mode), uid()), "{mode:o}");
    }
    // Another owner (as far as it can be tested without root: the user is another one).
    assert!(!own_regular_file(&meta(0o600), uid() + 1));
    assert!(!own_regular_file(&fs::metadata(&rt.dir).unwrap(), uid()));
}

#[test]
fn the_file_has_a_size_limit_and_a_huge_file_is_never_grown_or_read() {
    let rt = Runtime::new();
    let line = good_line();
    let room = usize::try_from(FILE_MAX).unwrap() - line.len();
    // Fill to the last line that fits: the text before it is junk lines, each ends with a line break.
    let mut text = "x".repeat(room - 1);
    text.push('\n');
    fs::write(&rt.file, &text).unwrap();
    // One byte less room: no line. (Null control comes next: the exact fit.)
    assert_eq!(
        store(&good(&rt.file), uid()),
        Ok(()),
        "the last line that fits"
    );
    assert_eq!(fs::metadata(&rt.file).unwrap().len(), FILE_MAX);
    assert_eq!(store(&good(&rt.file), uid()), Err(Skip::Full));
    assert_eq!(fs::metadata(&rt.file).unwrap().len(), FILE_MAX, "not grown");
    // The reader takes a file of exactly the limit and refuses one byte more.
    let target = Target::new("web01", 22, None);
    assert!(offered_as(&rt.file, &target, uid()).is_some());
    let mut more = OpenOptions::new().append(true).open(&rt.file).unwrap();
    more.write_all(b"\n").unwrap();
    assert_eq!(offered_as(&rt.file, &target, uid()), None);
    // 100 MB (sparse): neither grown nor read.
    let huge = OpenOptions::new().write(true).open(&rt.file).unwrap();
    huge.set_len(100 << 20).unwrap();
    let args = good(&rt.file);
    assert_eq!(within(20, move || store(&args, uid())), Err(Skip::Full));
    let file = rt.file.clone();
    assert_eq!(
        within(20, move || offered_as(
            &file,
            &Target::new("web01", 22, None),
            uid()
        )),
        None
    );
    assert_eq!(fs::metadata(&rt.file).unwrap().len(), 100 << 20);
}

struct FullDisk;

impl Write for FullDisk {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::from_raw_os_error(libc::ENOSPC))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_full_disk_is_a_skip_and_never_a_failure_of_the_caller() {
    let line = good_line();
    // Null control: a writer with room takes exactly the line.
    let mut room = Vec::new();
    assert_eq!(append_line(&mut room, 0, &line), Ok(()));
    assert_eq!(room, line.as_bytes());
    assert_eq!(append_line(&mut FullDisk, 0, &line), Err(Skip::Write));
    // The public entry returns at once whatever happens (it has no result to fail with).
    let rt = Runtime::new();
    fs::remove_file(&rt.file).unwrap();
    within(10, {
        let args = good(&rt.file);
        move || helper(&args)
    });
}

#[cfg(target_os = "linux")]
#[test]
fn the_real_full_disk_of_linux_is_a_skip() {
    let mut full = OpenOptions::new().append(true).open("/dev/full").unwrap();
    assert_eq!(append_line(&mut full, 0, &good_line()), Err(Skip::Write));
}

#[test]
fn a_lock_on_the_file_or_a_pipe_never_holds_the_helper_up() {
    let rt = Runtime::new();
    let holder = File::open(&rt.file).unwrap();
    holder.lock().unwrap();
    let args = good(&rt.file);
    // A helper that waited for the lock would stay here until the test gives up.
    assert_eq!(within(10, move || store(&args, uid())), Ok(()));
    assert_eq!(rt.text(), good_line());
    drop(holder);
}

#[test]
fn the_public_entry_stores_for_the_real_user_and_drops_a_call_of_four_values() {
    let rt = Runtime::new();
    helper(&good(&rt.file)[..4]);
    assert_eq!(rt.text(), "", "four values: nothing");
    assert_eq!(offered(&rt.file, &Target::new("web01", 22, None)), None);
    helper(&good(&rt.file));
    assert_eq!(rt.text(), good_line(), "null control: five values");
    assert_eq!(
        offered(&rt.file, &Target::new("web01", 22, None)).map(|o| o.fingerprint),
        Some(fp('A')),
        "the reader reads for the real user"
    );
}

#[test]
fn the_file_is_made_exclusively_with_mode_0600_and_a_second_call_is_refused() {
    let base = crate::testdir::fresh("shl-hk-");
    let made = prepare_file(&base).unwrap();
    assert_eq!(made, base.join(FILE_NAME));
    let meta = fs::metadata(&made).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert!(prepare_file(&base).is_err(), "never opened a second time");
    assert!(prepare_file(&base.join("missing")).is_err());
    let _ = fs::remove_dir_all(&base);
}

// --- the reader

#[test]
fn the_reader_takes_the_last_line_of_the_target_and_nothing_else() {
    let rt = Runtime::new();
    let target = Target::new("web01", 22, None);
    let text = |lines: &[&str]| {
        fs::write(&rt.file, lines.concat()).unwrap();
        offered_as(&rt.file, &target, uid())
    };
    let l = |t: &str, c: char, h: &str| format!("{t} {} {h}\n", fp(c));
    // Null control: one line of the target.
    assert_eq!(
        text(&[&l("ssh-ed25519", 'A', "web01")]).map(|o| o.fingerprint),
        Some(fp('A'))
    );
    // The last of two (a second connection).
    assert_eq!(
        text(&[
            &l("ssh-ed25519", 'A', "web01"),
            &l("ssh-ed25519", 'B', "web01")
        ])
        .map(|o| o.fingerprint),
        Some(fp('B'))
    );
    // A jump host (another name) is never taken, also when it is the last line.
    assert_eq!(
        text(&[
            &l("ssh-ed25519", 'A', "web01"),
            &l("ssh-ed25519", 'J', "jump")
        ])
        .map(|o| o.fingerprint),
        Some(fp('A'))
    );
    assert_eq!(text(&[&l("ssh-ed25519", 'J', "jump")]), None);
    assert_eq!(text(&[&l("ssh-ed25519", 'J', "[web01]:22")]), None);
    // Upper case in the name of the line.
    assert!(text(&[&l("ssh-ed25519", 'A', "WEB01")]).is_some());
    // Junk lines are skipped, the good line after them is read.
    assert_eq!(
        text(&[
            "\n",
            "junk\n",
            "a b\n",
            "ssh-ed25519 SHA256:x web01 extra\n",
            "\r\n",
            &l("ssh-ed25519", 'C', "web01"),
            // Lines of the right shape with a value that is not what ssh gives, after the good line.
            "ssh-ed25519 SHA256:short web01\n",
            &format!("ssh-ed25519 MD5:{} web01\n", "a".repeat(43)),
            &format!("ssh ed25519 {} web01\n", fp('Y')),
            &format!("ssh-ed25519 {} web\u{1}01\n", fp('Y')),
            // A fourth field, after a good line: the line is junk as a whole.
            &format!("ssh-ed25519 {} web01 extra\n", fp('Z')),
        ])
        .map(|o| o.fingerprint),
        Some(fp('C'))
    );
    // A line cut off by a full disk has no line break: it is not read. A cut line that a later line joined is junk,
    // and the line after that is read again.
    let whole = l("ssh-ed25519", 'D', "web01");
    assert_eq!(text(&[&whole[..whole.len() - 1]]), None);
    assert_eq!(
        text(&[&l("ssh-ed25519", 'A', "web01"), &whole[..whole.len() - 1]]).map(|o| o.fingerprint),
        Some(fp('A'))
    );
    assert_eq!(
        text(&[&whole[..30], &l("ssh-rsa", 'E', "web01")]),
        None,
        "the joined line is junk"
    );
    assert_eq!(
        text(&[&whole[..30], "\n", &l("ssh-rsa", 'E', "web01")]).map(|o| o.fingerprint),
        Some(fp('E'))
    );
    // A certificate is its base type.
    assert_eq!(
        text(&[&l("ssh-ed25519-cert-v01@openssh.com", 'F', "web01")])
            .map(|o| (o.key_type, o.fingerprint)),
        Some(("ssh-ed25519".to_string(), fp('F')))
    );
}

#[test]
fn the_reader_refuses_a_link_a_pipe_a_directory_open_rights_and_another_owner() {
    let rt = Runtime::new();
    let target = Target::new("web01", 22, None);
    fs::write(&rt.file, good_line()).unwrap();
    // Null control.
    assert!(offered_as(&rt.file, &target, uid()).is_some());
    // Another owner: the file is read as another user.
    assert_eq!(offered_as(&rt.file, &target, uid() + 1), None);
    fs::set_permissions(&rt.file, fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(offered_as(&rt.file, &target, uid()), None);
    fs::set_permissions(&rt.file, fs::Permissions::from_mode(0o600)).unwrap();
    let link = rt.dir.join("link");
    symlink(&rt.file, &link).unwrap();
    assert_eq!(offered_as(&link, &target, uid()), None);
    let dir = rt.dir.join("dir");
    DirBuilder::new().mode(0o700).create(&dir).unwrap();
    assert_eq!(offered_as(&dir, &target, uid()), None);
    let pipe = rt.dir.join("pipe");
    mkfifo(&pipe);
    let shown = pipe.clone();
    assert_eq!(
        within(10, move || offered_as(
            &shown,
            &Target::new("web01", 22, None),
            uid()
        )),
        None
    );
    assert_eq!(offered_as(&rt.dir.join("missing"), &target, uid()), None);
}

// --- the target

fn names(host: &str, port: u16, alias: Option<&str>) -> String {
    Target::new(host, port, alias).name()
}

#[test]
fn the_name_that_ssh_gives_as_the_host_has_three_forms() {
    // Null control: the name alone at port 22.
    assert_eq!(names("web01", 22, None), "web01");
    // Another port: the name in brackets with the port.
    assert_eq!(names("web01", 2222, None), "[web01]:2222");
    assert_eq!(names("web01", 1, None), "[web01]:1");
    assert_eq!(names("web01", 65535, None), "[web01]:65535");
    // An alias replaces it, at any port, without brackets.
    assert_eq!(names("web01", 22, Some("foo")), "foo");
    assert_eq!(names("web01", 2222, Some("foo")), "foo");
    // Lower case (ssh -G prints LocalHost as localhost; the alias is compared without case too).
    assert_eq!(names("LocalHost", 22, None), "localhost");
    assert_eq!(names("LocalHost", 2222, None), "[localhost]:2222");
    assert_eq!(names("web01", 22, Some("FoO")), "foo");
    // IPv6: no brackets at port 22, brackets and port at another.
    assert_eq!(names("::1", 22, None), "::1");
    assert_eq!(names("::1", 2222, None), "[::1]:2222");
    assert_eq!(names("2001:DB8::1", 2222, None), "[2001:db8::1]:2222");
}

#[test]
fn a_name_matches_only_its_own_form() {
    let plain = Target::new("web01", 22, None);
    assert!(plain.matches("web01"));
    assert!(plain.matches("WEB01"));
    for wrong in [
        "[web01]:22",
        "[web01]:2222",
        "web02",
        "jump",
        "",
        "web01 ",
        "web0",
        "foo",
    ] {
        assert!(!plain.matches(wrong), "{wrong:?}");
    }
    let port = Target::new("web01", 2222, None);
    assert!(port.matches("[web01]:2222"));
    for wrong in ["web01", "[web01]:22", "[web01]:2223", "[web02]:2222"] {
        assert!(!port.matches(wrong), "{wrong:?}");
    }
    let alias = Target::new("web01", 22, Some("foo"));
    assert!(alias.matches("foo"));
    for wrong in ["web01", "[web01]:22", "[foo]:22", "bar"] {
        assert!(!alias.matches(wrong), "{wrong:?}");
    }
    let six = Target::new("::1", 2222, None);
    assert!(six.matches("[::1]:2222"));
    assert!(!six.matches("::1"));
    // An alias with a blank: ssh splits it in two words, the helper never gets it as one; it matches nothing.
    let blank = Target::new("web01", 22, Some("a b"));
    for wrong in ["a", "b", "a b", "web01", "\"a b\""] {
        assert!(!blank.matches(wrong), "{wrong:?}");
    }
}

// --- `ssh -G`

fn config_of(text: &str) -> Option<Config> {
    parse_config(text.as_bytes())
}

#[test]
fn the_configuration_gives_the_target_and_whether_the_user_has_a_command_of_his_own() {
    let base = "user me\nhostname LocalHost\nport 22\nidentityfile x\n";
    // Null control.
    let c = config_of(base).unwrap();
    assert_eq!(c.target.name(), "localhost");
    assert!(!c.own_command);
    let c = config_of(&format!("{base}hostkeyalias foo\n")).unwrap();
    assert_eq!(c.target.name(), "foo");
    let c = config_of("hostname ::1\nport 2222\n").unwrap();
    assert_eq!(c.target.name(), "[::1]:2222");
    // An own command; `none` (any case) is no command, and a key that only starts like it is not it.
    let own = |value: &str| {
        config_of(&format!("{base}knownhostscommand {value}\n"))
            .unwrap()
            .own_command
    };
    assert!(own("/usr/local/bin/mine %H"));
    assert!(own("x"));
    assert!(!own("none"));
    assert!(!own("NONE"));
    assert!(own("none at all"));
    assert!(own("nonesuch"));
    assert!(
        !config_of(&format!("{base}knownhostscommandx y\n"))
            .unwrap()
            .own_command
    );
    // An alias that is named `none` is an alias.
    assert_eq!(
        config_of(&format!("{base}hostkeyalias none\n"))
            .unwrap()
            .target
            .name(),
        "none"
    );
    // Not understood: no target, the caller goes without the helper.
    for bad in [
        "port 22\n",
        "hostname x\n",
        "hostname x\nport abc\n",
        "hostname x\nport 70000\n",
        "hostname x\nport -1\n",
        "",
        "hostnamex y\nport 22\n",
    ] {
        assert_eq!(config_of(bad), None, "{bad:?}");
    }
    assert_eq!(parse_config(b"hostname \xff\nport 22\n"), None);
}

#[test]
fn what_the_real_ssh_prints_is_what_the_parser_reads() {
    let ssh = crate::ssh::find().unwrap();
    let read = |args: &[&str], host: &str| {
        // `-F /dev/null`: the configuration of the user is never read.
        let mut all = vec![os("-F"), os("/dev/null")];
        all.extend(args.iter().map(|a| os(a)));
        let out = crate::ssh::configuration(&ssh, &all, OsStr::new(host)).unwrap();
        parse_config(&out).unwrap()
    };
    let c = read(&[], "LocalHost");
    assert_eq!(
        (c.target.name().as_str(), c.own_command),
        ("localhost", false)
    );
    assert_eq!(read(&["-p", "2222"], "Web01").target.name(), "[web01]:2222");
    assert_eq!(read(&["-p", "22"], "web01").target.name(), "web01");
    assert_eq!(read(&["-p", "2222"], "::1").target.name(), "[::1]:2222");
    assert_eq!(read(&[], "::1").target.name(), "::1");
    assert_eq!(
        read(&["-o", "HostKeyAlias=foo"], "web01").target.name(),
        "foo"
    );
    assert_eq!(
        read(&["-o", "HostKeyAlias=foo", "-p", "2222"], "web01")
            .target
            .name(),
        "foo"
    );
    let blank = read(&["-o", "HostKeyAlias=\"a b\""], "web01");
    assert!(!blank.target.matches("a") && !blank.target.matches("b"));
    assert!(read(&["-o", "KnownHostsCommand=/bin/true"], "web01").own_command);
    assert!(!read(&["-o", "KnownHostsCommand=none"], "web01").own_command);
}

// --- the option

fn config(own: bool) -> Config {
    Config {
        target: Target::new("web01", 22, None),
        own_command: own,
        md5: false,
    }
}

#[test]
fn the_option_quotes_both_paths_and_doubles_every_percent_of_the_file_and_none_of_the_program() {
    let good =
        |bin: &str, file: &str| helper_option(Path::new(bin), Path::new(file), &config(false));
    assert_eq!(
        good("/usr/local/bin/shld", "/tmp/sshield-501-abcdef12/hostkey"),
        Ok(os(
            "\"/usr/local/bin/shld\" __hostkey \"/tmp/sshield-501-abcdef12/hostkey\" %I %H %t %f"
        ))
    );
    assert_eq!(
        good("/opt/my tools/100%/shld", "/tmp/a b/%h/hostkey"),
        Ok(os(
            "\"/opt/my tools/100%/shld\" __hostkey \"/tmp/a b/%%h/hostkey\" %I %H %t %f"
        ))
    );
    // Anything that the splitting of ssh would read in another way: the helper is left out.
    for bad in [
        "/opt/a\"b/shld",
        "/opt/a\\b/shld",
        "/opt/a\nb/shld",
        "/opt/a\tb/shld",
        "/opt/a\rb/shld",
        "/opt/a\u{1}b/shld",
        "/opt/a\u{7f}b/shld",
        "/opt/a\u{1b}[2Jb/shld",
        "shld",
        "./shld",
        "",
    ] {
        assert_eq!(
            good(bad, "/tmp/sshield-501-abcdef12/hostkey"),
            Err(Omitted::UnsafePath),
            "binary {bad:?}"
        );
        assert_eq!(
            good("/usr/local/bin/shld", bad),
            Err(Omitted::UnsafePath),
            "file {bad:?}"
        );
    }
    // A name that is not UTF-8 is a path like any other.
    let odd = OsString::from_vec(b"/opt/\xff/shld".to_vec());
    assert!(helper_option(Path::new(&odd), Path::new("/tmp/x/hostkey"), &config(false)).is_ok());
    // An own command of the user: the helper is left out whatever the paths are, and it is said first.
    assert_eq!(
        helper_option(
            Path::new("/usr/local/bin/shld"),
            Path::new("/tmp/x/hostkey"),
            &config(true)
        ),
        Err(Omitted::OwnCommand)
    );
    assert_eq!(
        helper_option(
            Path::new("/a\"b"),
            Path::new("/tmp/x/hostkey"),
            &config(true)
        ),
        Err(Omitted::OwnCommand)
    );
}

#[test]
fn the_reason_for_a_helper_that_is_left_out_is_a_text_for_the_receipt() {
    for (why, word) in [
        (Omitted::OwnCommand, "KnownHostsCommand"),
        (Omitted::UnsafePath, "path"),
    ] {
        let text = why.text();
        assert!(text.contains(word), "{text}");
        assert!(
            text.contains("unknown"),
            "{text}: what it means for the key"
        );
        assert!(!text.contains('\n'));
    }
    assert_ne!(Omitted::OwnCommand.text(), Omitted::UnsafePath.text());
}

#[test]
fn the_limits_are_the_fixed_ones() {
    // The other tests build their inputs from these constants, so a changed constant must be seen here.
    assert_eq!(FILE_MAX, 64 << 10);
    assert_eq!((HOST_MAX, TYPE_MAX, PRINT_LEN), (255, 64, 43));
    assert_eq!(FILE_NAME, "hostkey");
}

#[test]
fn a_fingerprint_may_hold_a_plus_and_a_slash_and_nothing_else_of_base_64_padding_or_url_form() {
    let print = |hash: &str| format!("SHA256:{hash}");
    let base = "A".repeat(43);
    for good in ["+", "/", "+/+", "a/b", "Z+9"] {
        let hash = format!("{}{good}", &base[..43 - good.len()]);
        assert!(is_fingerprint(&print(&hash)), "{hash}");
        assert!(is_fingerprint(&print(&hash.replace('A', "+"))), "{hash}");
        assert!(is_fingerprint(&print(&hash.replace('A', "/"))), "{hash}");
    }
    for bad in ["-", "_", "=", " ", ".", "\n"] {
        let hash = format!("{}{bad}", &base[..42]);
        assert!(!is_fingerprint(&print(&hash)), "{hash:?}");
    }
    // the same through the helper: a line with both characters is stored
    let rt = Runtime::new();
    let with_both = format!("{}+/{}", "A".repeat(20), "B".repeat(21));
    let args = five(
        &rt.file,
        "HOSTNAME",
        "web01",
        "ssh-ed25519",
        &print(&with_both),
    );
    assert_eq!(store(&args, uid()), Ok(()));
    assert!(rt.text().contains(&with_both));
}

#[test]
fn the_length_limits_of_the_host_and_the_type_are_inclusive() {
    for (len, fits) in [(1, true), (255, true), (256, false), (0, false)] {
        assert_eq!(is_host(&"h".repeat(len)), fits, "host of {len}");
    }
    for (len, fits) in [(1, true), (64, true), (65, false), (0, false)] {
        assert_eq!(is_type(&"t".repeat(len)), fits, "type of {len}");
    }
    // the same through the helper
    let rt = Runtime::new();
    let host = "h".repeat(255);
    let long = "h".repeat(256);
    let run = |host: &str, key_type: &str| {
        store(&five(&rt.file, "HOSTNAME", host, key_type, &fp('A')), uid())
    };
    assert_eq!(run(&long, "ssh-ed25519"), Err(Skip::Shape));
    assert_eq!(run(&host, &"t".repeat(65)), Err(Skip::Shape));
    assert_eq!(run(&host, &"t".repeat(64)), Ok(()));
}

#[test]
fn a_target_matches_the_whole_name_and_not_its_beginning() {
    let plain = Target::new("web01", 22, None);
    assert!(plain.matches("web01") && plain.matches("WEB01"));
    for other in [
        "web010",
        "web0",
        "web01.example",
        "xweb01",
        "[web01]:22",
        "web01 ",
    ] {
        assert!(!plain.matches(other), "{other}");
    }
    let port = Target::new("web01", 2222, None);
    assert!(port.matches("[web01]:2222"));
    for other in [
        "[web01]:22",
        "[web01]:22222",
        "[web01]:222",
        "web01",
        "[web01]:2222x",
    ] {
        assert!(!port.matches(other), "{other}");
    }
    // the line of the file decides through the same function: a longer name is never taken for the target
    let rt = Runtime::new();
    fs::write(
        &rt.file,
        format!(
            "ssh-ed25519 {} web010\nssh-ed25519 {} [web01]:22\n",
            fp('B'),
            fp('C')
        ),
    )
    .unwrap();
    assert_eq!(offered_as(&rt.file, &plain, uid()), None);
    assert_eq!(offered_as(&rt.file, &port, uid()), None);
}

#[test]
fn the_hash_of_the_fingerprint_is_read_from_the_configuration() {
    let with = |hash: &str| {
        let text = format!("hostname web01\nport 22\nfingerprinthash {hash}\n");
        parse_config(text.as_bytes()).unwrap().md5
    };
    assert!(with("MD5") && with("md5"));
    assert!(!with("SHA256") && !with("sha256"));
    assert!(!parse_config(b"hostname web01\nport 22\n").unwrap().md5);
}
