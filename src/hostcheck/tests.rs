use super::*;
use std::collections::VecDeque;
use std::fs;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::time::{Duration, UNIX_EPOCH};

use serde_json::Value;

const FP1: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const FP2: &str = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
const FP3: &str = "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";
const FP4: &str = "SHA256:DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD";
const VERSION: &str = "OpenSSH_9.9p1, OpenSSL 3.0.0";
const CONFIG: &[u8] = b"user lab\nhostname web01\nport 22\nknownhostscommand none\n";

/// A console that answers from a list and remembers what it was told and asked.
#[derive(Default)]
struct Fake {
    told: Vec<String>,
    asked: Vec<String>,
    answers: VecDeque<bool>,
    /// What another session does while a question is open: called with the number of the question (from 1).
    meanwhile: Option<Box<dyn FnMut(usize)>>,
}

impl Fake {
    fn saying(answers: &[bool]) -> Fake {
        Fake {
            answers: answers.iter().copied().collect(),
            ..Fake::default()
        }
    }
}

impl Console for Fake {
    fn tell(&mut self, text: &str) {
        self.told.push(text.to_string());
    }

    fn ask(&mut self, question: &str) -> bool {
        self.asked.push(question.to_string());
        let number = self.asked.len();
        if let Some(meanwhile) = self.meanwhile.as_mut() {
            meanwhile(number);
        }
        self.answers.pop_front().unwrap_or(false)
    }
}

/// A store, a runtime directory and the login that was prepared in it.
struct Rig {
    store: PathBuf,
    run: PathBuf,
    login: Login,
}

fn case(name: &str) -> CaseName {
    CaseName::new(name).unwrap()
}

fn offer(rig: &Rig, key_type: &str, print: &str, host: &str) {
    let file = rig.login.file.as_ref().unwrap();
    let mut text = fs::read_to_string(file).unwrap();
    text.push_str(&format!("{key_type} {print} {host}\n"));
    fs::write(file, text).unwrap();
}

fn at(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn key(key_type: &str, print: &str) -> Offered {
    Offered {
        key_type: key_type.into(),
        fingerprint: print.into(),
    }
}

impl Rig {
    fn new() -> Rig {
        Rig::with(CONFIG)
    }

    fn with(config: &[u8]) -> Rig {
        let store = crate::testdir::fresh("shl-hc-");
        let run = crate::testdir::fresh("shl-hr-");
        let login = Login::prepare(
            Some(config),
            Some(VERSION),
            Some(Path::new("/opt/shld")),
            &run,
        );
        Rig { store, run, login }
    }

    fn folder(&self, name: &str) -> PathBuf {
        let dir = self.store.join("cases").join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    /// What a case remembered earlier.
    fn remembered(&self, name: &str, host: &str, key: &Offered) {
        self.folder(name);
        Cases::new(&self.store)
            .learn(&case(name), host, key, at(1_000), false)
            .unwrap();
    }

    fn file_of(&self, name: &str) -> PathBuf {
        self.store.join("cases").join(name).join("case.json")
    }

    fn bytes_of(&self, name: &str) -> Option<Vec<u8>> {
        fs::read(self.file_of(name)).ok()
    }

    fn recorder(&self, name: &str) -> Recorder {
        self.folder(name);
        Recorder::create(&self.store, &case(name), "web01", SystemTime::now()).unwrap()
    }

    fn run(
        &self,
        name: &str,
        recorder: Option<&mut Recorder>,
        succeeded: bool,
        console: &mut Fake,
    ) -> Done {
        after(
            &self.login,
            &case(name),
            Some(&self.store),
            recorder,
            succeeded,
            console,
        )
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.store);
        let _ = fs::remove_dir_all(&self.run);
    }
}

fn events(recorder: &Recorder) -> Vec<Value> {
    fs::read_to_string(recorder.dir().join("events.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|event: &Value| event["type"] == "hostkey")
        .collect()
}

// --- before the login

#[test]
fn the_helper_is_given_to_ssh_unless_something_speaks_against_it() {
    let bin = Some(Path::new("/opt/shld"));
    let own_command = b"hostname web01\nport 22\nknownhostscommand /bin/true\n";
    let run = |config: Option<&[u8]>, version: Option<&str>, bin: Option<&Path>| {
        let dir = crate::testdir::fresh("shl-hp-");
        let login = Login::prepare(config, version, bin, &dir);
        (login, dir)
    };
    // null control: the plain case gets the option, with the binary, the file and the four values of ssh
    let (plain, dir) = run(Some(CONFIG), Some(VERSION), bin);
    let option = plain.option().unwrap().to_string_lossy().into_owned();
    assert_eq!(
        option,
        format!(
            "\"/opt/shld\" __hostkey \"{}/hostkey\" %I %H %t %f",
            dir.display()
        )
    );
    assert!(plain.notice.is_none() && dir.join("hostkey").exists());
    // each of these gives no option, and a line for the receipt that says why
    type Case<'a> = (&'a str, Option<&'a [u8]>, Option<&'a str>, Option<&'a Path>);
    let md5 = b"hostname web01\nport 22\nfingerprinthash MD5\n";
    let cases: [Case; 9] = [
        ("of your own", Some(own_command), Some(VERSION), bin),
        (
            "not OpenSSH 8.5 or later",
            Some(CONFIG),
            Some("OpenSSH_8.4p1"),
            bin,
        ),
        (
            "not OpenSSH 8.5 or later",
            Some(CONFIG),
            Some("Dropbear v2022"),
            bin,
        ),
        ("could not be read", Some(CONFIG), None, bin),
        ("FingerprintHash md5", Some(md5), Some(VERSION), bin),
        ("path of this program", Some(CONFIG), Some(VERSION), None),
        (
            "quote",
            Some(CONFIG),
            Some(VERSION),
            Some(Path::new("/opt/a\"b/shld")),
        ),
        ("no host or port", None, Some(VERSION), bin),
        (
            "no host or port",
            Some(b"hostname web01\n"),
            Some(VERSION),
            bin,
        ),
    ];
    for (why, config, version, binary) in cases {
        let (login, dir) = run(config, version, binary);
        assert!(login.option().is_none(), "{why}");
        assert!(
            login.notice.as_deref().unwrap().contains(why),
            "{why}: {:?}",
            login.notice
        );
        let _ = fs::remove_dir_all(dir);
    }
    // a runtime directory that cannot hold the file
    let lost = Login::prepare(Some(CONFIG), Some(VERSION), bin, &dir.join("nothing-here"));
    assert!(lost.option().is_none() && lost.notice.as_deref().unwrap().contains("cannot be made"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_option_exists_from_openssh_8_5_on() {
    for yes in [
        "OpenSSH_8.5p1, OpenSSL 1.1.1",
        "OpenSSH_8.5",
        "OpenSSH_8.9p1 Ubuntu-3",
        "OpenSSH_9.0p1",
        "OpenSSH_10.5p1, LibreSSL 3.3.6",
        "OpenSSH_9.10p1",
    ] {
        assert!(has_known_hosts_command(Some(yes)), "{yes}");
    }
    for no in [
        "OpenSSH_8.4p1",
        "OpenSSH_7.9p1",
        "OpenSSH_8",
        "OpenSSH_",
        "OpenSSH_x.y",
        "Dropbear",
        "",
        " OpenSSH_9.0",
    ] {
        assert!(!has_known_hosts_command(Some(no)), "{no}");
    }
    assert!(!has_known_hosts_command(None));
}

// --- after the login: the states

#[test]
fn a_key_that_the_case_knows_is_no_question_and_only_moves_the_time() {
    let rig = Rig::new();
    let known = key("ssh-ed25519", FP1);
    rig.remembered("beta", "web01", &known);
    offer(&rig, "ssh-ed25519", FP1, "web01");
    let mut recorder = rig.recorder("beta");
    let mut console = Fake::default();
    let done = rig.run("beta", Some(&mut recorder), true, &mut console);
    assert_eq!(done, Done::default());
    assert!(console.told.is_empty() && console.asked.is_empty());
    let text = String::from_utf8(rig.bytes_of("beta").unwrap()).unwrap();
    assert!(text.contains(FP1));
    // the last time moved from the time of `remembered` (1970) to now
    assert!(!text.contains("\"last_seen\":\"1970"), "{text}");
    let seen = events(&recorder);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0]["state"], "known");
    assert_eq!(seen[0]["key_type"], "ssh-ed25519");
    assert_eq!(seen[0]["fingerprint"], FP1);
}

#[test]
fn a_new_host_is_remembered_after_the_login_and_asks_nothing() {
    let rig = Rig::new();
    offer(&rig, "ssh-ed25519", FP1, "web01");
    let mut recorder = rig.recorder("beta");
    let mut console = Fake::default();
    let done = rig.run("beta", Some(&mut recorder), true, &mut console);
    assert_eq!(done, Done::default());
    assert!(console.told.is_empty() && console.asked.is_empty());
    let read = Cases::new(&rig.store).read(&case("beta")).unwrap().unwrap();
    assert_eq!(read.hosts["web01"]["ssh-ed25519"].fingerprint, FP1);
    assert_eq!(events(&recorder)[0]["state"], "new");
    // null control: a login that failed remembers nothing
    let other = Rig::new();
    offer(&other, "ssh-ed25519", FP1, "web01");
    let mut recorder = other.recorder("beta");
    other.run("beta", Some(&mut recorder), false, &mut Fake::default());
    assert!(other.bytes_of("beta").is_none());
    assert_eq!(events(&recorder)[0]["state"], "new");
    // a login that failed and showed no key: no event (null control: the same with a key, above; a login that went
    // through without a key writes one, in the test of the unknown key)
    let silent = Rig::new();
    let mut recorder = silent.recorder("beta");
    silent.run("beta", Some(&mut recorder), false, &mut Fake::default());
    assert!(events(&recorder).is_empty());
}

#[test]
fn a_changed_key_is_explained_asked_about_and_remembered_only_after_a_yes() {
    let rig = Rig::new();
    rig.remembered("beta", "web01", &key("ssh-ed25519", FP1));
    let before = rig.bytes_of("beta").unwrap();
    offer(&rig, "ssh-ed25519", FP2, "web01");
    // no: the explanation and the question, the end, and the case as it was
    let mut recorder = rig.recorder("beta");
    let mut console = Fake::saying(&[false]);
    let done = rig.run("beta", Some(&mut recorder), true, &mut console);
    assert_eq!(done.stop, Some(KEY_DECLINED));
    assert!(done.asked);
    assert_eq!(console.asked, ["Continue? [y/N] "]);
    assert_eq!(console.told.len(), 1);
    assert!(
        console.told[0].contains("the host key of web01 changed"),
        "{:?}",
        console.told
    );
    assert!(
        console.told[0].contains("1970-01-01 00:16 UTC"),
        "the date of the old key"
    );
    assert!(console.told[0].contains(FP1) && console.told[0].contains(FP2));
    assert_eq!(rig.bytes_of("beta").unwrap(), before);
    assert_eq!(events(&recorder)[0]["state"], "changed");
    // null control: yes goes on and replaces the key
    let mut recorder = rig.recorder("beta");
    let mut console = Fake::saying(&[true]);
    let done = rig.run("beta", Some(&mut recorder), true, &mut console);
    assert_eq!(done.stop, None);
    let read = Cases::new(&rig.store).read(&case("beta")).unwrap().unwrap();
    assert_eq!(read.hosts["web01"]["ssh-ed25519"].fingerprint, FP2);
}

#[test]
fn a_changed_key_is_explained_also_when_ssh_stopped_and_nothing_is_asked_or_remembered() {
    let rig = Rig::new();
    rig.remembered("beta", "web01", &key("ssh-ed25519", FP1));
    let before = rig.bytes_of("beta").unwrap();
    offer(&rig, "ssh-ed25519", FP2, "web01");
    let mut recorder = rig.recorder("beta");
    let mut console = Fake::saying(&[true, true]);
    let done = rig.run("beta", Some(&mut recorder), false, &mut console);
    assert_eq!(done, Done::default());
    assert!(console.asked.is_empty());
    assert!(console.told[0].contains("the host key of web01 changed"));
    assert_eq!(rig.bytes_of("beta").unwrap(), before);
    assert_eq!(events(&recorder)[0]["state"], "changed");
}

#[test]
fn a_key_of_another_type_is_explained_and_asked_about() {
    let rig = Rig::new();
    rig.remembered("beta", "web01", &key("ssh-ed25519", FP1));
    offer(&rig, "ssh-rsa", FP2, "web01");
    let mut console = Fake::saying(&[true]);
    let mut recorder = rig.recorder("beta");
    let done = rig.run("beta", Some(&mut recorder), true, &mut console);
    assert_eq!(done.stop, None);
    assert_eq!(console.asked, ["Continue? [y/N] "]);
    assert!(
        console.told[0].contains("another type"),
        "{:?}",
        console.told
    );
    let read = Cases::new(&rig.store).read(&case("beta")).unwrap().unwrap();
    assert_eq!(read.hosts["web01"]["ssh-rsa"].fingerprint, FP2);
    assert_eq!(events(&recorder)[0]["state"], "other_type");
}

#[test]
fn a_key_that_belongs_to_another_case_asks_before_the_session_and_a_no_remembers_nothing() {
    let rig = Rig::new();
    rig.remembered("acme-0142", "web01", &key("ssh-ed25519", FP1));
    offer(&rig, "ssh-ed25519", FP1, "web01");
    let mut recorder = rig.recorder("beta");
    let mut console = Fake::saying(&[false]);
    let done = rig.run("beta", Some(&mut recorder), true, &mut console);
    assert_eq!(done.stop, Some(CASE_DECLINED));
    assert_eq!(
        console.asked,
        ["web01 belongs to case acme-0142. Continue in case beta? [y/N] "]
    );
    assert!(rig.bytes_of("beta").is_none());
    assert_eq!(events(&recorder)[0]["state"], "new");
    // null control: yes goes on and the key is remembered in this case too
    let mut console = Fake::saying(&[true]);
    let done = rig.run("beta", Some(&mut recorder), true, &mut console);
    assert_eq!(done.stop, None);
    assert!(rig.bytes_of("beta").is_some());
}

#[test]
fn the_key_binds_under_whatever_name_the_host_has_and_default_and_an_unknown_key_never_bind() {
    // the same key under another name
    let rig = Rig::new();
    rig.remembered("acme-0142", "10.0.0.5", &key("ssh-ed25519", FP1));
    offer(&rig, "ssh-ed25519", FP1, "web01");
    let mut console = Fake::saying(&[false]);
    let done = rig.run("beta", Some(&mut rig.recorder("beta")), true, &mut console);
    assert_eq!(done.stop, Some(CASE_DECLINED));
    assert!(console.asked[0].starts_with("web01 has the host key of 10.0.0.5 in case acme-0142."));
    // `default` holds the key: no question
    let rig = Rig::new();
    rig.remembered("default", "web01", &key("ssh-ed25519", FP1));
    offer(&rig, "ssh-ed25519", FP1, "web01");
    let mut console = Fake::default();
    let done = rig.run("beta", Some(&mut rig.recorder("beta")), true, &mut console);
    assert_eq!((done.stop, console.asked.len()), (None, 0));
    // another key under the same name: no question
    let rig = Rig::new();
    rig.remembered("acme-0142", "web01", &key("ssh-ed25519", FP2));
    offer(&rig, "ssh-ed25519", FP1, "web01");
    let mut console = Fake::default();
    let done = rig.run("beta", Some(&mut rig.recorder("beta")), true, &mut console);
    assert_eq!((done.stop, console.asked.len()), (None, 0));
    // no key was read: nothing binds, nothing is remembered, and the event says unknown with no key
    let rig = Rig::new();
    rig.remembered("acme-0142", "web01", &key("ssh-ed25519", FP1));
    let mut recorder = rig.recorder("beta");
    let mut console = Fake::default();
    let done = rig.run("beta", Some(&mut recorder), true, &mut console);
    assert_eq!((done.stop, console.asked.len()), (None, 0));
    assert!(rig.bytes_of("beta").is_none());
    let seen = events(&recorder);
    assert_eq!(seen[0]["state"], "unknown");
    assert!(seen[0]["key_type"].is_null() && seen[0]["fingerprint"].is_null());
    assert!(
        done.note
            .as_deref()
            .unwrap()
            .contains("ssh gave the helper none")
    );
}

#[test]
fn without_a_record_the_warning_and_the_questions_stay_and_the_event_and_the_entry_do_not() {
    let rig = Rig::new();
    rig.remembered("beta", "web01", &key("ssh-ed25519", FP1));
    let before = rig.bytes_of("beta").unwrap();
    offer(&rig, "ssh-ed25519", FP2, "web01");
    let mut console = Fake::saying(&[true]);
    let done = rig.run("beta", None, true, &mut console);
    assert_eq!(done.stop, None);
    assert_eq!(console.asked, ["Continue? [y/N] "]);
    assert!(console.told[0].contains("changed"));
    assert_eq!(rig.bytes_of("beta").unwrap(), before, "not remembered");
    // and a new host is not written either
    let rig = Rig::new();
    offer(&rig, "ssh-ed25519", FP1, "web01");
    rig.run("beta", None, true, &mut Fake::default());
    assert!(rig.bytes_of("beta").is_none());
}

#[test]
fn a_case_file_that_cannot_be_used_is_said_never_overwritten_and_asks_nothing() {
    let rig = Rig::new();
    let dir = rig.folder("beta");
    fs::write(dir.join("case.json"), b"{not json").unwrap();
    fs::set_permissions(dir.join("case.json"), fs::Permissions::from_mode(0o600)).unwrap();
    offer(&rig, "ssh-ed25519", FP1, "web01");
    let mut recorder = rig.recorder("beta");
    let mut console = Fake::saying(&[true]);
    let done = rig.run("beta", Some(&mut recorder), true, &mut console);
    assert_eq!(done.stop, None);
    assert!(console.asked.is_empty());
    assert_eq!(console.told.len(), 1);
    assert!(console.told[0].starts_with("shld: "), "{:?}", console.told);
    assert_eq!(rig.bytes_of("beta").unwrap(), b"{not json");
    let seen = events(&recorder);
    assert_eq!(seen[0]["state"], "unknown");
    assert_eq!(
        seen[0]["fingerprint"], FP1,
        "the key that was offered is still written"
    );
}

#[test]
fn a_broken_file_of_another_case_is_a_note_and_the_session_goes_on() {
    let rig = Rig::new();
    let dir = rig.folder("other");
    fs::write(dir.join("case.json"), b"x").unwrap();
    fs::set_permissions(dir.join("case.json"), fs::Permissions::from_mode(0o600)).unwrap();
    offer(&rig, "ssh-ed25519", FP1, "web01");
    let mut console = Fake::default();
    let done = rig.run("beta", Some(&mut rig.recorder("beta")), true, &mut console);
    assert_eq!(done.stop, None);
    assert_eq!(console.told.len(), 1);
    assert!(
        console.told[0].contains("of case other is skipped"),
        "{:?}",
        console.told
    );
    assert!(rig.bytes_of("beta").is_some(), "this case still learns");
}

#[test]
fn a_session_without_a_store_still_compares_nothing_and_never_fails() {
    let rig = Rig::new();
    offer(&rig, "ssh-ed25519", FP1, "web01");
    let mut console = Fake::default();
    let done = after(
        &rig.login,
        &case("beta"),
        None,
        Some(&mut rig.recorder("beta")),
        true,
        &mut console,
    );
    assert_eq!(done.stop, None);
    assert!(console.told.is_empty() && console.asked.is_empty());
    assert!(rig.bytes_of("beta").is_none());
}

#[test]
fn the_receipt_line_is_the_reason_of_the_login_and_else_that_the_helper_gave_nothing() {
    let dir = crate::testdir::fresh("shl-hn-");
    let login = Login::prepare(
        Some(b"hostname web01\nport 22\nknownhostscommand /bin/true\n"),
        Some(VERSION),
        Some(Path::new("/opt/shld")),
        &dir,
    );
    let mut console = Fake::default();
    let done = after(&login, &case("beta"), None, None, true, &mut console);
    assert!(done.note.as_deref().unwrap().contains("of your own"));
    // null control: the helper ran and a key came; no line
    let rig = Rig::new();
    offer(&rig, "ssh-ed25519", FP1, "web01");
    assert_eq!(rig.run("beta", None, true, &mut Fake::default()).note, None);
    // a failed login without a key is no news
    let rig = Rig::new();
    assert_eq!(
        rig.run("beta", None, false, &mut Fake::default()).note,
        None
    );
    let _ = fs::remove_dir_all(&dir);
}

// --- the answer

#[test]
fn only_a_clear_yes_is_a_yes() {
    for yes in ["y", "Y", "yes", "YES", "Yes", " y ", "y\t"] {
        assert!(is_yes(yes.as_bytes()), "{yes:?}");
    }
    for no in [
        "",
        "n",
        "N",
        "no",
        "ye",
        "yy",
        "yes please",
        "y n",
        "\x1by",
        "ja",
        "1",
        "true",
    ] {
        assert!(!is_yes(no.as_bytes()), "{no:?}");
    }
}

#[test]
fn a_line_is_read_to_its_end_and_not_a_byte_further() {
    let input = b"yes\r\nls\n";
    let mut at = 0;
    let mut taken = 0;
    let line = read_line(|| {
        let byte = input.get(at).copied();
        at += 1;
        taken += 1;
        byte
    });
    assert_eq!(line.as_deref(), Some(&b"yes"[..]));
    assert_eq!(taken, 4, "the bytes after the Enter stay for the session");
    // Enter alone, and the other line ends
    assert_eq!(read_line(|| Some(b'\n')), Some(Vec::new()));
    assert_eq!(read_line(|| Some(b'\r')), Some(Vec::new()));
}

#[test]
fn an_input_that_ends_or_runs_on_is_no_answer() {
    // the end of the input (Ctrl-D, Ctrl-C, an error) before the line end
    let mut bytes = b"y".iter().copied();
    assert_eq!(read_line(|| bytes.next()), None);
    assert_eq!(read_line(|| None), None);
    // a line of exactly the limit is read; one byte more is not
    let mut ok = std::iter::repeat_n(b'a', ANSWER_MAX).chain(*b"\n");
    assert_eq!(read_line(|| ok.next()).map(|l| l.len()), Some(ANSWER_MAX));
    let mut long = std::iter::repeat_n(b'a', ANSWER_MAX + 1).chain(*b"\n");
    assert_eq!(read_line(|| long.next()), None);
}

#[test]
fn a_line_that_is_too_long_is_read_to_its_end_and_the_next_line_stays() {
    for end in *b"\n\r" {
        let mut input = std::iter::repeat_n(b'a', ANSWER_MAX + 50)
            .chain([end])
            .chain(*b"ls\n");
        let mut taken = 0;
        let line = read_line(|| {
            taken += 1;
            input.next()
        });
        assert_eq!(line, None);
        assert_eq!(
            taken,
            ANSWER_MAX + 51,
            "up to and with the line end, not a byte further"
        );
        assert_eq!(input.collect::<Vec<_>>(), b"ls\n", "the next line stays");
    }
}

#[test]
fn the_texts_of_the_end_say_what_was_declined() {
    assert_eq!(KEY_DECLINED, "host key not confirmed");
    assert_eq!(CASE_DECLINED, "case not confirmed");
    assert_eq!(
        KEY_MOVED,
        "case changed during the question, host key not accepted"
    );
}

// --- a case that another session changes while a question is open

/// A second session of the same store: it writes `print` for web01, confirmed (it has its own yes).
fn other_session(rig: &Rig, name: &str, print: &'static str) -> Box<dyn FnMut(usize)> {
    let store = rig.store.clone();
    let name = name.to_string();
    Box::new(move |_| {
        Cases::new(&store)
            .learn(
                &case(&name),
                "web01",
                &key("ssh-ed25519", print),
                at(2_000),
                true,
            )
            .unwrap();
    })
}

fn stored(rig: &Rig, name: &str) -> String {
    let file = Cases::new(&rig.store).read(&case(name)).unwrap().unwrap();
    file.hosts["web01"]["ssh-ed25519"].fingerprint.clone()
}

#[test]
fn a_yes_to_the_question_about_another_case_does_not_cover_a_key_that_another_session_stored_meanwhile()
 {
    let rig = Rig::new();
    rig.remembered("acme", "web09", &key("ssh-ed25519", FP1));
    rig.folder("beta");
    offer(&rig, "ssh-ed25519", FP1, "web01");
    let mut recorder = rig.recorder("beta");
    let mut console = Fake::saying(&[true, false]);
    console.meanwhile = Some(other_session(&rig, "beta", FP3));
    let done = rig.run("beta", Some(&mut recorder), true, &mut console);
    // the first question was about the other case; then the decision was made again: K3 became K1, and the answer is no
    assert_eq!(done.stop, Some(KEY_DECLINED), "{:?}", console.asked);
    assert_eq!(console.asked.len(), 2, "{:?}", console.asked);
    assert!(
        console.asked[1].starts_with("Continue?"),
        "{:?}",
        console.asked
    );
    assert_eq!(
        stored(&rig, "beta"),
        FP3,
        "what the session wrote is not replaced"
    );
    let states: Vec<String> = events(&recorder)
        .iter()
        .map(|e| e["state"].to_string())
        .collect();
    assert_eq!(states, ["\"new\"", "\"changed\""]);
    assert!(
        console
            .told
            .iter()
            .any(|t| t.contains("changed while the question was open")),
        "{:?}",
        console.told
    );
}

#[test]
fn a_yes_to_a_changed_key_does_not_replace_a_third_key_that_appeared_meanwhile() {
    let rig = Rig::new();
    rig.remembered("acme", "web01", &key("ssh-ed25519", FP1));
    offer(&rig, "ssh-ed25519", FP2, "web01");
    // no: the file keeps what the other session wrote
    let mut recorder = rig.recorder("acme");
    let mut console = Fake::saying(&[true, false]);
    console.meanwhile = Some(other_session(&rig, "acme", FP3));
    let done = rig.run("acme", Some(&mut recorder), true, &mut console);
    assert_eq!(done.stop, Some(KEY_DECLINED));
    assert_eq!(console.asked.len(), 2);
    assert_eq!(stored(&rig, "acme"), FP3);
    // null control: the yes to the second question is a yes to what was shown, and the key is stored
    let rig = Rig::new();
    rig.remembered("acme", "web01", &key("ssh-ed25519", FP1));
    offer(&rig, "ssh-ed25519", FP2, "web01");
    let mut recorder = rig.recorder("acme");
    let mut console = Fake::saying(&[true, true]);
    console.meanwhile = Some(other_session(&rig, "acme", FP3));
    let done = rig.run("acme", Some(&mut recorder), true, &mut console);
    assert_eq!(done.stop, None);
    assert_eq!(stored(&rig, "acme"), FP2);
    assert_eq!(events(&recorder).len(), 2);
}

#[test]
fn a_case_that_keeps_changing_under_the_question_counts_as_no_after_three_rounds() {
    let rig = Rig::new();
    rig.remembered("acme", "web01", &key("ssh-ed25519", FP1));
    offer(&rig, "ssh-ed25519", FP2, "web01");
    let mut recorder = rig.recorder("acme");
    let mut console = Fake::saying(&[true, true, true, true]);
    let store = rig.store.clone();
    let prints = [FP3, FP4, FP1, FP3];
    console.meanwhile = Some(Box::new(move |n| {
        Cases::new(&store)
            .learn(
                &case("acme"),
                "web01",
                &key("ssh-ed25519", prints[n - 1]),
                at(2_000 + n as u64),
                true,
            )
            .unwrap();
    }));
    let done = rig.run("acme", Some(&mut recorder), true, &mut console);
    assert_eq!(done.stop, Some(KEY_MOVED));
    assert_eq!(console.asked.len(), 3, "{:?}", console.asked);
    assert_eq!(events(&recorder).len(), 3);
    // the last round says what happens; the rounds before say that the key is decided again
    let told = console
        .told
        .iter()
        .filter(|t| t.contains("changed"))
        .collect::<Vec<_>>();
    assert!(
        told[told.len() - 1]
            .contains("changed again while the question was open; the key is not accepted"),
        "{told:?}"
    );
    assert_eq!(
        console
            .told
            .iter()
            .filter(|t| t.contains("decided again"))
            .count(),
        2,
        "{:?}",
        console.told
    );
    assert_eq!(
        stored(&rig, "acme"),
        FP1,
        "the last write of the other session, nothing of ours"
    );
}

#[test]
fn without_a_record_nothing_is_stored_and_there_is_only_one_round() {
    let rig = Rig::new();
    rig.remembered("acme", "web01", &key("ssh-ed25519", FP1));
    offer(&rig, "ssh-ed25519", FP2, "web01");
    let mut console = Fake::saying(&[true, true]);
    console.meanwhile = Some(other_session(&rig, "acme", FP3));
    let done = rig.run("acme", None, true, &mut console);
    assert_eq!(done.stop, None);
    assert_eq!(console.asked.len(), 1);
    assert_eq!(stored(&rig, "acme"), FP3);
}

#[test]
fn a_changed_case_gives_a_second_host_key_event_with_the_new_state() {
    let rig = Rig::new();
    rig.remembered("acme", "web01", &key("ssh-ed25519", FP1));
    offer(&rig, "ssh-ed25519", FP2, "web01");
    let mut recorder = rig.recorder("acme");
    let mut console = Fake::saying(&[true, true]);
    console.meanwhile = Some(other_session(&rig, "acme", FP3));
    let done = rig.run("acme", Some(&mut recorder), true, &mut console);
    assert_eq!(done.stop, None);
    assert_eq!(events(&recorder).len(), 2);
}

#[test]
fn no_key_offered_means_no_case_file_is_read_and_no_message_about_one() {
    let rig = Rig::new();
    rig.folder("acme");
    fs::write(rig.file_of("acme"), b"this is not json").unwrap();
    fs::set_permissions(rig.file_of("acme"), fs::Permissions::from_mode(0o600)).unwrap();
    let mut recorder = rig.recorder("acme");
    let mut console = Fake::saying(&[]);
    let done = rig.run("acme", Some(&mut recorder), true, &mut console);
    assert_eq!(done.stop, None);
    assert!(
        console.told.is_empty() && console.asked.is_empty(),
        "{:?}",
        console.told
    );
    let states: Vec<String> = events(&recorder)
        .iter()
        .map(|e| e["state"].to_string())
        .collect();
    assert_eq!(states, ["\"unknown\""]);
    // null control: with a key offered, the same file is said to be unusable
    offer(&rig, "ssh-ed25519", FP1, "web01");
    let mut console = Fake::saying(&[]);
    rig.run("acme", None, true, &mut console);
    assert!(
        console.told.iter().any(|t| t.contains("cannot be used")),
        "{:?}",
        console.told
    );
}

#[test]
fn a_key_that_was_read_but_has_no_store_to_be_compared_with_says_so_in_the_receipt_line() {
    let rig = Rig::new();
    offer(&rig, "ssh-ed25519", FP1, "web01");
    let mut console = Fake::saying(&[]);
    let done = after(&rig.login, &case("acme"), None, None, true, &mut console);
    assert_eq!(done.stop, None);
    let note = done.note.unwrap();
    assert!(note.contains("not compared"), "{note}");
    // null control: with a store the key is compared and there is no such line
    let done = rig.run("acme", None, true, &mut Fake::saying(&[]));
    assert_eq!(done.note, None);
}

#[test]
fn the_same_key_stored_meanwhile_is_a_refresh_and_asks_nothing_again() {
    let rig = Rig::new();
    rig.remembered("acme", "web09", &key("ssh-ed25519", FP1));
    rig.folder("beta");
    offer(&rig, "ssh-ed25519", FP1, "web01");
    let mut recorder = rig.recorder("beta");
    let mut console = Fake::saying(&[true]);
    console.meanwhile = Some(other_session(&rig, "beta", FP1));
    let done = rig.run("beta", Some(&mut recorder), true, &mut console);
    assert_eq!(done.stop, None);
    assert_eq!(console.asked.len(), 1, "{:?}", console.asked);
    assert!(
        console.told.iter().all(|t| !t.contains("changed while")),
        "{:?}",
        console.told
    );
    assert_eq!(events(&recorder).len(), 1);
    assert_eq!(stored(&rig, "beta"), FP1);
}

#[test]
fn a_host_name_with_capitals_is_compared_and_learned_under_its_lower_case_name() {
    let rig = Rig::with(b"user lab\nhostname WEB01\nport 22\nknownhostscommand none\n");
    rig.remembered("acme", "web01", &key("ssh-ed25519", FP1));
    offer(&rig, "ssh-ed25519", FP2, "WEB01");
    let mut recorder = rig.recorder("acme");
    let mut console = Fake::saying(&[true]);
    let done = rig.run("acme", Some(&mut recorder), true, &mut console);
    assert_eq!(done.stop, None, "{:?} {:?}", console.asked, console.told);
    assert_eq!(console.asked.len(), 1);
    assert_eq!(stored(&rig, "acme"), FP2);
}

#[test]
fn a_learn_error_that_is_not_a_moved_case_is_said_and_the_session_opens_and_nothing_is_asked_again()
{
    let rig = Rig::new();
    rig.remembered("acme", "web01", &key("ssh-ed25519", FP1));
    offer(&rig, "ssh-ed25519", FP2, "web01");
    let mut recorder = rig.recorder("acme");
    // another session holds the lock of the case for longer than the wait
    let lock = rig.folder("acme").join("case.lock");
    let holder = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&lock)
        .unwrap();
    holder.lock().unwrap();
    let mut console = Fake::saying(&[true, true, true]);
    let done = rig.run("acme", Some(&mut recorder), true, &mut console);
    assert_eq!(done.stop, None, "{:?}", console.told);
    assert_eq!(console.asked.len(), 1, "{:?}", console.asked);
    assert_eq!(events(&recorder).len(), 1);
    assert!(
        console
            .told
            .iter()
            .any(|t| t.contains("in use by another session")),
        "{:?}",
        console.told
    );
    assert_eq!(stored(&rig, "acme"), FP1, "nothing was written");
}
