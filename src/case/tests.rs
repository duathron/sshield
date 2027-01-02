//! Tests of the cases. A test that says "null control" runs the same steps with the good input and must see the good
//! result, so that a red test is red for the fault and not for the set-up.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde_json::Value;

use super::*;
use crate::pty::sys;

fn uid() -> u32 {
    sys::geteuid()
}

fn fp(c: char) -> String {
    format!("SHA256:{}", c.to_string().repeat(43))
}

fn key(key_type: &str, c: char) -> Offered {
    Offered {
        key_type: key_type.to_string(),
        fingerprint: fp(c),
    }
}

fn name(text: &str) -> CaseName {
    CaseName::new(text).unwrap()
}

/// 2023-11-14 22:13:20 UTC plus `secs`.
fn at(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_700_000_000 + secs)
}

fn stamp(secs: u64) -> String {
    Stamp::from(at(secs)).text()
}

fn within<T: Send + 'static>(seconds: u64, body: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(body());
    });
    rx.recv_timeout(Duration::from_secs(seconds))
        .unwrap_or_else(|_| panic!("no result within {seconds} s"))
}

/// A store in a directory of the test, removed at its end.
struct Store {
    base: PathBuf,
    store: PathBuf,
}

impl Store {
    fn new() -> Store {
        let base = crate::testdir::fresh("shl-cs-");
        let store = base.join("sshield");
        DirBuilder::new().mode(0o700).create(&store).unwrap();
        DirBuilder::new()
            .mode(0o700)
            .create(store.join("cases"))
            .unwrap();
        Store { base, store }
    }

    fn cases(&self) -> Cases {
        Cases::new(&self.store)
    }

    /// The folder of a case, made private.
    fn dir(&self, case: &str) -> PathBuf {
        let dir = self.store.join("cases").join(case);
        if !dir.exists() {
            DirBuilder::new().mode(0o700).create(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    fn file(&self, case: &str) -> PathBuf {
        self.dir(case).join(FILE_NAME)
    }

    /// The text of `case.json` of a case, as a regular file of mode 0600.
    fn put(&self, case: &str, text: &[u8]) -> PathBuf {
        let path = self.file(case);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn json(&self, case: &str) -> Value {
        serde_json::from_slice(&fs::read(self.file(case)).unwrap()).unwrap()
    }

    /// What is in the folder of the case.
    fn names(&self, case: &str) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.dir(case))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn seen(c: char, first: &str, last: &str) -> Seen {
    Seen {
        fingerprint: fp(c),
        first_seen: first.to_string(),
        last_seen: last.to_string(),
    }
}

const FIRST: &str = "2026-12-20T08:00:00.000Z";
const LAST: &str = "2026-12-27T10:15:00.000Z";

/// A case file with entries `(host, type, fingerprint letter)`, seen first on FIRST and last on LAST.
fn case_file(entries: &[(&str, &str, char)]) -> CaseFile {
    let mut file = CaseFile::empty();
    for (host, key_type, c) in entries {
        file.hosts
            .entry((*host).to_string())
            .or_default()
            .insert((*key_type).to_string(), seen(*c, FIRST, LAST));
    }
    file
}

fn other(case: &str, entries: &[(&str, &str, char)]) -> OtherCase {
    OtherCase {
        name: case.to_string(),
        file: case_file(entries),
    }
}

// --- the decision

#[test]
fn a_key_is_known_new_changed_of_another_type_or_unknown() {
    let this = case_file(&[("web01", "ssh-ed25519", 'A')]);
    let state =
        |host: &str, offered: Option<Offered>| decide(&this, &[], host, offered.as_ref()).state;
    // Null control: the remembered key is known.
    assert_eq!(state("web01", Some(key("ssh-ed25519", 'A'))), State::Known);
    assert_eq!(
        state("web01", Some(key("ssh-ed25519", 'B'))),
        State::Changed {
            fingerprint: fp('A'),
            last_seen: Stamp::parse(LAST).unwrap()
        }
    );
    assert_eq!(
        state("web01", Some(key("ssh-rsa", 'C'))),
        State::OtherType {
            known: vec!["ssh-ed25519".to_string()]
        }
    );
    assert_eq!(state("web02", Some(key("ssh-ed25519", 'A'))), State::New);
    assert_eq!(state("web01", None), State::Unknown);
    assert_eq!(state("web02", None), State::Unknown);
    // The name of the host has no case.
    assert_eq!(state("WEB01", Some(key("ssh-ed25519", 'A'))), State::Known);
    // A host with an empty list of types is a new host.
    let mut empty = CaseFile::empty();
    empty.hosts.insert("web01".to_string(), BTreeMap::new());
    assert_eq!(
        decide(&empty, &[], "web01", Some(&key("ssh-rsa", 'A'))).state,
        State::New
    );
}

#[test]
fn a_host_that_offers_two_types_in_turn_is_never_changed() {
    let this = case_file(&[("web01", "ssh-ed25519", 'A'), ("web01", "ssh-rsa", 'B')]);
    let state = |offered: Offered| decide(&this, &[], "web01", Some(&offered)).state;
    for _ in 0..3 {
        assert_eq!(state(key("ssh-ed25519", 'A')), State::Known);
        assert_eq!(state(key("ssh-rsa", 'B')), State::Known);
    }
    // Null control: a different key of one of the types is a change.
    assert!(matches!(
        state(key("ssh-rsa", 'C')),
        State::Changed { fingerprint, .. } if fingerprint == fp('B')
    ));
    // A third type: the two that are known are named, in order.
    assert_eq!(
        state(key("ecdsa-sha2-nistp256", 'D')),
        State::OtherType {
            known: vec!["ssh-ed25519".to_string(), "ssh-rsa".to_string()]
        }
    );
}

#[test]
fn a_key_that_another_case_has_binds_but_default_and_an_unknown_key_never_do() {
    let this = CaseFile::empty();
    let acme = other("acme", &[("web01", "ssh-ed25519", 'A')]);
    let beta = other("beta", &[("web01", "ssh-ed25519", 'A')]);
    let elsewhere = |others: &[OtherCase], offered: Option<Offered>| {
        decide(&this, others, "web01", offered.as_ref()).elsewhere
    };
    let held = |case: &str, host: &str| Elsewhere {
        case: case.to_string(),
        host: host.to_string(),
    };
    let a = Some(key("ssh-ed25519", 'A'));
    // Null control: a case that is not `default` binds, all of them are named, in order.
    assert_eq!(
        elsewhere(&[beta.clone(), acme.clone()], a.clone()),
        vec![held("acme", "web01"), held("beta", "web01")]
    );
    // The case `default` never binds.
    let default = other("default", &[("web01", "ssh-ed25519", 'A')]);
    assert!(elsewhere(std::slice::from_ref(&default), a.clone()).is_empty());
    assert_eq!(
        elsewhere(&[default, acme.clone()], a.clone()),
        vec![held("acme", "web01")]
    );
    // An unknown key never binds.
    assert!(elsewhere(std::slice::from_ref(&acme), None).is_empty());
    // Another fingerprint or another type does not belong to the case.
    assert!(elsewhere(std::slice::from_ref(&acme), Some(key("ssh-ed25519", 'B'))).is_empty());
    assert!(elsewhere(std::slice::from_ref(&acme), Some(key("ssh-rsa", 'A'))).is_empty());
    // A key that this case knows belongs to it: no question.
    let mine = case_file(&[("web01", "ssh-ed25519", 'A')]);
    let d = decide(&mine, std::slice::from_ref(&acme), "web01", a.as_ref());
    assert_eq!((d.state, d.elsewhere), (State::Known, Vec::new()));
    // A changed key or a key of another type still says which case has the key that is offered.
    let changed = case_file(&[("web01", "ssh-ed25519", 'Z')]);
    let d = decide(&changed, std::slice::from_ref(&acme), "web01", a.as_ref());
    assert!(matches!(d.state, State::Changed { .. }));
    assert_eq!(d.elsewhere, vec![held("acme", "web01")]);
    let rsa = case_file(&[("web01", "ssh-rsa", 'Z')]);
    let d = decide(&rsa, std::slice::from_ref(&acme), "web01", a.as_ref());
    assert!(matches!(d.state, State::OtherType { .. }));
    assert_eq!(d.elsewhere, vec![held("acme", "web01")]);
    // The name of the host has no case here either.
    let d = decide(&this, std::slice::from_ref(&acme), "WEB01", a.as_ref());
    assert_eq!(d.elsewhere, vec![held("acme", "web01")]);
}

#[test]
fn a_key_binds_to_a_case_under_whatever_name_the_host_has_there() {
    let this = CaseFile::empty();
    let held = |case: &str, host: &str| Elsewhere {
        case: case.to_string(),
        host: host.to_string(),
    };
    let a = key("ssh-ed25519", 'A');
    let elsewhere =
        |others: &[OtherCase], host: &str| decide(&this, others, host, Some(&a)).elsewhere;
    // The customer host is known as web01 in acme and is reached by its address in beta.
    let acme = other("acme", &[("web01", "ssh-ed25519", 'A')]);
    let d = decide(&this, std::slice::from_ref(&acme), "10.0.0.5", Some(&a));
    assert_eq!(d.state, State::New);
    assert_eq!(d.elsewhere, vec![held("acme", "web01")]);
    // Null control: the same host under the same name in the case gives the same answer about the case.
    assert_eq!(
        elsewhere(std::slice::from_ref(&acme), "web01"),
        vec![held("acme", "web01")]
    );
    // Another key under the same name there does not bind.
    let other_key = other("acme", &[("10.0.0.5", "ssh-ed25519", 'B')]);
    assert!(elsewhere(std::slice::from_ref(&other_key), "10.0.0.5").is_empty());
    // The same key only in `default` does not bind, under any name.
    let default = other("default", &[("web01", "ssh-ed25519", 'A')]);
    assert!(elsewhere(std::slice::from_ref(&default), "10.0.0.5").is_empty());
    // The same key of another type does not bind.
    let rsa = other("acme", &[("web01", "ssh-rsa", 'A')]);
    assert!(elsewhere(std::slice::from_ref(&rsa), "10.0.0.5").is_empty());
    // Several hosts with the key in one case: the name of the target if it is there, else the first in order.
    let many = other(
        "acme",
        &[
            ("web01", "ssh-ed25519", 'A'),
            ("web02", "ssh-ed25519", 'A'),
            ("zzz", "ssh-ed25519", 'A'),
            ("aaa", "ssh-ed25519", 'B'),
        ],
    );
    assert_eq!(
        elsewhere(std::slice::from_ref(&many), "web02"),
        vec![held("acme", "web02")]
    );
    assert_eq!(
        elsewhere(std::slice::from_ref(&many), "zzz"),
        vec![held("acme", "zzz")]
    );
    assert_eq!(
        elsewhere(std::slice::from_ref(&many), "10.0.0.5"),
        vec![held("acme", "web01")]
    );
    // Several cases: each with its own name, in order of the cases.
    let beta = other("beta", &[("db7", "ssh-ed25519", 'A')]);
    assert_eq!(
        elsewhere(&[beta, acme.clone()], "10.0.0.5"),
        vec![held("acme", "web01"), held("beta", "db7")]
    );
    // The own case does not ask about a case: it is not among the others, and what it knows under another name
    // is no reason for a question.
    let mine = case_file(&[("web02", "ssh-ed25519", 'A')]);
    let d = decide(&mine, &[], "10.0.0.5", Some(&a));
    assert_eq!((d.state, d.elsewhere), (State::New, Vec::new()));
    // A key that the own case knows under the name of the target asks nothing even if another case has it too.
    let mine = case_file(&[("10.0.0.5", "ssh-ed25519", 'A')]);
    let d = decide(&mine, std::slice::from_ref(&acme), "10.0.0.5", Some(&a));
    assert_eq!((d.state, d.elsewhere), (State::Known, Vec::new()));
}

#[test]
fn the_states_have_the_names_of_the_record() {
    let changed = State::Changed {
        fingerprint: fp('A'),
        last_seen: Stamp::parse(LAST).unwrap(),
    };
    let other = State::OtherType { known: Vec::new() };
    let names = [
        (State::Known, "known"),
        (State::New, "new"),
        (changed, "changed"),
        (other, "other_type"),
        (State::Unknown, "unknown"),
    ];
    for (state, text) in names {
        assert_eq!(state.as_str(), text);
    }
}

// --- the texts

#[test]
fn the_question_names_both_cases_and_nothing_of_the_host_raw() {
    let this = name("beta");
    let d = |elsewhere: &[(&str, &str)]| Decision {
        state: State::New,
        elsewhere: elsewhere
            .iter()
            .map(|(case, host)| Elsewhere {
                case: (*case).to_string(),
                host: (*host).to_string(),
            })
            .collect(),
    };
    assert_eq!(
        binding_question("web01", &d(&[("acme-0142", "web01")]), &this).as_deref(),
        Some("web01 belongs to case acme-0142. Continue in case beta? [y/N]")
    );
    // Several cases: the first is named (they are in order).
    assert_eq!(
        binding_question(
            "web01",
            &d(&[("acme-0142", "web01"), ("zeta", "web01")]),
            &this
        )
        .as_deref(),
        Some("web01 belongs to case acme-0142. Continue in case beta? [y/N]")
    );
    // Another name in the other case: both names are said.
    assert_eq!(
        binding_question("10.0.0.5", &d(&[("acme-0142", "web01")]), &this).as_deref(),
        Some("10.0.0.5 has the host key of web01 in case acme-0142. Continue in case beta? [y/N]")
    );
    // The name of a host has no case.
    assert_eq!(
        binding_question("WEB01", &d(&[("acme-0142", "web01")]), &this).as_deref(),
        Some("WEB01 belongs to case acme-0142. Continue in case beta? [y/N]")
    );
    assert_eq!(binding_question("web01", &d(&[]), &this), None);
    let odd = binding_question("web\u{1b}[31m\u{202e}01", &d(&[("acme", "web01")]), &this).unwrap();
    assert!(
        !odd.contains('\u{1b}') && !odd.contains('\u{202e}'),
        "{odd:?}"
    );
    assert!(
        odd.contains("\\x1b") && odd.contains("\\u{202e}"),
        "{odd:?}"
    );
    // The name in the other case is made safe too.
    let odd = binding_question(
        "10.0.0.5",
        &d(&[("acme", "web\u{1b}[31m\u{202e}01")]),
        &this,
    )
    .unwrap();
    assert!(
        !odd.contains('\u{1b}') && !odd.contains('\u{202e}'),
        "{odd:?}"
    );
    assert!(
        odd.contains("\\x1b") && odd.contains("\\u{202e}"),
        "{odd:?}"
    );
}

fn changed_decision() -> Decision {
    Decision {
        state: State::Changed {
            fingerprint: fp('A'),
            last_seen: Stamp::parse(LAST).unwrap(),
        },
        elsewhere: Vec::new(),
    }
}

#[test]
fn the_explanation_of_a_changed_key_has_the_date_and_both_fingerprints() {
    let text = explanation("web01", &changed_decision(), &key("ssh-ed25519", 'B')).unwrap();
    for must in [
        "shld  the host key of web01 changed",
        "seen until   2026-12-27 10:15 UTC",
        "ssh-ed25519",
        &fp('A'),
        &fp('B'),
        "offered now",
        "Normal after a reinstall or a planned key change.",
        "looks the same when someone sits between you and the host",
        "Get the new fingerprint from the system owner on another channel first.",
        "SSHield does not touch known_hosts.",
    ] {
        assert!(text.contains(must), "{must:?} is missing in\n{text}");
    }
    assert!(
        text.lines().next().is_some_and(|l| l.starts_with("shld  ")),
        "{text}"
    );
    // It never suggests to switch the check off or to remove the entry.
    for never in [
        "StrictHostKeyChecking",
        "ssh-keygen",
        "known_hosts -",
        "rm ",
    ] {
        assert!(!text.contains(never), "{never:?} in\n{text}");
    }
    // Only the line breaks of the text itself are control characters.
    assert!(
        text.chars().all(|c| c == '\n' || !c.is_control()),
        "{text:?}"
    );
    // A state that needs no explanation has none (the null control of every case above).
    for state in [State::Known, State::New, State::Unknown] {
        let d = Decision {
            state,
            elsewhere: Vec::new(),
        };
        assert_eq!(explanation("web01", &d, &key("ssh-ed25519", 'B')), None);
    }
}

#[test]
fn the_explanation_of_another_type_says_so() {
    let d = Decision {
        state: State::OtherType {
            known: vec!["ssh-ed25519".to_string(), "ssh-rsa".to_string()],
        },
        elsewhere: Vec::new(),
    };
    let text = explanation("web01", &d, &key("ecdsa-sha2-nistp256", 'B')).unwrap();
    for must in [
        "web01",
        "another type",
        "ecdsa-sha2-nistp256",
        "ssh-ed25519",
        "ssh-rsa",
        &fp('B'),
        "SSHield does not touch known_hosts.",
    ] {
        assert!(text.contains(must), "{must:?} is missing in\n{text}");
    }
    assert!(!text.contains("changed"), "{text}");
    assert!(text.lines().next().is_some_and(|l| l.starts_with("shld  ")));
}

#[test]
fn text_from_a_host_or_a_file_is_shown_made_safe() {
    let hostile = "web\u{1b}[31m\u{7}\u{202e}\u{200b}\r01";
    let text = explanation(hostile, &changed_decision(), &key("ssh-ed25519", 'B')).unwrap();
    assert!(
        text.chars().all(|c| c == '\n' || !c.is_control()),
        "{text:?}"
    );
    assert!(!text.contains(['\u{202e}', '\u{200b}']), "{text:?}");
    assert!(
        text.contains("\\x1b") && text.contains("\\u{202e}"),
        "{text:?}"
    );
    // The type of the offered key and the types of the case come from the host and the file.
    let d = Decision {
        state: State::OtherType {
            known: vec!["x\u{1b}[2J".to_string()],
        },
        elsewhere: Vec::new(),
    };
    let text = explanation("web01", &d, &key("t\u{202e}t", 'B')).unwrap();
    assert!(
        text.chars().all(|c| c == '\n' || !c.is_control()),
        "{text:?}"
    );
    assert!(!text.contains('\u{202e}'), "{text:?}");
    // The messages of an error are made safe as well, and are one line.
    let error = CaseError {
        case: "acme".to_string(),
        cause: Cause::Broken("x\u{1b}[2J\n\u{202e}".to_string()),
    };
    let shown = error.to_string();
    assert!(shown.chars().all(|c| !c.is_control()), "{shown:?}");
    assert!(!shown.contains('\u{202e}'), "{shown:?}");
    assert!(shown.contains("acme") && shown.contains("\\x1b"), "{shown}");
    for cause in [
        Cause::NotConfirmed,
        Cause::Busy,
        Cause::TooLarge,
        Cause::Write("no room".to_string()),
    ] {
        let error = CaseError {
            case: "acme".to_string(),
            cause,
        };
        let shown = error.to_string();
        assert!(
            shown.contains("acme") && shown.contains(FILE_NAME),
            "{shown}"
        );
        assert!(!shown.contains('\n'), "{shown:?}");
    }
}

// --- learning

#[test]
fn a_key_is_learned_with_its_first_and_last_time_and_seen_again_only_moves_the_last() {
    let s = Store::new();
    let cases = s.cases();
    let acme = name("acme");
    s.dir("acme");
    assert_eq!(cases.read(&acme), Ok(None), "no file yet");
    // A new host.
    assert_eq!(
        cases.learn(&acme, "web01", &key("ssh-ed25519", 'A'), at(0), false),
        Ok(Learned::Added)
    );
    let expected = serde_json::json!({
        "v": 1,
        "hosts": {"web01": {"ssh-ed25519": {
            "fingerprint": fp('A'), "first_seen": stamp(0), "last_seen": stamp(0)}}}
    });
    assert_eq!(s.json("acme"), expected);
    // Seen again: the last time moves, the first stays, no question is needed.
    assert_eq!(
        cases.learn(&acme, "web01", &key("ssh-ed25519", 'A'), at(100), false),
        Ok(Learned::Refreshed)
    );
    assert_eq!(
        s.json("acme")["hosts"]["web01"]["ssh-ed25519"]["first_seen"],
        stamp(0)
    );
    assert_eq!(
        s.json("acme")["hosts"]["web01"]["ssh-ed25519"]["last_seen"],
        stamp(100)
    );
    // Another host; the name is kept in lower case.
    assert_eq!(
        cases.learn(&acme, "WEB02", &key("ssh-ed25519", 'B'), at(200), false),
        Ok(Learned::Added)
    );
    let read = cases.read(&acme).unwrap().unwrap();
    assert_eq!(
        read.hosts.keys().map(String::as_str).collect::<Vec<_>>(),
        ["web01", "web02"]
    );
    // The file and what is next to it: private, and nothing else (no temporary file is left).
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&s.file("acme")), 0o600);
    assert_eq!(mode(&s.dir("acme").join(LOCK_NAME)), 0o600);
    assert_eq!(s.names("acme"), [FILE_NAME, LOCK_NAME]);
}

#[test]
fn a_changed_key_and_another_type_are_learned_only_after_a_yes() {
    let s = Store::new();
    let cases = s.cases();
    let acme = name("acme");
    s.dir("acme");
    cases
        .learn(&acme, "web01", &key("ssh-ed25519", 'A'), at(0), false)
        .unwrap();
    let before = fs::read(s.file("acme")).unwrap();
    // Without a yes the file stays as it is, byte for byte.
    for offered in [key("ssh-ed25519", 'B'), key("ssh-rsa", 'C')] {
        let error = cases
            .learn(&acme, "web01", &offered, at(50), false)
            .unwrap_err();
        assert_eq!(error.cause, Cause::NotConfirmed, "{offered:?}");
        assert_eq!(fs::read(s.file("acme")).unwrap(), before, "{offered:?}");
    }
    // With a yes: the changed key replaces the old one, with its own first time.
    assert_eq!(
        cases.learn(&acme, "web01", &key("ssh-ed25519", 'B'), at(60), true),
        Ok(Learned::Replaced)
    );
    let entry = &s.json("acme")["hosts"]["web01"]["ssh-ed25519"];
    assert_eq!(
        (entry["fingerprint"].as_str(), entry["first_seen"].as_str()),
        (Some(fp('B').as_str()), Some(stamp(60).as_str()))
    );
    // Another type is added next to the first.
    assert_eq!(
        cases.learn(&acme, "web01", &key("ssh-rsa", 'C'), at(70), true),
        Ok(Learned::Added)
    );
    assert_eq!(
        s.json("acme")["hosts"]["web01"].as_object().unwrap().len(),
        2
    );
    // A yes is never wrong for a key that needs none (new, known): the answer of the user covers the other question.
    assert_eq!(
        cases.learn(&acme, "web09", &key("ssh-rsa", 'D'), at(80), true),
        Ok(Learned::Added)
    );
    assert_eq!(
        cases.learn(&acme, "web09", &key("ssh-rsa", 'D'), at(90), true),
        Ok(Learned::Refreshed)
    );
}

#[test]
fn the_case_default_learns_like_any_other() {
    let s = Store::new();
    s.dir("default");
    let default = name("default");
    assert_eq!(
        s.cases()
            .learn(&default, "web01", &key("ssh-ed25519", 'A'), at(0), false),
        Ok(Learned::Added)
    );
    assert!(s.cases().read(&default).unwrap().is_some());
}

#[test]
fn only_what_can_be_read_back_is_written() {
    let s = Store::new();
    let acme = name("acme");
    s.dir("acme");
    let cases = s.cases();
    // Null control.
    assert_eq!(
        cases.learn(&acme, "web01", &key("ssh-ed25519", 'A'), at(0), false),
        Ok(Learned::Added)
    );
    let before = fs::read(s.file("acme")).unwrap();
    let bad_print = Offered {
        key_type: "ssh-ed25519".to_string(),
        fingerprint: "SHA256:short".to_string(),
    };
    let cert = key("ssh-ed25519-cert-v01@openssh.com", 'A');
    for (why, host, offered) in [
        ("host with a blank", "a b", key("ssh-ed25519", 'A')),
        ("empty host", "", key("ssh-ed25519", 'A')),
        ("host with a line break", "a\nb", key("ssh-ed25519", 'A')),
        ("fingerprint", "web02", bad_print),
        ("type of a certificate", "web02", cert),
        ("type with a blank", "web02", key("ssh ed25519", 'A')),
    ] {
        let error = cases.learn(&acme, host, &offered, at(1), true).unwrap_err();
        assert!(matches!(error.cause, Cause::Write(_)), "{why}: {error:?}");
        assert_eq!(fs::read(s.file("acme")).unwrap(), before, "{why}");
    }
    assert!(
        cases.read(&acme).unwrap().is_some(),
        "the file is still read"
    );
}

#[test]
fn a_case_without_a_folder_is_an_error_and_reads_as_nothing_known() {
    let s = Store::new();
    let cases = s.cases();
    let acme = name("acme");
    assert_eq!(cases.read(&acme), Ok(None));
    let error = cases
        .learn(&acme, "web01", &key("ssh-ed25519", 'A'), at(0), false)
        .unwrap_err();
    assert!(matches!(error.cause, Cause::Write(_)), "{error:?}");
    assert!(!s.store.join("cases/acme").exists(), "nothing was made");
    // No folder of cases at all.
    let empty = Store::new();
    fs::remove_dir(empty.store.join("cases")).unwrap();
    assert_eq!(empty.cases().read(&acme), Ok(None));
    assert!(empty.cases().read_others(&acme).cases.is_empty());
    assert!(empty.cases().read_others(&acme).notes.is_empty());
}

#[test]
fn a_file_above_the_limit_cannot_take_another_host_and_a_refresh_still_fits() {
    let s = Store::new();
    let cases = s.cases();
    let acme = name("acme");
    s.dir("acme");
    let of = |n: u32| {
        let mut file = CaseFile::empty();
        for i in 0..n {
            file.hosts.insert(
                format!("host{i:06}"),
                BTreeMap::from([("ssh-ed25519".to_string(), seen('A', FIRST, LAST))]),
            );
        }
        serde_json::to_vec_pretty(&file).unwrap()
    };
    let (one, hundred) = (of(1).len(), of(101).len());
    let each = (hundred - one) / 100;
    let n = u32::try_from((usize::try_from(FILE_MAX).unwrap() - 400 - one) / each).unwrap() + 1;
    let mut text = of(n);
    let len = text.len() as u64;
    assert!(
        (FILE_MAX - 1000..FILE_MAX).contains(&len),
        "the set-up is near the limit: {len}"
    );
    text.push(b'\n');
    s.put("acme", &text);
    // A refresh of a host that is there keeps the size (same width of the time).
    assert_eq!(
        cases.learn(
            &acme,
            "host000001",
            &key("ssh-ed25519", 'A'),
            UNIX_EPOCH + Duration::from_secs(1_800_000_000),
            false
        ),
        Ok(Learned::Refreshed)
    );
    // New hosts are added until the file would pass the limit; then it is refused and stays as it is.
    let mut refused = None;
    for i in 0..20 {
        let before = fs::read(s.file("acme")).unwrap();
        match cases.learn(
            &acme,
            &format!("extra{i:02}"),
            &key("ssh-ed25519", 'A'),
            at(0),
            false,
        ) {
            Ok(_) => assert!(fs::metadata(s.file("acme")).unwrap().len() <= FILE_MAX),
            Err(e) => {
                assert_eq!(fs::read(s.file("acme")).unwrap(), before);
                refused = Some(e.cause);
                break;
            }
        }
    }
    assert_eq!(refused, Some(Cause::TooLarge));
}

#[test]
fn a_file_of_exactly_the_limit_is_written_and_one_byte_more_is_refused() {
    let hosts = |n: u32| {
        let mut file = CaseFile::empty();
        for i in 0..n {
            file.hosts.insert(
                format!("host{i:06}"),
                BTreeMap::from([("ssh-ed25519".to_string(), seen('A', &stamp(0), &stamp(0)))]),
            );
        }
        file
    };
    let text_of = |file: &CaseFile| {
        let mut text = serde_json::to_vec_pretty(file).unwrap();
        text.push(b'\n');
        text
    };
    // The host name (1 to 255 bytes) is the knob: each byte of it is one byte of the file.
    let with = |file: &CaseFile, host: &str| {
        let mut more = file.clone();
        more.hosts.insert(
            host.to_string(),
            BTreeMap::from([("ssh-ed25519".to_string(), seen('B', &stamp(5), &stamp(5)))]),
        );
        text_of(&more).len() as u64
    };
    let size_of = |n: u32| text_of(&hosts(n)).len() as u64;
    let each = size_of(101) - size_of(100);
    let mut n = u32::try_from((FILE_MAX - 300) / each).unwrap();
    // The host name that makes the file exactly as large as the limit: each byte of it is one byte of the file.
    let exact = loop {
        let base = hosts(n);
        let (len, with_one) = (text_of(&base).len() as u64, with(&base, "h"));
        let k = FILE_MAX.checked_sub(len + (with_one - len) - 1);
        match k.map(|k| usize::try_from(k).unwrap()) {
            Some(k) if (1..=255).contains(&k) => break (base, k),
            Some(k) if k > 255 => n += 1,
            _ => n -= 1,
        }
    };
    let (base, exact) = exact;
    let learn = |k: usize| {
        let s = Store::new();
        let acme = name("acme");
        s.put("acme", &text_of(&base));
        let result = s.cases().learn(
            &acme,
            &"h".repeat(k),
            &key("ssh-ed25519", 'B'),
            at(5),
            false,
        );
        (result, fs::metadata(s.file("acme")).unwrap().len())
    };
    assert_eq!(learn(exact), (Ok(Learned::Added), FILE_MAX));
    let (result, len) = learn(exact + 1);
    assert_eq!(result.unwrap_err().cause, Cause::TooLarge);
    assert_eq!(len, text_of(&base).len() as u64, "not written");
}

// --- reading

/// A valid `case.json` padded with blanks to exactly `len` bytes.
fn padded(len: u64) -> Vec<u8> {
    let mut text = br#"{"v":1,"hosts":{}}"#.to_vec();
    text.resize(usize::try_from(len).unwrap(), b' ');
    text
}

fn good_text() -> Vec<u8> {
    serde_json::to_vec(&case_file(&[("web01", "ssh-ed25519", 'A')])).unwrap()
}

fn is_broken<T: std::fmt::Debug>(result: Result<T, CaseError>) -> bool {
    matches!(
        result,
        Err(CaseError {
            cause: Cause::Broken(_),
            ..
        })
    )
}

#[test]
fn a_file_that_is_not_a_case_file_is_a_message_and_is_never_overwritten() {
    let s = Store::new();
    let acme = name("acme");
    let cases = s.cases();
    // Null control: the good text is read.
    s.put("acme", &good_text());
    assert_eq!(cases.read(&acme).unwrap().unwrap().hosts.len(), 1);
    let big = FILE_MAX + 1;
    let mut bad: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("cut", good_text()[..20].to_vec()),
        ("not an object", b"[]".to_vec()),
        ("text", b"hello".to_vec()),
        ("NUL bytes", vec![0u8; 100]),
        ("no version", br#"{"hosts":{}}"#.to_vec()),
        ("another version", br#"{"v":2,"hosts":{}}"#.to_vec()),
        ("unknown field", br#"{"v":1,"hosts":{},"x":1}"#.to_vec()),
        ("above the limit by one byte", padded(big)),
        ("a file of 100 MB", padded(100 << 20)),
    ];
    let entry = |host: &str, key_type: &str, print: &str, first: &str, last: &str| {
        serde_json::to_vec(&serde_json::json!({"v": 1, "hosts": {host: {key_type: {
            "fingerprint": print, "first_seen": first, "last_seen": last}}}}))
        .unwrap()
    };
    let (f, l) = (fp('A'), LAST);
    bad.push((
        "host with a blank",
        entry("a b", "ssh-ed25519", &f, FIRST, l),
    ));
    bad.push(("empty host", entry("", "ssh-ed25519", &f, FIRST, l)));
    bad.push((
        "host with an escape",
        entry("a\u{1b}[2J", "ssh-ed25519", &f, FIRST, l),
    ));
    bad.push((
        "type with a blank",
        entry("web01", "ssh ed25519", &f, FIRST, l),
    ));
    bad.push((
        "a certificate type (the file holds base types)",
        entry("web01", "ssh-ed25519-cert-v01@openssh.com", &f, FIRST, l),
    ));
    bad.push((
        "short fingerprint",
        entry("web01", "ssh-ed25519", "SHA256:x", FIRST, l),
    ));
    bad.push((
        "md5 fingerprint",
        entry("web01", "ssh-ed25519", "MD5:00:11", FIRST, l),
    ));
    bad.push((
        "time without a date",
        entry("web01", "ssh-ed25519", &f, "yesterday", l),
    ));
    bad.push((
        "time of 30 February",
        entry(
            "web01",
            "ssh-ed25519",
            &f,
            FIRST,
            "2026-02-30T10:15:00.000Z",
        ),
    ));
    bad.push((
        "time with a zone",
        entry(
            "web01",
            "ssh-ed25519",
            &f,
            FIRST,
            "2026-12-27T10:15:00.000+01:00",
        ),
    ));
    bad.push((
        "an entry with another field",
        serde_json::to_vec(
            &serde_json::json!({"v": 1, "hosts": {"web01": {"ssh-ed25519": {
            "fingerprint": fp('A'), "first_seen": FIRST, "last_seen": LAST, "more": 1}}}}),
        )
        .unwrap(),
    ));
    for (why, text) in bad {
        let path = s.put("acme", &text);
        let shown = why.to_string();
        let again = cases.read(&acme);
        assert!(is_broken(again), "read: {shown}");
        let learned = within(60, {
            let (store, acme) = (s.store.clone(), acme.clone());
            move || Cases::new(&store).learn(&acme, "web02", &key("ssh-ed25519", 'B'), at(0), true)
        });
        assert!(is_broken(learned), "learn: {shown}");
        assert_eq!(
            fs::read(&path).unwrap(),
            text,
            "{shown}: the file must stay as it was"
        );
        assert!(
            s.names("acme")
                .iter()
                .all(|n| n == FILE_NAME || n == LOCK_NAME),
            "{shown}: no temporary file, got {:?}",
            s.names("acme")
        );
    }
    // Null control again: exactly at the limit the file is read.
    s.put("acme", &padded(FILE_MAX));
    assert!(cases.read(&acme).unwrap().is_some());
    // ... and to its last byte: a file whose last byte is the closing brace is not read one byte short.
    let json = br#"{"v":1,"hosts":{}}"#;
    let mut tail = vec![b' '; usize::try_from(FILE_MAX).unwrap() - json.len()];
    tail.extend_from_slice(json);
    assert_eq!(u64::try_from(tail.len()).unwrap(), FILE_MAX);
    s.put("acme", &tail);
    assert!(cases.read(&acme).unwrap().is_some());
}

#[test]
fn the_reason_texts_say_what_is_wrong_with_a_file_or_a_folder() {
    let of = |code: Option<i32>, kind: io::ErrorKind| match code {
        Some(code) => io::Error::from_raw_os_error(code),
        None => io::Error::from(kind),
    };
    let link = why_file(&of(Some(libc::ELOOP), io::ErrorKind::Other));
    assert_eq!(link, "it is a symbolic link");
    let owner = why_file(&of(None, io::ErrorKind::InvalidData));
    assert_eq!(
        owner,
        "it is not a regular file of this user, or others can write to it"
    );
    let rights = why_file(&of(None, io::ErrorKind::PermissionDenied));
    assert_eq!(rights, "this user may not read it");
    let other = why_file(&of(None, io::ErrorKind::Other));
    assert_eq!(other, "it cannot be opened");
    let folder = why_folder(&of(None, io::ErrorKind::InvalidData));
    assert_eq!(
        folder,
        "its folder is not a folder of this user, or others can write to it"
    );
    let other = why_folder(&of(None, io::ErrorKind::PermissionDenied));
    assert_eq!(
        other,
        "its folder is a link, is not a folder or cannot be opened"
    );
}

#[test]
fn a_link_a_pipe_a_directory_open_rights_and_another_owner_are_refused_and_nothing_is_touched() {
    let s = Store::new();
    let acme = name("acme");
    let cases = s.cases();
    let refused = |s: &Store, why: &str| {
        let (store, acme2) = (s.store.clone(), acme.clone());
        let read = within(10, move || Cases::new(&store).read(&acme2));
        assert!(is_broken(read), "read: {why}");
        let (store, acme2) = (s.store.clone(), acme.clone());
        let learn = within(10, move || {
            Cases::new(&store).learn(&acme2, "web02", &key("ssh-ed25519", 'B'), at(0), true)
        });
        assert!(is_broken(learn), "learn: {why}");
    };
    // A link to a good file: refused, the target is not written, the link stays a link.
    let target = s.base.join("elsewhere.json");
    fs::write(&target, good_text()).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&target, s.dir("acme").join(FILE_NAME)).unwrap();
    refused(&s, "link");
    assert_eq!(fs::read(&target).unwrap(), good_text());
    assert!(fs::symlink_metadata(s.file("acme")).unwrap().is_symlink());
    fs::remove_file(s.file("acme")).unwrap();
    // A pipe.
    let fifo = s.file("acme");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    refused(&s, "pipe");
    fs::remove_file(&fifo).unwrap();
    // A directory.
    DirBuilder::new()
        .mode(0o700)
        .create(s.file("acme"))
        .unwrap();
    refused(&s, "directory");
    fs::remove_dir(s.file("acme")).unwrap();
    // Open rights.
    let path = s.put("acme", &good_text());
    for mode in [0o666, 0o620, 0o602] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        refused(&s, &format!("file mode {mode:o}"));
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(s.dir("acme"), fs::Permissions::from_mode(0o770)).unwrap();
    refused(&s, "folder of the case open to the group");
    fs::set_permissions(s.dir("acme"), fs::Permissions::from_mode(0o700)).unwrap();
    // The folder of the case is a link.
    let real = s.dir("real");
    s.put("real", &good_text());
    symlink(&real, s.store.join("cases/linked")).unwrap();
    let linked = name("linked");
    assert!(is_broken(cases.read(&linked)));
    assert!(is_broken(cases.learn(
        &linked,
        "web02",
        &key("ssh-ed25519", 'B'),
        at(0),
        true
    )));
    // Another owner: the same files, read as another user (the folder is not his).
    let other = Cases::as_user(&s.store, uid() + 1);
    assert!(is_broken(other.read(&acme)));
    assert!(is_broken(other.learn(
        &acme,
        "web02",
        &key("ssh-ed25519", 'B'),
        at(0),
        true
    )));
    // Null control: all of it put right, the owner reads and learns.
    assert!(cases.read(&acme).unwrap().is_some());
    assert_eq!(
        cases.learn(&acme, "web02", &key("ssh-ed25519", 'B'), at(0), false),
        Ok(Learned::Added)
    );
}

#[test]
fn a_file_of_100_megabytes_is_refused_by_its_size_without_being_read() {
    let s = Store::new();
    let acme = name("acme");
    let path = s.put("acme", &[]);
    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(100 << 20)
        .unwrap();
    let store = s.store.clone();
    let started = Instant::now();
    let acme2 = acme.clone();
    let read = within(20, move || Cases::new(&store).read(&acme2));
    assert!(is_broken(read));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(fs::metadata(&path).unwrap().len(), 100 << 20, "not touched");
}

// --- the other cases

#[test]
fn the_other_cases_are_read_and_a_broken_one_only_costs_a_note() {
    let s = Store::new();
    let current = name("current");
    s.put("acme", &good_text());
    s.put("beta", &good_text());
    s.put("current", &good_text());
    // Null control: two good cases, the current one left out, no note.
    let others = s.cases().read_others(&current);
    assert_eq!(
        others
            .cases
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>(),
        ["acme", "beta"]
    );
    assert!(others.notes.is_empty(), "{:?}", others.notes);
    assert_eq!(
        others.cases[0].file,
        case_file(&[("web01", "ssh-ed25519", 'A')])
    );
    // A broken one, a link, a 100 MB file, a name that is a file: a note each, the good ones are still there.
    s.put("broken", b"{");
    let target = s.base.join("t.json");
    fs::write(&target, good_text()).unwrap();
    symlink(&target, s.dir("linked").join(FILE_NAME)).unwrap();
    let huge = s.put("huge", &[]);
    OpenOptions::new()
        .write(true)
        .open(huge)
        .unwrap()
        .set_len(100 << 20)
        .unwrap();
    fs::write(s.store.join("cases/afile"), b"x").unwrap();
    // `default` never binds and is not read: even a broken file there is no note. Names that are no case are skipped.
    s.put("default", b"garbage");
    DirBuilder::new()
        .mode(0o700)
        .create(s.store.join("cases/Not A Case"))
        .unwrap();
    let store = s.store.clone();
    let others = within(30, move || Cases::new(&store).read_others(&name("current")));
    assert_eq!(
        others
            .cases
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>(),
        ["acme", "beta"]
    );
    assert_eq!(others.notes.len(), 4, "{:?}", others.notes);
    for case in ["afile", "broken", "huge", "linked"] {
        assert!(
            others
                .notes
                .iter()
                .any(|n| n.contains(case) && n.contains("skipped")),
            "{case}: {:?}",
            others.notes
        );
    }
    for note in &others.notes {
        assert!(note.chars().all(|c| !c.is_control()), "{note:?}");
    }
}

#[test]
fn the_other_cases_are_read_up_to_16_megabytes_and_1000_folders() {
    let s = Store::new();
    let current = name("current");
    // Bytes: 16 files of 1 MiB fit (exactly 16 MiB is not above the limit); the 17th does not.
    for i in 0..16 {
        s.put(&format!("c{i:02}"), &padded(FILE_MAX));
    }
    let others = s.cases().read_others(&current);
    assert_eq!(others.cases.len(), 16);
    assert!(others.notes.is_empty(), "{:?}", others.notes);
    s.put("c16", &padded(FILE_MAX));
    s.put("c17", &padded(FILE_MAX));
    let others = s.cases().read_others(&current);
    assert_eq!(others.cases.len(), 16, "the 17th is not read");
    assert_eq!(others.notes.len(), 1, "{:?}", others.notes);
    assert!(others.notes[0].contains("16 MiB"), "{:?}", others.notes);
    // Folders: 1000 are looked at (a folder without a file counts), the 1001st is not.
    let many = Store::new();
    for i in 0..999 {
        many.dir(&format!("d{i:03}"));
    }
    many.put("zz", &good_text());
    let others = many.cases().read_others(&current);
    assert_eq!(others.cases.len(), 1, "the 1000th folder is read");
    assert!(others.notes.is_empty(), "{:?}", others.notes);
    many.dir("d999");
    let others = many.cases().read_others(&current);
    assert!(others.cases.is_empty(), "zz is the 1001st and is not read");
    assert_eq!(others.notes.len(), 1, "{:?}", others.notes);
    assert!(others.notes[0].contains("1000"), "{:?}", others.notes);
}

// --- writing

#[test]
fn a_full_disk_leaves_the_file_as_it_was_and_no_temporary_file() {
    let s = Store::new();
    let cases = s.cases();
    let acme = name("acme");
    s.dir("acme");
    cases
        .learn(&acme, "web01", &key("ssh-ed25519", 'A'), at(0), false)
        .unwrap();
    let before = fs::read(s.file("acme")).unwrap();
    DISK_FULL.set(true);
    let error = cases
        .learn(&acme, "web02", &key("ssh-ed25519", 'B'), at(10), false)
        .unwrap_err();
    DISK_FULL.set(false);
    assert!(matches!(error.cause, Cause::Write(_)), "{error:?}");
    assert!(error.to_string().contains("the disk is full"), "{error}");
    assert_eq!(fs::read(s.file("acme")).unwrap(), before);
    assert_eq!(s.names("acme"), [FILE_NAME, LOCK_NAME]);
    // The lock was given back: the next try works (null control).
    assert_eq!(
        cases.learn(&acme, "web02", &key("ssh-ed25519", 'B'), at(10), false),
        Ok(Learned::Added)
    );
}

#[test]
fn a_lock_that_another_session_holds_gives_busy_after_the_wait_and_never_a_lost_entry() {
    let s = Store::new();
    let cases = s.cases();
    let acme = name("acme");
    let dir = s.dir("acme");
    let lock = dir.join(LOCK_NAME);
    fs::write(&lock, b"").unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    let holder = File::open(&lock).unwrap();
    holder.lock().unwrap();
    let started = Instant::now();
    let error = cases
        .learn_in(
            &acme,
            "web01",
            &key("ssh-ed25519", 'A'),
            at(0),
            no_answer(),
            Duration::from_millis(300),
        )
        .unwrap_err();
    assert_eq!(error.cause, Cause::Busy);
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!s.file("acme").exists(), "nothing was written");
    // Null control: without the holder it works at once.
    drop(holder);
    assert_eq!(
        cases.learn_in(
            &acme,
            "web01",
            &key("ssh-ed25519", 'A'),
            at(0),
            no_answer(),
            Duration::from_millis(300)
        ),
        Ok(Learned::Added)
    );
    // The wait ends when the lock is given back, not only at its end.
    let holder = File::open(&lock).unwrap();
    holder.lock().unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        drop(holder);
    });
    let started = Instant::now();
    let learned = cases.learn_in(
        &acme,
        "web02",
        &key("ssh-ed25519", 'B'),
        at(0),
        no_answer(),
        Duration::from_secs(10),
    );
    release.join().unwrap();
    assert_eq!(learned, Ok(Learned::Added));
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn a_lock_file_that_is_a_link_or_a_pipe_is_refused_and_holds_nothing_up() {
    let s = Store::new();
    let acme = name("acme");
    let dir = s.dir("acme");
    let lock = dir.join(LOCK_NAME);
    let learn = |s: &Store| {
        let (store, acme) = (s.store.clone(), acme.clone());
        within(10, move || {
            Cases::new(&store).learn(&acme, "web01", &key("ssh-ed25519", 'A'), at(0), false)
        })
    };
    let target = s.base.join("lock-target");
    fs::write(&target, b"").unwrap();
    symlink(&target, &lock).unwrap();
    assert!(matches!(
        learn(&s),
        Err(CaseError {
            cause: Cause::Write(_),
            ..
        })
    ));
    fs::remove_file(&lock).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(&lock)
            .status()
            .unwrap()
            .success()
    );
    assert!(matches!(
        learn(&s),
        Err(CaseError {
            cause: Cause::Write(_),
            ..
        })
    ));
    fs::remove_file(&lock).unwrap();
    // A lock file that others can write to is not trusted either.
    fs::write(&lock, b"").unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(matches!(
        learn(&s),
        Err(CaseError {
            cause: Cause::Write(_),
            ..
        })
    ));
    assert!(!s.file("acme").exists(), "nothing was written");
    // Null control: the same file with its rights put right works.
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(learn(&s), Ok(Learned::Added));
}

#[test]
fn a_reader_never_sees_a_half_written_file() {
    let s = Store::new();
    let acme = name("acme");
    s.dir("acme");
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader = {
        let (store, stop, acme) = (s.store.clone(), stop.clone(), acme.clone());
        std::thread::spawn(move || {
            let (mut reads, mut bad) = (0u32, 0u32);
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                match Cases::new(&store).read(&acme) {
                    Ok(_) => reads += 1,
                    Err(_) => bad += 1,
                }
            }
            (reads, bad)
        })
    };
    for i in 0..60 {
        s.cases()
            .learn(
                &acme,
                &format!("web{i:02}"),
                &key("ssh-ed25519", 'A'),
                at(i),
                false,
            )
            .unwrap();
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let (reads, bad) = reader.join().unwrap();
    assert!(reads > 0);
    assert_eq!(bad, 0, "a read failed while the file was replaced");
    assert_eq!(s.cases().read(&acme).unwrap().unwrap().hosts.len(), 60);
}

/// The other process of the test below: reads what to do from the environment and does nothing without it, so that a
/// normal run of all tests passes it at once.
#[test]
fn worker_of_the_two_process_test() {
    let Some(spec) = std::env::var_os("SHLD_CASE_WORKER") else {
        return;
    };
    let spec = spec.to_string_lossy().into_owned();
    let mut parts = spec.split('\n');
    let (store, case, prefix, count, go) = (
        parts.next().unwrap(),
        parts.next().unwrap(),
        parts.next().unwrap(),
        parts.next().unwrap().parse::<u32>().unwrap(),
        parts.next().unwrap(),
    );
    let started = Instant::now();
    while !Path::new(go).exists() {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "no start signal"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let cases = Cases::new(Path::new(store));
    let case = name(case);
    for i in 0..count {
        let host = format!("{prefix}-{i:03}");
        cases
            .learn(
                &case,
                &host,
                &key("ssh-ed25519", 'A'),
                at(u64::from(i)),
                false,
            )
            .unwrap();
    }
}

/// Starts two processes of this program that learn 20 hosts each into one case at the same time. `locked` false turns
/// the lock off in both (a switch of the tests only). Returns how many hosts the file holds.
fn two_processes(locked: bool) -> usize {
    let s = Store::new();
    let acme = name("acme");
    s.dir("acme");
    let go = s.base.join("go");
    let exe = std::env::current_exe().unwrap();
    let mut children = Vec::new();
    for prefix in ["p1", "p2"] {
        let spec = format!(
            "{}\nacme\n{prefix}\n20\n{}",
            s.store.display(),
            go.display()
        );
        let mut command = Command::new(&exe);
        command
            .args([
                "--exact",
                "case::tests::worker_of_the_two_process_test",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("SHLD_CASE_WORKER", spec)
            .env("SHLD_CASE_SLOW", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if !locked {
            command.env("SHLD_CASE_NO_LOCK", "1");
        }
        children.push(command.spawn().unwrap());
    }
    fs::write(&go, b"").unwrap();
    let started = Instant::now();
    for child in &mut children {
        loop {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            if started.elapsed() > Duration::from_secs(120) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("a worker did not end");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    s.cases().read(&acme).unwrap().unwrap().hosts.len()
}

#[test]
fn two_sessions_of_one_case_in_two_processes_lose_no_entry() {
    assert_eq!(two_processes(true), 40);
}

#[test]
fn null_control_without_the_lock_two_processes_do_lose_entries() {
    let held = two_processes(false);
    assert!(
        held < 40,
        "{held} of 40: the race did not happen, so the test above proves nothing"
    );
}

#[test]
fn the_limits_are_the_fixed_ones() {
    // The other tests build their inputs from these constants, so a changed constant must be seen here.
    assert_eq!(FILE_MAX, 1 << 20);
    assert_eq!((OTHERS_MAX, OTHERS_BYTES_MAX), (1000, 16 << 20));
    assert_eq!(LOCK_WAIT, Duration::from_secs(5));
    assert_eq!((FILE_NAME, LOCK_NAME), ("case.json", "case.lock"));
}

#[test]
fn a_folder_of_cases_that_cannot_be_read_is_said_and_a_folder_that_is_gone_is_not() {
    // `cases` is a file: it cannot be read as a folder (not the same as no folder)
    let base = crate::testdir::fresh("shl-cs-");
    DirBuilder::new()
        .mode(0o700)
        .create(base.join("st"))
        .unwrap();
    fs::write(base.join("st").join("cases"), b"").unwrap();
    let others = Cases::new(&base.join("st")).read_others(&name("acme"));
    assert!(others.cases.is_empty());
    assert_eq!(
        others.notes,
        ["shld: the folder of the cases cannot be read"]
    );
    // a name that was listed and is not there any more: nothing, no note (null control: a broken one is said)
    let t = Store::new();
    let gone = t
        .cases()
        .read_named(&["ghost".to_string()], Others::default());
    assert!(
        gone.cases.is_empty() && gone.notes.is_empty(),
        "{:?}",
        gone.notes
    );
    t.dir("broken");
    fs::write(t.file("broken"), b"not json").unwrap();
    let said = t
        .cases()
        .read_named(&["broken".to_string()], Others::default());
    assert_eq!(said.notes.len(), 1, "{:?}", said.notes);
}

fn no_answer() -> Answer<'static> {
    Answer {
        confirmed: false,
        shown: None,
    }
}
