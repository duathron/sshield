//! A directory of its own for a unit test, under `/tmp` (the short path matters: a control socket in it has a limit).

use std::io::Read;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

/// A new directory with a random name, mode 0700. `create_dir` fails when the name exists (a link, a file, a directory
/// of another user), so a test never works in, or through, something that was put there before. The caller removes it.
pub fn fresh(prefix: &str) -> PathBuf {
    let mut random = [0u8; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .unwrap();
    let name: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let path = PathBuf::from(format!("/tmp/{prefix}{name}"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .unwrap();
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_directories_differ_have_mode_0700_and_the_name_has_the_prefix() {
        use std::os::unix::fs::PermissionsExt;
        let (a, b) = (fresh("shl-td-"), fresh("shl-td-"));
        assert_ne!(a, b);
        assert!(a.to_string_lossy().starts_with("/tmp/shl-td-"));
        assert_eq!(
            std::fs::metadata(&a).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let _ = std::fs::remove_dir(&a);
        let _ = std::fs::remove_dir(&b);
    }
}
