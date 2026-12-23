//! Folder sessions: whole trees, odd names, failures that stay local, and rerunning.
mod common;
use common::*;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

fn sample(root: &std::path::Path) {
    std::fs::create_dir_all(root.join("a/b/c")).unwrap();
    std::fs::create_dir_all(root.join("empty/inner")).unwrap();
    std::fs::write(root.join("top"), noise(10, 1)).unwrap();
    std::fs::write(root.join("a/zero"), b"").unwrap();
    std::fs::write(root.join("a/big"), noise(5 * MIB + 3, 2)).unwrap();
    std::fs::write(root.join("a/b/c/deep file"), noise(MIB, 3)).unwrap();
    std::fs::write(root.join(OsStr::from_bytes(b"a/not\xff\xfeutf8\n")), b"raw").unwrap();
}

#[test]
fn trees_copy_in_all_directions() {
    let d = Scratch::new("tree");
    let bin = fake_ssh(&d.0, "");
    let src = d.path("src");
    sample(&src);
    for z in [false, true] {
        for push in [false, true] {
            let dst = d.path(&format!("dst-{z}-{push}"));
            let mut c = cp(&bin);
            c.arg("-r");
            if z {
                c.arg("-z");
            }
            let (a, b) = if push {
                (src.display().to_string(), remote(&dst))
            } else {
                (remote(&src), dst.display().to_string())
            };
            let o = run(c.args([a, b]));
            assert!(o.status.success(), "z={z} push={push}: {}", err(&o));
            assert!(tree(&src) == tree(&dst), "z={z} push={push}");
            assert!(err(&o).contains("done 5 files"), "{}", err(&o));
        }
    }
}

#[test]
fn many_small_files_use_one_session() {
    let d = Scratch::new("many");
    let bin = fake_ssh(&d.0, &format!("echo x >> '{}/logins'", d.0.display()));
    let src = d.path("src");
    for i in 0..5000 {
        let dir = src.join(format!("d{}", i % 50));
        if i < 50 {
            std::fs::create_dir_all(&dir).unwrap();
        }
        std::fs::write(dir.join(format!("f{i}")), format!("file {i}")).unwrap();
    }
    let o = run(cp(&bin).arg("-r").arg(remote(&src)).arg(d.path("dst")));
    assert!(o.status.success(), "{}", err(&o));
    assert!(tree(&src) == tree(&d.path("dst")));
    assert_eq!(std::fs::read_to_string(d.path("logins")).unwrap(), "x\n");
}

#[test]
fn links_are_skipped_with_a_warning() {
    let d = Scratch::new("links");
    let bin = fake_ssh(&d.0, "");
    let src = d.path("src");
    sample(&src);
    symlink("/etc/passwd", src.join("a/link")).unwrap();
    for push in [false, true] {
        let dst = d.path(&format!("dst{push}"));
        let (a, b) = if push {
            (src.display().to_string(), remote(&dst))
        } else {
            (remote(&src), dst.display().to_string())
        };
        let o = run(cp(&bin).arg("-r").args([a, b]));
        assert!(o.status.success(), "{}", err(&o));
        assert_eq!(err(&o).matches("skipped 1 symlink").count(), 1, "{}", err(&o));
        assert_eq!(err(&o).matches("bbx:   a/link").count(), 1, "{}", err(&o));
        assert!(dst.join("a/link").symlink_metadata().is_err());
    }
}

#[test]
fn one_bad_file_does_not_stop_the_rest() {
    let d = Scratch::new("onebad");
    let bin = fake_ssh(&d.0, "");
    let src = d.path("src");
    sample(&src);
    std::fs::write(src.join("a/secret"), b"no").unwrap();
    std::fs::set_permissions(src.join("a/secret"), std::fs::Permissions::from_mode(0o000)).unwrap();
    // The destination has a folder where a file must go, and a link where a folder must go.
    for push in [false, true] {
        let dst = d.path(&format!("dst{push}"));
        std::fs::create_dir_all(dst.join("top")).unwrap();
        std::fs::create_dir_all(d.path("outside")).unwrap();
        symlink(d.path("outside"), dst.join("empty")).unwrap();
        let (a, b) = if push {
            (src.display().to_string(), remote(&dst))
        } else {
            (remote(&src), dst.display().to_string())
        };
        let o = run(cp(&bin).arg("-r").args([a, b]));
        let e = err(&o);
        assert!(!o.status.success(), "{e}");
        assert!(e.contains("failed: a/secret: Permission denied"), "{e}");
        assert!(e.contains("failed: top: destination exists and is not a regular file"), "{e}");
        assert!(e.contains("failed: empty: ") && e.contains("symlink"), "{e}");
        assert!(e.contains("file(s) were not copied"), "{e}");
        assert_eq!(e.matches("a/secret").count(), 1, "reported once: {e}");
        assert!(std::fs::read(dst.join("a/big")).unwrap() == noise(5 * MIB + 3, 2));
        assert_eq!(std::fs::read_dir(d.path("outside")).unwrap().count(), 0, "nothing escaped");
    }
}

#[test]
fn private_files_and_folders_stay_private() {
    let d = Scratch::new("private");
    let bin = fake_ssh(&d.0, "umask 022");
    let src = d.path("src");
    std::fs::create_dir_all(src.join("priv")).unwrap();
    let chmod = |p: &std::path::Path, m| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
    };
    let mode = |p: std::path::PathBuf| std::fs::metadata(p).unwrap().mode() & 0o777;
    for f in ["key", "priv/a", "run.sh", "replaced"] {
        std::fs::write(src.join(f), f).unwrap();
        chmod(&src.join(f), 0o644);
    }
    chmod(&src.join("key"), 0o600);
    chmod(&src.join("run.sh"), 0o755);
    chmod(&src.join("priv"), 0o700);
    chmod(&src, 0o750);
    for flag in ["-r", "--preserve"] {
        let dst = d.path(&format!("dst{flag}"));
        let o = run(cp(&bin).args(["-r", flag]).arg(&src).arg(remote(&dst)));
        assert!(o.status.success(), "{}", err(&o));
        let got = ["", "priv", "key", "priv/a", "run.sh"].map(|p| mode(dst.join(p)));
        assert_eq!(got, [0o750, 0o700, 0o600, 0o644, 0o755], "{flag}");
        // A replaced file keeps its own mode, unless the source's was asked for.
        chmod(&dst.join("replaced"), 0o600);
        let o = run(cp(&bin).args(["-r", flag]).arg(&src).arg(remote(&dst)));
        assert!(o.status.success(), "{}", err(&o));
        assert_eq!(mode(dst.join("replaced")), if flag == "-r" { 0o600 } else { 0o644 });
    }
}

#[test]
fn a_failed_start_leaves_no_folder_and_links_are_not_followed() {
    let d = Scratch::new("root");
    std::fs::create_dir(d.path("real")).unwrap();
    std::fs::write(d.path("in"), b"x").unwrap();
    symlink(d.path("real"), d.path("link")).unwrap();
    let sink = |out: &str| {
        run(bbx()
            .args(["sink", "-r", "-l", "127.0.0.1:0", "-o", out])
            .env("BBX_IO_TIMEOUT_SECS", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped()))
    };
    for p in ["link", "link/"] {
        let o = sink(d.path(p).to_str().unwrap());
        assert!(err(&o).contains("destination is a symlink"), "{}", err(&o));
    }
    let o = sink(d.path("link/.").to_str().unwrap());
    assert!(err(&o).contains("accept timed out"), "{}", err(&o));
    let o = sink(d.path("new").to_str().unwrap());
    assert!(!o.status.success() && !d.path("new").exists(), "{}", err(&o));
}

#[test]
fn large_folders_fit_the_usual_open_file_limit() {
    let d = Scratch::new("fds");
    let bin = fake_ssh(&d.0, "ulimit -n 1024");
    let (src, dst) = (d.path("src"), d.path("dst"));
    std::fs::create_dir(&src).unwrap();
    for i in 0..3000 {
        std::fs::write(src.join(format!("f{i}")), format!("{i:0>3000}")).unwrap();
    }
    for flag in ["-r", "-A"] {
        let o = run(cp(&bin).args(["-r", "-s", "64", flag]).arg(&src).arg(remote(&dst)));
        assert!(o.status.success(), "{flag}: {}", err(&o));
    }
    assert!(tree(&src) == tree(&dst));
}

#[test]
fn rerun_with_compare_skips_finished_files() {
    let d = Scratch::new("rerun");
    let bin = fake_ssh(&d.0, "");
    let (src, dst) = (d.path("src"), d.path("dst"));
    sample(&src);
    let go = || {
        let o = run(cp(&bin).args(["-r", "-A"]).arg(remote(&src)).arg(&dst));
        assert!(o.status.success(), "{}", err(&o));
        assert!(tree(&src) == tree(&dst));
        reused(&err(&o))
    };
    assert_eq!(go(), 0);
    let ino = std::fs::metadata(dst.join("a/big")).unwrap().ino();
    let total = (5 * MIB + 3 + MIB + 10 + 3) as u64;
    assert_eq!(go(), total);
    assert_eq!(std::fs::metadata(dst.join("a/big")).unwrap().ino(), ino);
    std::fs::write(src.join("top"), noise(10, 99)).unwrap();
    assert_eq!(go(), total - 10);
}

#[test]
fn leftover_partials_are_not_copied_as_files() {
    let d = Scratch::new("leftover");
    let bin = fake_ssh(&d.0, "");
    let src = d.path("src");
    sample(&src);
    std::fs::write(src.join(".top.bbx.partial"), b"junk").unwrap();
    let o = run(cp(&bin).arg("-r").arg(remote(&src)).arg(d.path("dst")));
    assert!(!o.status.success());
    assert!(err(&o).contains("unfinished bbx copy"), "{}", err(&o));
    assert_eq!(std::fs::read(d.path("dst/top")).unwrap(), noise(10, 1));
    assert!(!d.path("dst/.top.bbx.partial").exists());
}

#[test]
fn preserve_applies_folder_modes_last() {
    let d = Scratch::new("dirmode");
    let bin = fake_ssh(&d.0, "");
    let (src, dst) = (d.path("src"), d.path("dst"));
    sample(&src);
    let ro = std::fs::Permissions::from_mode(0o555);
    std::fs::set_permissions(src.join("a/b"), ro.clone()).unwrap();
    std::fs::set_permissions(src.join("a"), ro).unwrap();
    let o = run(cp(&bin).args(["-r", "--preserve"]).arg(remote(&src)).arg(&dst));
    let mode = |p: &str| std::fs::metadata(dst.join(p)).unwrap().mode() & 0o777;
    let modes = (mode("a"), mode("a/b"));
    for p in ["a", "a/b"] {
        for root in [&src, &dst] {
            let rw = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(root.join(p), rw).unwrap();
        }
    }
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(modes, (0o555, 0o555));
    assert!(tree(&src) == tree(&dst));
}

#[test]
fn mode_mismatches_are_explained() {
    let d = Scratch::new("mismatch");
    let src = d.path("src");
    sample(&src);
    let (k, _) = pair(&src, &d.path("out"), &[], &["-r"]);
    assert!(err(&k).contains("use -r on both ends"), "{}", err(&k));
    let o = run(bbx()
        .args(["source", "-l", "127.0.0.1:0", "-i"])
        .arg(&src)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped()));
    assert!(err(&o).contains("is a folder; use -r"), "{}", err(&o));
}
