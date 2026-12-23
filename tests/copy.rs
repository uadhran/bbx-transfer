//! Whole-file copies: sizes, flags, roles, permissions, and clear errors.
mod common;
use common::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

#[test]
fn sizes_and_stream_counts() {
    let d = Scratch::new("sizes");
    for (i, n) in [0, 1, 65535, 65536, MIB - 1, MIB, MIB + 1, 5 * MIB + 17].into_iter().enumerate() {
        let (src, dst) = (d.path(&format!("in{i}")), d.path(&format!("out{i}")));
        std::fs::write(&src, noise(n, i as u64)).unwrap();
        for s in ["1", "3", "64"] {
            for enc in ["-e", "-E"] {
                pair_ok(&src, &dst, &["-s", s, enc], &["-s", s, enc]);
                assert!(std::fs::read(&dst).unwrap() == noise(n, i as u64), "size {n} -s {s} {enc}");
                assert!(!partial_of(&dst).exists());
                std::fs::remove_file(&dst).unwrap();
            }
        }
    }
}

#[test]
fn source_can_listen_and_sink_can_dial() {
    let d = Scratch::new("reverse");
    let (src, dst) = (d.path("in"), d.path("out"));
    std::fs::write(&src, noise(3 * MIB, 1)).unwrap();
    let mut c = bbx();
    c.args(["source", "-l", "127.0.0.1:0", "-i"]).arg(&src);
    let l = listen(c);
    let mut k = bbx();
    k.args(["sink", "-a", &format!("127.0.0.1:{}", l.port), "-k", &l.key, "-o"]).arg(&dst);
    let o = run(k.stderr(std::process::Stdio::piped()));
    assert!(o.status.success(), "{}", err(&o));
    assert!(wait(l.child, 20).status.success());
    assert!(std::fs::read(&src).unwrap() == std::fs::read(&dst).unwrap());
}

#[test]
fn hash_off_verify_and_rate_limit() {
    let d = Scratch::new("flags");
    let (src, dst) = (d.path("in"), d.path("out"));
    std::fs::write(&src, noise(2 * MIB + 5, 2)).unwrap();
    pair_ok(&src, &dst, &["-C"], &["-C"]);
    pair_ok(&src, &dst, &["-C", "--verify"], &["-C"]);
    pair_ok(&src, &dst, &["--verify"], &[]);
    assert!(std::fs::read(&src).unwrap() == std::fs::read(&dst).unwrap());
    let t = std::time::Instant::now();
    pair_ok(&src, &dst, &[], &["-x", "2M"]);
    let s = t.elapsed().as_secs_f64();
    assert!((0.8..4.0).contains(&s), "2 MiB at 2 MiB/s took {s}s");
    let (k, s) = pair(&src, &dst, &["-c"], &["-C"]);
    assert!(!k.status.success() && !s.status.success());
    assert!(err(&k).contains("did not enable BLAKE3"), "{}", err(&k));
}

#[test]
fn preserve_keeps_mode_and_time() {
    let d = Scratch::new("preserve");
    let (src, dst) = (d.path("in"), d.path("out"));
    std::fs::write(&src, b"x").unwrap();
    std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o440)).unwrap();
    let t = std::time::UNIX_EPOCH + std::time::Duration::new(1_000_000_000, 123_456_789);
    let f = std::fs::File::open(&src).unwrap();
    f.set_times(std::fs::FileTimes::new().set_modified(t)).unwrap();
    pair_ok(&src, &dst, &["--preserve"], &[]);
    let m = std::fs::metadata(&dst).unwrap();
    assert_eq!((m.mode() & 0o7777, m.modified().unwrap()), (0o440, t));
    // Without it, a new file gets the source's mode, reduced by the umask as `cp` does.
    let plain = d.path("plain");
    pair_ok(&src, &plain, &[], &[]);
    std::fs::write(d.path("ref"), b"").unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o7777;
    assert_eq!(mode(&plain), mode(&d.path("ref")) & 0o440);
}

#[test]
fn bad_destinations_are_refused_before_copying() {
    let d = Scratch::new("dests");
    let src = d.path("in");
    std::fs::write(&src, b"data").unwrap();
    for (dst, want) in [
        (d.0.clone(), "is a folder"),
        (d.path("missing/out"), "No such file"),
        (d.path(".x.bbx.partial"), "reserved"),
    ] {
        let o = run(bbx()
            .args(["sink", "-l", "127.0.0.1:0", "-o"])
            .arg(&dst)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped()));
        assert!(!o.status.success() && err(&o).contains(want), "{dst:?}: {}", err(&o));
    }
    // A pipe is not replaced.
    let fifo = d.path("fifo");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    let (k, s) = pair(&src, &fifo, &[], &[]);
    assert!(!k.status.success() && !s.status.success());
    assert!(err(&s).contains("not a regular file"), "{}", err(&s));
}

#[test]
fn removed_and_old_flags_explain_themselves() {
    let o = run(bbx().args(["source", "-R", "5"]).stderr(std::process::Stdio::piped()));
    assert!(err(&o).contains("resuming is automatic"), "{}", err(&o));
    let o = run(bbx().args(["sink", "--proto", "4"]).stderr(std::process::Stdio::piped()));
    assert!(err(&o).contains("same version"), "{}", err(&o));
}

#[test]
fn cp_in_all_four_directions() {
    let d = Scratch::new("cp4");
    let bin = fake_ssh(&d.0, "");
    let src = d.path("it's $HOME in");
    std::fs::write(&src, noise(3 * MIB + 9, 4)).unwrap();
    for z in [false, true] {
        for push in [false, true] {
            let dst = d.path(&format!("out {z} {push}"));
            let mut c = cp(&bin);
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
            assert!(std::fs::read(&src).unwrap() == std::fs::read(&dst).unwrap());
            assert_eq!(err(&o).matches("done").count(), 1, "{}", err(&o));
        }
    }
}

#[test]
fn cp_reports_remote_problems_once_and_clearly() {
    let d = Scratch::new("cperr");
    let bin = fake_ssh(&d.0, "");
    let o = run(cp(&bin).arg(remote(&d.path("nope"))).arg(d.path("out")));
    assert!(!o.status.success() && err(&o).contains("No such file"), "{}", err(&o));
    assert!(!d.path("out").exists());

    std::fs::write(d.path("in"), b"x").unwrap();
    let o = run(cp(&bin).arg(d.path("in")).arg(remote(&d.path("no/dir/out"))));
    assert!(!o.status.success() && err(&o).contains("No such file"), "{}", err(&o));

    // A 1.x agent rejects the first flag it does not know.
    let old = fake_ssh(&d.path("old"), "echo 'bbx: unknown flag --proto' >&2; exit 1");
    let late = fake_ssh(&d.path("late"), "exec >&- 2>&-; sleep 0.3; exit 127");
    for push in [true, false] {
        let (a, b) = if push {
            (d.path("in").display().to_string(), remote(&d.path("out")))
        } else {
            (remote(&d.path("in")), d.path("out").display().to_string())
        };
        let o = run(cp(&old).args([a, b]));
        assert!(err(&o).contains("remote bbx is 1.x"), "{}", err(&o));

        // The remote program is not where we look for it.
        let (a, b) = if push {
            (d.path("in").display().to_string(), remote(&d.path("out")))
        } else {
            (remote(&d.path("in")), d.path("out").display().to_string())
        };
        for ssh in [&bin, &late] {
            let o = run(cp(ssh).env("BBX_REMOTE", "/no/such/bbx").args([&a, &b]));
            assert!(!o.status.success() && err(&o).contains("set BBX_REMOTE"), "{}", err(&o));
        }
    }
}

#[test]
fn json_events_are_valid_and_complete() {
    let d = Scratch::new("json");
    let bin = fake_ssh(&d.0, "");
    std::fs::write(d.path("in"), noise(MIB, 1)).unwrap();
    let o = run(cp(&bin).args(["-J", "-P", "1"]).arg(d.path("in")).arg(remote(&d.path("out"))));
    assert!(o.status.success(), "{}", err(&o));
    let out = String::from_utf8(o.stdout).unwrap();
    let done: Vec<_> = out.lines().filter(|l| l.contains(r#""event":"done""#)).collect();
    assert_eq!(done.len(), 1, "{out}");
    assert!(done[0].contains(r#""bytes":1048576,"total":1048576"#), "{out}");
    assert!(done[0].contains(r#""reused_bytes":0"#) && done[0].contains(r#""encrypted":true"#));
}
