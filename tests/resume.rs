//! Interrupted copies continue, and nothing a run leaves behind can corrupt the result.
mod common;
use common::*;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn data_blocks(p: &Path) -> u64 {
    // Reserved but unwritten space counts in st_blocks, so look for written data instead.
    let f = std::fs::File::open(p).unwrap();
    let mut b = vec![0u8; MIB];
    let mut n = 0;
    let mut off = 0;
    while let Ok(r) = f.read_at(&mut b, off) {
        if r == 0 {
            break;
        }
        n += b[..r].iter().any(|x| *x != 0) as u64;
        off += r as u64;
    }
    n
}

/// Start a throttled copy, wait for some data, then `kill -9` one or both ends.
fn interrupted(d: &Scratch, src: &Path, dst: &Path, kill_sink: bool, kill_source: bool, blocks: u64) {
    let mut c = bbx();
    c.args(["sink", "-l", "127.0.0.1:0", "-s", "4", "-o"]).arg(dst);
    let mut l = listen(c);
    let mut s = bbx()
        .args(["source", "-a", &format!("127.0.0.1:{}", l.port), "-k", &l.key, "-s", "4"])
        .args(["-x", "16M", "-i"])
        .arg(src)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let part = partial_of(dst);
    let end = Instant::now() + Duration::from_secs(20);
    while !part.exists() || data_blocks(&part) < blocks {
        assert!(Instant::now() < end, "no data arrived in {:?}", d.0);
        std::thread::sleep(Duration::from_millis(20));
    }
    if kill_sink {
        l.child.kill().unwrap();
    }
    if kill_source {
        s.kill().unwrap();
    }
    let (k, s) = (wait(l.child, 20), wait(s, 20));
    assert!(!k.status.success() && !s.status.success());
    assert!(part.exists(), "partial must be kept");
    if kill_source && !kill_sink {
        assert!(err(&k).contains("run the same command to resume"), "{}", err(&k));
    }
}

#[test]
fn killed_copies_resume_and_the_old_destination_survives() {
    let size = 24 * MIB + 333;
    for (i, (sink, source)) in [(true, false), (false, true), (true, true)].into_iter().enumerate() {
        let d = Scratch::new("kill");
        let (src, dst) = (d.path("in"), d.path("out"));
        std::fs::write(&src, noise(size, i as u64)).unwrap();
        std::fs::write(&dst, b"previous version").unwrap();
        interrupted(&d, &src, &dst, sink, source, 6);
        assert_eq!(std::fs::read(&dst).unwrap(), b"previous version");
        interrupted(&d, &src, &dst, sink, source, 14);
        let (k, s) = pair_ok(&src, &dst, &[], &[]);
        assert!(std::fs::read(&src).unwrap() == std::fs::read(&dst).unwrap());
        assert!(!partial_of(&dst).exists());
        // 14 chunks had data; up to one per stream was unfinished in each of two runs.
        assert!(reused(&k) >= 6 * MIB as u64, "{k}");
        assert_eq!(reused(&k), reused(&s), "both ends agree");
    }
}

fn with_partial(change: impl Fn(&std::fs::File, &mut Vec<u8>)) -> (u64, u64) {
    let d = Scratch::new("bad");
    let (src, dst) = (d.path("in"), d.path("out"));
    let mut want = noise(8 * MIB + 100, 9);
    let part = partial_of(&dst);
    std::fs::write(&part, &want).unwrap();
    change(&std::fs::OpenOptions::new().write(true).open(&part).unwrap(), &mut want);
    std::fs::write(&src, &want).unwrap();
    let (k, _) = pair_ok(&src, &dst, &[], &[]);
    assert!(std::fs::read(&dst).unwrap() == want);
    (reused(&k), want.len() as u64)
}

#[test]
fn damaged_partials_are_repaired() {
    let m = MIB as u64;
    let (r, n) = with_partial(|_, _| {});
    assert_eq!(r, n, "a complete partial sends nothing");
    let (r, n) = with_partial(|f, _| f.write_all_at(b"X", 3 * m + 7).unwrap());
    assert_eq!(r, n - m, "one flipped byte costs one chunk");
    let (r, _) = with_partial(|f, _| f.set_len(2 * m + 5).unwrap());
    assert_eq!(r, 2 * m, "shortened");
    let (r, n) = with_partial(|f, _| f.set_len(20 * m).unwrap());
    assert_eq!(r, n, "too long");
    let (r, _) = with_partial(|f, _| f.write_all_at(&vec![0; 9 * MIB], 0).unwrap());
    assert_eq!(r, 0, "zeros");
    let (r, n) = with_partial(|_, src| src[0] ^= 1);
    assert_eq!(r, n - m, "source changed between runs");
    let (r, _) = with_partial(|_, src| src.truncate(MIB + 1));
    assert_eq!(r, m + 1, "source got shorter");
    // A source that is itself all zeros must still come out right.
    let (_, _) = with_partial(|_, src| src.iter_mut().for_each(|b| *b = 0));
}

#[test]
fn fresh_ignores_the_partial() {
    let d = Scratch::new("fresh");
    let (src, dst) = (d.path("in"), d.path("out"));
    std::fs::write(&src, noise(3 * MIB, 1)).unwrap();
    std::fs::copy(&src, partial_of(&dst)).unwrap();
    let (k, _) = pair_ok(&src, &dst, &["--fresh"], &[]);
    assert_eq!(reused(&k), 0);
    assert!(std::fs::read(&src).unwrap() == std::fs::read(&dst).unwrap());
}

#[test]
fn compare_reuses_the_existing_destination() {
    let d = Scratch::new("compare");
    let (src, dst) = (d.path("in"), d.path("out"));
    let m = MIB as u64;
    let mut data = noise(6 * MIB + 50, 1);
    std::fs::write(&src, &data).unwrap();
    std::fs::write(&dst, &data).unwrap();
    let ino = std::fs::metadata(&dst).unwrap().ino();
    let (k, _) = pair_ok(&src, &dst, &["-A"], &[]);
    assert_eq!(reused(&k), data.len() as u64);
    assert_eq!(std::fs::metadata(&dst).unwrap().ino(), ino, "an identical file is left alone");

    data[2 * MIB + 1] ^= 1;
    data.extend_from_slice(&noise(MIB, 2));
    std::fs::write(&src, &data).unwrap();
    let (k, _) = pair_ok(&src, &dst, &["-A", "--verify"], &[]);
    assert_eq!(reused(&k), 5 * m);
    assert!(std::fs::read(&dst).unwrap() == data);

    // Shorter source: everything it has matches, but the destination must still shrink.
    data.truncate(2 * MIB);
    std::fs::write(&src, &data).unwrap();
    let (k, _) = pair_ok(&src, &dst, &["-A"], &[]);
    assert_eq!(reused(&k), 2 * m);
    assert!(std::fs::read(&dst).unwrap() == data);

    // Partial and destination each hold part of the new file.
    let new = noise(4 * MIB, 7);
    std::fs::write(&src, &new).unwrap();
    std::fs::write(&dst, &new[..2 * MIB]).unwrap();
    let p = std::fs::File::create(partial_of(&dst)).unwrap();
    p.set_len(4 * m).unwrap();
    p.write_all_at(&new[2 * MIB..3 * MIB], 2 * m).unwrap();
    drop(p);
    let (k, _) = pair_ok(&src, &dst, &["-A"], &[]);
    assert_eq!(reused(&k), 3 * m);
    assert!(std::fs::read(&dst).unwrap() == new);

    // Without -A an existing destination is replaced, not compared.
    let (k, _) = pair_ok(&src, &dst, &[], &[]);
    assert_eq!(reused(&k), 0);
}

#[test]
fn a_source_that_changes_while_copying_fails() {
    let d = Scratch::new("change");
    let (src, dst) = (d.path("in"), d.path("out"));
    std::fs::write(&src, noise(16 * MIB, 1)).unwrap();
    std::fs::write(&dst, b"previous").unwrap();
    let mut c = bbx();
    c.args(["sink", "-l", "127.0.0.1:0", "-o"]).arg(&dst);
    let l = listen(c);
    let s = bbx()
        .args(["source", "-a", &format!("127.0.0.1:{}", l.port), "-k", &l.key, "-x", "16M", "-i"])
        .arg(&src)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    while !partial_of(&dst).exists() {
        std::thread::sleep(Duration::from_millis(5));
    }
    let f = std::fs::OpenOptions::new().append(true).open(&src).unwrap();
    std::io::Write::write_all(&mut &f, b"more").unwrap();
    let (k, s) = (wait(l.child, 20), wait(s, 20));
    assert!(!k.status.success() && !s.status.success());
    assert!(err(&s).contains("source changed"), "{}", err(&s));
    assert_eq!(std::fs::read(&dst).unwrap(), b"previous");
    pair_ok(&src, &dst, &[], &[]);
    assert!(std::fs::read(&src).unwrap() == std::fs::read(&dst).unwrap());
}

#[test]
fn planted_and_busy_partials_are_refused() {
    let d = Scratch::new("planted");
    let (src, dst, victim) = (d.path("in"), d.path("out"), d.path("victim"));
    std::fs::write(&src, noise(2 * MIB, 1)).unwrap();
    let part = partial_of(&dst);
    let refused = |why: &str| {
        let (k, s) = pair(&src, &dst, &[], &[]);
        assert!(!k.status.success() && !s.status.success());
        assert!(err(&s).contains(why), "want {why:?}: {}", err(&s));
        assert!(!dst.exists());
    };
    std::fs::write(&victim, b"keep me").unwrap();
    std::os::unix::fs::symlink(&victim, &part).unwrap();
    refused("symlink");
    std::fs::remove_file(&part).unwrap();
    std::fs::hard_link(&victim, &part).unwrap();
    refused("hard link");
    // --fresh removes the planted name and leaves what it pointed to alone.
    pair_ok(&src, &dst, &["--fresh"], &[]);
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
    std::fs::remove_file(&dst).unwrap();

    std::fs::create_dir(&part).unwrap();
    refused("partial file");
    std::fs::remove_dir(&part).unwrap();

    let held = std::fs::File::create(&part).unwrap();
    held.try_lock().unwrap();
    refused("another bbx");
    drop(held);
    pair_ok(&src, &dst, &[], &[]);
}

#[test]
fn retry_reconnects_and_resumes() {
    for push in [true, false] {
        let d = Scratch::new("retry");
        // The first remote agent is killed partway, like a dropped connection. The second
        // does not start, as when the network is still down.
        let bin = fake_ssh(
            &d.0,
            &format!(
                "if mkdir '{0}/first' 2>/dev/null; then exec 3<&0; sh -c \"$1\" <&3 & p=$!; \
                 while [ ! -e '{0}/cut' ]; do sleep 0.05; done; \
                 pkill -9 -P $p; kill -9 $p; exit 255; fi; \
                 if mkdir '{0}/second' 2>/dev/null; then exit 1; fi",
                d.0.display()
            ),
        );
        let (src, dst) = (d.path("in"), d.path("out"));
        std::fs::write(&src, noise(20 * MIB, 3)).unwrap();
        let (a, b) = if push {
            (src.display().to_string(), remote(&dst))
        } else {
            (remote(&src), dst.display().to_string())
        };
        let c = cp(&bin)
            .env("BBX_RETRY_WAIT_SECS", "1")
            .args(["--retry", "2", "-x", "12M", "-s", "4"])
            .args([a, b])
            .spawn()
            .unwrap();
        let part = partial_of(&dst);
        let end = Instant::now() + Duration::from_secs(20);
        while !part.exists() || data_blocks(&part) < 6 {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(20));
        }
        std::fs::write(d.path("cut"), b"").unwrap();
        let o = wait(c, 60);
        assert!(o.status.success(), "push={push}: {}", err(&o));
        assert!(err(&o).contains("retry 2 of 2"), "{}", err(&o));
        assert!(reused(&err(&o)) >= 2 * MIB as u64, "{}", err(&o));
        assert!(std::fs::read(&src).unwrap() == std::fs::read(&dst).unwrap());
    }
}

/// Fills a memory-backed filesystem for a moment, which can stall the whole machine.
/// Run it alone: `cargo test --test resume -- --ignored`.
#[test]
#[ignore]
fn full_disk_keeps_the_partial_and_the_destination() {
    // Needs a small filesystem without root; the runtime folder is one on most systems.
    let Some(run) = std::env::var_os("XDG_RUNTIME_DIR") else { return };
    let out = Command::new("df").args(["-B1", "--output=avail"]).arg(&run).output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let Some(avail) = text.lines().nth(1).and_then(|l| l.trim().parse::<u64>().ok()) else { return };
    if avail > 64 << 30 {
        return;
    }
    let d = Scratch::new("full");
    let src = d.path("in");
    std::fs::File::create(&src).unwrap().set_len(avail + (64 << 20)).unwrap();
    let small = Path::new(&run).join(format!("bbx-full-{}", std::process::id()));
    std::fs::create_dir(&small).unwrap();
    let dst = small.join("out");
    let r = std::panic::catch_unwind(|| {
        std::fs::write(&dst, b"previous").unwrap();
        let (k, s) = pair(&src, &dst, &[], &[]);
        assert!(!k.status.success() && !s.status.success());
        assert!(err(&s).contains("not enough disk space"), "{}", err(&s));
        assert!(!partial_of(&dst).exists(), "an empty partial is not worth keeping");
        std::fs::write(partial_of(&dst), noise(MIB, 1)).unwrap();
        let (_, s) = pair(&src, &dst, &[], &[]);
        assert!(err(&s).contains("not enough disk space"), "{}", err(&s));
        assert!(partial_of(&dst).exists(), "earlier progress is kept");
        assert_eq!(std::fs::read(&dst).unwrap(), b"previous");
    });
    std::fs::remove_dir_all(&small).unwrap();
    r.unwrap();
}
