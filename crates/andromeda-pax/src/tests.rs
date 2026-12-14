//! One test per refusal (T10-18, coordinator 2026-12-13), and round trips.

use super::*;

fn archive(build: impl FnOnce(&mut Writer<Vec<u8>>)) -> Vec<u8> {
    let mut w = Writer::new(Vec::new());
    build(&mut w);
    w.finish().unwrap()
}

fn read_all(bytes: &[u8]) -> Result<Vec<(Entry, Vec<u8>)>, PaxError> {
    let mut r = Reader::new(bytes);
    let mut out = Vec::new();
    while let Some(entry) = r.next_entry()? {
        let mut data = Vec::new();
        if entry.kind == Kind::File {
            r.copy_data(&mut data)?;
        }
        out.push((entry, data));
    }
    Ok(out)
}

fn refused(bytes: &[u8]) -> String {
    match read_all(bytes) {
        Err(PaxError::Refused { reason, .. }) => reason,
        other => panic!("not refused: {other:?}"),
    }
}

/// A raw header with a recomputed checksum, after `edit`.
fn raw(name: &str, typeflag: u8, size: u64, edit: impl FnOnce(&mut [u8; BLOCK])) -> [u8; BLOCK] {
    let mut h = ustar(name.as_bytes(), typeflag, 0o644, "kernel", size);
    edit(&mut h);
    resum(&mut h);
    h
}

fn resum(h: &mut [u8; BLOCK]) {
    h[148..156].fill(b' ');
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    octal(&mut h[148..155], u64::from(sum));
    h[155] = b' ';
}

/// Blocks then the end marker.
fn blocks(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(p);
        out.resize(out.len().div_ceil(BLOCK) * BLOCK, 0);
    }
    out.extend_from_slice(&[0; 2 * BLOCK]);
    out
}

#[test]
fn files_and_directories_round_trip() {
    let long = format!("andromeda-state/{}/x.txt", "d".repeat(150));
    let bytes = archive(|w| {
        w.dir("andromeda-state", 0o755, "kernel").unwrap();
        w.file("andromeda-state/a", 0o600, "harness", 3, &mut &b"abc"[..])
            .unwrap();
        w.file("andromeda-state/empty", 0o644, "kernel", 0, &mut &b""[..])
            .unwrap();
        w.file(&long, 0o640, "kernel", 600, &mut &[7_u8; 600][..])
            .unwrap();
        w.file("andromeda-state/ü", 0o600, "tool", 1, &mut &b"z"[..])
            .unwrap();
    });
    assert_eq!(bytes.len() % BLOCK, 0);
    let entries = read_all(&bytes).unwrap();
    let got: Vec<_> = entries
        .iter()
        .map(|(e, d)| (e.path.as_str(), e.kind, e.mode, e.owner.as_str(), d.len()))
        .collect();
    assert_eq!(
        got,
        [
            ("andromeda-state", Kind::Dir, 0o755, "kernel", 0),
            ("andromeda-state/a", Kind::File, 0o600, "harness", 3),
            ("andromeda-state/empty", Kind::File, 0o644, "kernel", 0),
            (long.as_str(), Kind::File, 0o640, "kernel", 600),
            ("andromeda-state/ü", Kind::File, 0o600, "tool", 1),
        ]
    );
    assert_eq!(entries[1].1, b"abc");
}

#[test]
fn unread_data_is_skipped() {
    let bytes = archive(|w| {
        w.file("a", 0o600, "kernel", 700, &mut &[1_u8; 700][..])
            .unwrap();
        w.file("b", 0o600, "kernel", 1, &mut &b"x"[..]).unwrap();
    });
    let mut r = Reader::new(&bytes[..]);
    assert_eq!(r.next_entry().unwrap().unwrap().path, "a");
    assert_eq!(r.next_entry().unwrap().unwrap().path, "b");
    assert!(r.next_entry().unwrap().is_none());
    assert!(r.next_entry().unwrap().is_none());
}

#[test]
fn the_writer_refuses_what_the_reader_would() {
    let mut w = Writer::new(Vec::new());
    for bad in ["/abs", "a/../b", "a//b", "./a", "", "a\0b"] {
        assert!(w.dir(bad, 0o755, "kernel").is_err(), "{bad:?}");
    }
    w.dir("a", 0o755, "kernel").unwrap();
    assert!(w.dir("a", 0o755, "kernel").is_err(), "twice");
    assert!(w.dir("b", 0o4755, "kernel").is_ok());
    assert!(w.dir("c", 0o17777, "kernel").is_err(), "mode");
    assert!(w.dir("d", 0o755, "has space").is_err(), "owner");
    assert!(
        w.file("e", 0o600, "kernel", 5, &mut &b"abc"[..]).is_err(),
        "short"
    );
    let mut w = Writer::new(Vec::new());
    assert!(
        w.file("f", 0o600, "kernel", 2, &mut &b"abc"[..]).is_err(),
        "long"
    );
}

#[test]
fn links_devices_fifos_and_other_types_are_refused() {
    for (flag, what) in [
        (b'1', "hard link"),
        (b'2', "symbolic link"),
        (b'3', "character device"),
        (b'4', "block device"),
        (b'6', "fifo"),
        (b'7', "contiguous"),
        (b'S', "GNU sparse"),
        (b'L', "GNU long name"),
        (b'K', "GNU long link"),
        (b'g', "global header"),
        (b'\0', "old regular file"),
    ] {
        let reason = refused(&blocks(&[&raw("x", flag, 0, |_| {})]));
        assert!(reason.contains("entry type"), "{what}: {reason}");
    }
}

#[test]
fn a_link_name_is_refused() {
    let h = raw("x", b'0', 0, |h| {
        h[157..161].copy_from_slice(b"/etc");
    });
    assert_eq!(refused(&blocks(&[&h])), "a link name");
}

#[test]
fn absolute_dotdot_empty_and_dot_paths_are_refused() {
    for path in ["/etc/passwd", "a/../../b", "..", "a//b", "./a", "a/."] {
        let reason = refused(&blocks(&[&raw(path, b'0', 0, |_| {})]));
        assert!(reason.contains("path"), "{path}: {reason}");
    }
    // The same through an extended header.
    let records = pax_record("path", "../outside");
    let pax = raw("PaxHeader", b'x', records.len() as u64, |_| {});
    let reason = refused(&blocks(&[&pax, &records, &raw("x", b'0', 0, |_| {})]));
    assert!(reason.contains("path"), "{reason}");
}

#[test]
fn a_path_twice_is_refused() {
    let bytes = blocks(&[&raw("a", b'0', 0, |_| {}), &raw("a", b'0', 0, |_| {})]);
    assert!(refused(&bytes).contains("twice"));
    // A directory and a file of one name, too.
    let bytes = blocks(&[&raw("a/", b'5', 0, |_| {}), &raw("a", b'0', 0, |_| {})]);
    assert!(refused(&bytes).contains("twice"));
}

#[test]
fn malformed_headers_are_refused() {
    let mut h = raw("x", b'0', 0, |_| {});
    h[0] = b'y';
    assert!(refused(&blocks(&[&h])).contains("checksum"), "checksum");
    let h = raw("x", b'0', 0, |h| {
        h[257..263].copy_from_slice(b"ustar ");
    });
    assert!(refused(&blocks(&[&h])).contains("ustar"), "GNU magic");
    let h = raw("x", b'0', 0, |h| {
        h[124] = 0x80;
    });
    assert!(
        refused(&blocks(&[&h])).contains("base-256"),
        "base-256 size"
    );
    let h = raw("x", b'0', 0, |h| {
        h[124..136].copy_from_slice(b"0000000009x\0");
    });
    assert!(refused(&blocks(&[&h])).contains("size"), "size digits");
    let h = raw("x", b'0', 0, |h| {
        h[100..108].copy_from_slice(b"0017777\0");
    });
    assert!(refused(&blocks(&[&h])).contains("mode"), "mode");
    let h = raw("x", b'0', 0, |h| {
        h[0..3].copy_from_slice(b"\xff\xfe\xfd");
    });
    assert!(refused(&blocks(&[&h])).contains("UTF-8"), "name");
    let h = raw("x", b'0', 0, |h| {
        h[505] = 1;
    });
    assert!(refused(&blocks(&[&h])).contains("past"), "tail bytes");
    let h = raw("x", b'0', 0, |h| {
        h[265..270].copy_from_slice(b"a b c");
    });
    assert!(refused(&blocks(&[&h])).contains("owner"), "owner");
}

#[test]
fn oversize_entries_and_extended_headers_are_refused() {
    let records = pax_record("size", &(MAX_FILE + 1).to_string());
    let pax = raw("PaxHeader", b'x', records.len() as u64, |_| {});
    let reason = refused(&blocks(&[&pax, &records, &raw("x", b'0', 0, |_| {})]));
    assert!(reason.contains("bytes"), "{reason}");
    let pax = raw("PaxHeader", b'x', MAX_PAX + 1, |_| {});
    assert!(refused(&blocks(&[&pax])).contains("extended header"));
}

#[test]
fn extended_headers_take_only_path_and_size() {
    for record in [
        pax_record("GNU.sparse.map", "0,10"),
        pax_record("linkpath", "/etc/shadow"),
        pax_record("uid", "0"),
        [pax_record("path", "a"), pax_record("path", "b")].concat(),
        b"5 a=b\n".to_vec(),
        b"07 a=b\n".to_vec(),
        b"6 path".to_vec(),
    ] {
        let pax = raw("PaxHeader", b'x', record.len() as u64, |_| {});
        let reason = refused(&blocks(&[&pax, &record, &raw("x", b'0', 0, |_| {})]));
        assert!(reason.contains("extended"), "{record:?}: {reason}");
    }
    // An extended header for an extended header.
    let record = pax_record("path", "a");
    let pax = raw("PaxHeader", b'x', record.len() as u64, |_| {});
    let reason = refused(&blocks(&[&pax, &record, &pax, &record]));
    assert!(reason.contains("after an extended header"), "{reason}");
}

#[test]
fn a_directory_with_data_is_refused() {
    let h = raw("d/", b'5', 1, |_| {});
    assert_eq!(refused(&blocks(&[&h, b"x"])), "a directory with data");
}

#[test]
fn a_file_named_like_a_directory_is_refused() {
    assert!(refused(&blocks(&[&raw("f/", b'0', 0, |_| {})])).contains("like a directory"));
}

/// A size that the data does not match: fewer bytes than announced.
#[test]
fn data_that_ends_early_is_refused() {
    let mut bytes = archive(|w| {
        w.file("a", 0o600, "kernel", 600, &mut &[1_u8; 600][..])
            .unwrap();
    });
    bytes.truncate(BLOCK + 100);
    let reason = refused(&bytes);
    assert!(
        reason.contains("100 data bytes where 600 were announced"),
        "{reason}"
    );
}

#[test]
fn padding_that_is_not_zero_is_refused() {
    let mut bytes = archive(|w| {
        w.file("a", 0o600, "kernel", 3, &mut &b"abc"[..]).unwrap();
    });
    bytes[BLOCK + 10] = b'!';
    assert!(refused(&bytes).contains("padding"));
}

#[test]
fn a_missing_end_marker_is_refused() {
    let mut bytes = archive(|w| {
        w.file("a", 0o600, "kernel", 3, &mut &b"abc"[..]).unwrap();
    });
    bytes.truncate(2 * BLOCK);
    assert!(refused(&bytes).contains("ends early"));
    // Half a marker.
    let mut bytes = archive(|_| {});
    bytes.truncate(BLOCK);
    assert!(refused(&bytes).contains("ends early"));
}

#[test]
fn trailing_garbage_is_refused_and_zero_padding_is_not() {
    let mut bytes = archive(|w| w.dir("a", 0o755, "kernel").unwrap());
    let mut padded = bytes.clone();
    padded.extend_from_slice(&[0; 10 * BLOCK]);
    assert_eq!(read_all(&padded).unwrap().len(), 1);
    bytes.extend_from_slice(b"\0\0garbage");
    assert!(refused(&bytes).contains("after the end"));
    // A block that is not zero after a zero block.
    let mut bytes = vec![0_u8; BLOCK];
    bytes.extend_from_slice(&raw("a", b'0', 0, |_| {}));
    assert!(refused(&bytes).contains("zero block"));
}

#[test]
fn copy_data_without_a_file_is_refused() {
    let bytes = archive(|w| w.dir("a", 0o755, "kernel").unwrap());
    let mut r = Reader::new(&bytes[..]);
    r.next_entry().unwrap();
    assert!(r.copy_data(&mut io::sink()).is_err());
}

#[test]
fn pax_records_count_their_own_length() {
    for value in [
        "",
        "a",
        &"x".repeat(93),
        &"x".repeat(994),
        &"x".repeat(9994),
    ] {
        let record = pax_record("path", value);
        let len: usize =
            std::str::from_utf8(&record[..record.iter().position(|b| *b == b' ').unwrap()])
                .unwrap()
                .parse()
                .unwrap();
        assert_eq!(len, record.len(), "{}", value.len());
    }
}

/// The fuzz seeds (`fuzz/seeds/reader/`): one archive per refusal, and
/// accepted ones (`valid-*`). Run with `--ignored` to write them again.
#[test]
#[ignore = "writes fuzz/seeds/reader"]
fn write_fuzz_seeds() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/reader");
    std::fs::create_dir_all(&dir).unwrap();
    let valid = archive(|w| {
        w.dir("andromeda-state", 0o700, "kernel").unwrap();
        w.file(
            "andromeda-state/EXPORT.json",
            0o600,
            "kernel",
            2,
            &mut &b"{}"[..],
        )
        .unwrap();
        w.file(
            &format!("andromeda-state/{}", "d".repeat(150)),
            0o600,
            "harness",
            600,
            &mut &[7_u8; 600][..],
        )
        .unwrap();
    });
    let empty = archive(|_| {});
    let mut padded = valid.clone();
    padded.extend_from_slice(&[0; 4 * BLOCK]);
    let mut garbage = valid.clone();
    garbage.extend_from_slice(b"garbage");
    let mut short = archive(|w| {
        w.file("a", 0o600, "kernel", 600, &mut &[1_u8; 600][..])
            .unwrap();
    });
    short.truncate(BLOCK + 100);
    let mut no_end = archive(|w| w.file("a", 0o600, "kernel", 3, &mut &b"abc"[..]).unwrap());
    no_end.truncate(2 * BLOCK);
    let mut bad_pad = archive(|w| w.file("a", 0o600, "kernel", 3, &mut &b"abc"[..]).unwrap());
    bad_pad[BLOCK + 10] = b'!';
    let mut bad_sum = raw("x", b'0', 0, |_| {});
    bad_sum[0] = b'y';
    let pax = |record: Vec<u8>| {
        let header = raw("PaxHeader", b'x', record.len() as u64, |_| {});
        blocks(&[&header, &record, &raw("x", b'0', 0, |_| {})])
    };
    let seeds: Vec<(&str, Vec<u8>)> = vec![
        ("valid-archive", valid),
        ("valid-empty", empty),
        ("valid-padded", padded),
        ("hardlink", blocks(&[&raw("x", b'1', 0, |_| {})])),
        (
            "symlink",
            blocks(&[&raw("x", b'2', 0, |h| {
                h[157..168].copy_from_slice(b"/etc/shadow");
            })]),
        ),
        ("chardev", blocks(&[&raw("x", b'3', 0, |_| {})])),
        ("blockdev", blocks(&[&raw("x", b'4', 0, |_| {})])),
        ("fifo", blocks(&[&raw("x", b'6', 0, |_| {})])),
        ("gnu-sparse", blocks(&[&raw("x", b'S', 0, |_| {})])),
        (
            "gnu-longname",
            blocks(&[&raw("././@LongLink", b'L', 0, |_| {})]),
        ),
        ("global-header", blocks(&[&raw("x", b'g', 0, |_| {})])),
        ("pax-sparse", pax(pax_record("GNU.sparse.map", "0,10"))),
        ("pax-linkpath", pax(pax_record("linkpath", "/etc/shadow"))),
        ("pax-dotdot", pax(pax_record("path", "../outside"))),
        (
            "pax-oversize",
            pax(pax_record("size", &(MAX_FILE + 1).to_string())),
        ),
        ("absolute", blocks(&[&raw("/etc/passwd", b'0', 0, |_| {})])),
        ("dotdot", blocks(&[&raw("a/../../b", b'0', 0, |_| {})])),
        (
            "duplicate",
            blocks(&[&raw("a", b'0', 0, |_| {}), &raw("a", b'0', 0, |_| {})]),
        ),
        ("bad-checksum", blocks(&[&bad_sum])),
        (
            "gnu-magic",
            blocks(&[&raw("x", b'0', 0, |h| {
                h[257..263].copy_from_slice(b"ustar ");
            })]),
        ),
        (
            "base256-size",
            blocks(&[&raw("x", b'0', 0, |h| h[124] = 0x80)]),
        ),
        (
            "dir-with-data",
            blocks(&[&raw("d/", b'5', 1, |_| {}), b"x"]),
        ),
        ("size-mismatch", short),
        ("no-end-marker", no_end),
        ("nonzero-padding", bad_pad),
        ("trailing-garbage", garbage),
    ];
    for (name, bytes) in seeds {
        std::fs::write(dir.join(format!("{name}.tar")), bytes).unwrap();
    }
}
