use std::collections::HashSet;

use inkfold_classify::{
    Arc, BlockList, Content, Dkim, Dmarc, Facts, FileName, HeaderCounts, JunkThreshold, Leaf,
    Macros, Policy, Reason, Spf, classify,
};

use crate::{CLEAN, COUNTS, ENOUGH, content, leaf, one_each, reasons};

const NOT_KNOWN: Facts<'static> = Facts {
    headers: None,
    ..CLEAN
};

fn spf(spf: Spf) -> Facts<'static> {
    Facts { spf, ..CLEAN }
}

fn dkim(dkim: &[Dkim]) -> Facts<'_> {
    Facts { dkim, ..CLEAN }
}

fn dmarc(dmarc: Dmarc) -> Facts<'static> {
    Facts { dmarc, ..CLEAN }
}

fn headers(headers: HeaderCounts) -> Facts<'static> {
    Facts {
        headers: Some(headers),
        ..CLEAN
    }
}

fn block_lists(block_lists: &[BlockList]) -> Facts<'_> {
    Facts {
        block_lists,
        ..CLEAN
    }
}

fn named(name: &[u8]) -> Vec<Reason> {
    let leaves = [leaf(FileName::Named(name))];
    let facts = Facts {
        leaves: &leaves,
        ..CLEAN
    };
    let fired = reasons(&facts);
    let flag = one_each(&facts, ENOUGH).blocked_attachment;
    assert_eq!(flag, fired.contains(&Reason::BlockedAttachment));
    fired
}

/// `CLEAN` differs from each of these by one value, so it is the case that just does not fire.
#[test]
fn each_rule_fires_alone_on_its_own_input() {
    let undetermined = [leaf(FileName::Undetermined)];
    let blocked = [leaf(FileName::Named(b"a.exe"))];
    let found = [content(Content::Opened(Macros::Found))];
    let not_checked = [content(Content::Opened(Macros::NotChecked))];
    let encoded = [content(Content::EncodedMessage)];
    let unopened = [content(Content::UnopenedMultipart)];
    let leaves = |leaves| Facts { leaves, ..CLEAN };
    let rows = [
        (block_lists(&[BlockList::Listed]), Reason::BlockListed(0)),
        (
            block_lists(&[BlockList::NoAnswer]),
            Reason::BlockListNoAnswer,
        ),
        (spf(Spf::None), Reason::SpfNone),
        (spf(Spf::Neutral), Reason::SpfNeutral),
        (spf(Spf::Fail), Reason::SpfFail),
        (spf(Spf::SoftFail), Reason::SpfSoftFail),
        (spf(Spf::TempError), Reason::SpfTempError),
        (spf(Spf::PermError), Reason::SpfPermError),
        (spf(Spf::Stopped), Reason::SpfStopped),
        (dkim(&[Dkim::Fail]), Reason::DkimFail),
        (dkim(&[Dkim::Neutral]), Reason::DkimNeutral),
        (dkim(&[Dkim::TempError]), Reason::DkimTempError),
        (dkim(&[Dkim::PermError]), Reason::DkimPermError),
        (dkim(&[Dkim::Stopped]), Reason::DkimStopped),
        (dmarc(Dmarc::None), Reason::DmarcNone),
        (
            dmarc(Dmarc::Fail(Policy::None)),
            Reason::DmarcFailPolicyNone,
        ),
        (
            dmarc(Dmarc::Fail(Policy::Quarantine)),
            Reason::DmarcFailPolicyQuarantine,
        ),
        (
            dmarc(Dmarc::Fail(Policy::Reject)),
            Reason::DmarcFailPolicyReject,
        ),
        (
            dmarc(Dmarc::Fail(Policy::NotKnown)),
            Reason::DmarcFailPolicyNotKnown,
        ),
        (dmarc(Dmarc::TempError), Reason::DmarcTempError),
        (dmarc(Dmarc::PermError), Reason::DmarcPermError),
        (dmarc(Dmarc::RefusedFrom), Reason::DmarcRefusedFrom),
        (dmarc(Dmarc::Stopped), Reason::DmarcStopped),
        (leaves(&blocked), Reason::BlockedAttachment),
        (leaves(&undetermined), Reason::FileNameUndetermined),
        (leaves(&found), Reason::MacrosFound),
        (leaves(&not_checked), Reason::MacrosNotChecked),
        (leaves(&encoded), Reason::EncodedMessage),
        (leaves(&unopened), Reason::UnopenedMultipart),
        (
            Facts {
                damaged: true,
                ..CLEAN
            },
            Reason::Damaged,
        ),
        (NOT_KNOWN, Reason::HeaderCountsNotKnown),
        (headers(HeaderCounts { date: 0, ..COUNTS }), Reason::NoDate),
        (headers(HeaderCounts { from: 0, ..COUNTS }), Reason::NoFrom),
        (
            headers(HeaderCounts {
                message_id: 0,
                ..COUNTS
            }),
            Reason::NoMessageId,
        ),
        (
            headers(HeaderCounts { date: 2, ..COUNTS }),
            Reason::SeveralDates,
        ),
        (
            headers(HeaderCounts { from: 2, ..COUNTS }),
            Reason::SeveralFroms,
        ),
        (
            headers(HeaderCounts {
                message_id: 2,
                ..COUNTS
            }),
            Reason::SeveralMessageIds,
        ),
        (
            headers(HeaderCounts {
                subject: 2,
                ..COUNTS
            }),
            Reason::SeveralSubjects,
        ),
    ];
    assert_eq!(reasons(&CLEAN), []);
    for (facts, reason) in rows {
        assert_eq!(reasons(&facts), [reason]);
        let flag = one_each(&facts, ENOUGH).blocked_attachment;
        assert_eq!(flag, reason == Reason::BlockedAttachment, "{reason:?}");
    }
    let tested: HashSet<Reason> = rows.iter().map(|(_, reason)| *reason).collect();
    assert_eq!(tested.len(), 38, "a rule has no row in this test");
}

#[test]
fn header_counts_that_are_not_known_hide_no_other_fact() {
    let leaves = [leaf(FileName::Named(b"a.exe"))];
    let facts = Facts {
        spf: Spf::Fail,
        damaged: true,
        leaves: &leaves,
        ..NOT_KNOWN
    };
    assert_eq!(
        reasons(&facts),
        [
            Reason::SpfFail,
            Reason::BlockedAttachment,
            Reason::Damaged,
            Reason::HeaderCountsNotKnown
        ]
    );
}

#[test]
fn a_message_without_lists_signatures_subject_or_parts_fires_nothing() {
    let facts = Facts {
        block_lists: &[],
        dkim: &[],
        leaves: &[],
        ..headers(HeaderCounts {
            subject: 0,
            ..COUNTS
        })
    };
    assert_eq!(reasons(&facts), []);
}

#[test]
fn the_score_is_the_sum_of_the_points_of_the_rules_that_fire() {
    let leaves = [leaf(FileName::Named(b"a.exe"))];
    let facts = Facts {
        spf: Spf::Fail,
        leaves: &leaves,
        ..block_lists(&[BlockList::Listed, BlockList::NotListed, BlockList::Listed])
    };
    let points = |reason| match reason {
        Reason::BlockListed(0) => 5,
        Reason::BlockListed(1) => 1_000,
        Reason::BlockListed(2) => 20,
        Reason::SpfFail => 300,
        Reason::BlockedAttachment => 0,
        _ => 10_000,
    };
    let outcome = classify(&facts, points, ENOUGH);
    assert_eq!(
        outcome.reasons,
        [
            (Reason::BlockListed(0), 5),
            (Reason::BlockListed(2), 20),
            (Reason::SpfFail, 300),
            (Reason::BlockedAttachment, 0),
        ]
    );
    assert_eq!(outcome.score, 325);
    assert!(outcome.blocked_attachment);
}

#[test]
fn the_largest_points_do_not_overflow_the_score() {
    let outcome = classify(&block_lists(&[BlockList::Listed; 3]), |_| u32::MAX, ENOUGH);
    assert_eq!(outcome.score, 12_884_901_885);
}

#[test]
fn a_rule_counts_once_however_many_parts_fire_it() {
    let leaves = [
        leaf(FileName::Named(b"a.exe")),
        leaf(FileName::Named(b"b.js")),
    ];
    let facts = Facts {
        block_lists: &[BlockList::NoAnswer; 2],
        dkim: &[Dkim::Fail; 2],
        leaves: &leaves,
        ..CLEAN
    };
    assert_eq!(
        reasons(&facts),
        [
            Reason::BlockListNoAnswer,
            Reason::DkimFail,
            Reason::BlockedAttachment
        ]
    );
}

#[test]
fn a_signature_that_passes_silences_every_other_result() {
    for (result, reason) in [
        (Dkim::Fail, Reason::DkimFail),
        (Dkim::Neutral, Reason::DkimNeutral),
        (Dkim::TempError, Reason::DkimTempError),
        (Dkim::PermError, Reason::DkimPermError),
        (Dkim::Stopped, Reason::DkimStopped),
    ] {
        assert_eq!(reasons(&dkim(&[result])), [reason]);
        assert_eq!(reasons(&dkim(&[Dkim::Pass, result])), []);
        assert_eq!(reasons(&dkim(&[result, Dkim::Pass])), []);
    }
    assert_eq!(
        reasons(&dkim(&[Dkim::Stopped, Dkim::Fail])),
        [Reason::DkimFail, Reason::DkimStopped]
    );
}

#[test]
fn the_ten_extensions_are_blocked_in_any_case_and_behind_dots_and_spaces() {
    for extension in [
        "exe", "scr", "js", "vbs", "bat", "cmd", "ps1", "jar", "iso", "img",
    ] {
        let upper = extension.to_uppercase();
        let mixed = format!("{}{}", &upper[..1], &extension[1..]);
        for name in [
            format!("setup.{extension}"),
            format!("setup.{upper}"),
            format!("setup.{mixed}"),
            format!("setup.{extension}."),
            format!("setup.{extension} "),
            format!("setup.{extension} . ."),
            format!("report.pdf.{extension}"),
            format!(".{extension}"),
        ] {
            assert_eq!(
                named(name.as_bytes()),
                [Reason::BlockedAttachment],
                "{name}"
            );
        }
        for name in [
            format!("setup.{extension}.txt"),
            format!("setup.{extension}x"),
            format!("setup.x{extension}"),
            format!("setup{extension}"),
            extension.to_owned(),
        ] {
            assert_eq!(named(name.as_bytes()), [], "{name}");
        }
    }
}

/// The examples of ruling 11, one a line.
#[test]
fn a_colon_a_control_character_or_a_tail_does_not_hide_an_extension() {
    for name in [
        "invoice:1.exe",
        "C:\\a.exe",
        ":a.exe",
        "a.exe::$DATA",
        "a.exe:x.txt",
        "a.exe\0.txt",
        "a.exe\u{1f}.txt",
        "a.exe\u{7f}.txt",
        "a\0b:c.exe",
        "a.exe\0b:c.txt",
        "a.exe:b\0c.txt",
        "a.exe\0",
        "a.exe\t",
        "a.exe\r\n",
        "a.exe\u{a0}",
        "a.exe\u{fffd}",
        "a.exe...",
        "a.exe   ",
        "a.exe .:x",
        "a.exe\u{202e}",
        "a.exe\u{200b}",
        "a.exe\u{feff}",
        "C:\\a.exe::$DATA",
        "invoice:1.exe:x",
        "invoice:1.exe\0.txt",
    ] {
        assert_eq!(
            named(name.as_bytes()),
            [Reason::BlockedAttachment],
            "{name:?}"
        );
    }
    assert_eq!(named(b"a.exe\xff"), [Reason::BlockedAttachment]);
    for name in [
        "file.exe.txt",
        "file.exe.txt\0",
        "file.txt::$DATA",
        "file.txt\0.pdf",
        "a.exe7",
        "a.exe .txt",
        "a:b.txt",
        "a.exe;.txt",
        "Node.js入門",
        "README.js – копия",
        "a.exeé",
    ] {
        assert_eq!(named(name.as_bytes()), [], "{name:?}");
    }
}

#[test]
fn a_name_without_an_extension_is_not_blocked() {
    for name in ["", ".", " . ", "readme", "a.", "é.é"] {
        assert_eq!(named(name.as_bytes()), [], "{name}");
    }
    assert_eq!(named(b"\xff.\xff"), []);
}

#[test]
fn the_name_of_an_unopened_part_is_looked_at_too() {
    let mut leaves = [content(Content::EncodedMessage)];
    leaves[0].name = FileName::Named(b"a.exe");
    assert_eq!(
        reasons(&Facts {
            leaves: &leaves,
            ..CLEAN
        }),
        [Reason::BlockedAttachment, Reason::EncodedMessage]
    );
}

#[test]
fn an_arc_result_and_a_content_type_change_nothing() {
    let clean = one_each(&CLEAN, ENOUGH);
    for arc in [Arc::None, Arc::Pass, Arc::Fail, Arc::Stopped] {
        assert_eq!(one_each(&Facts { arc, ..CLEAN }, ENOUGH), clean);
    }
    let leaves = [Leaf {
        content_type: Some(b"application/x-msdownload"),
        ..CLEAN.leaves[0]
    }];
    let facts = Facts {
        leaves: &leaves,
        ..CLEAN
    };
    assert_eq!(one_each(&facts, ENOUGH), clean);
}

#[test]
fn inv_7_debug_output_and_errors_hold_no_message_data() {
    let leaves = [Leaf {
        content_type: Some(b"zebra/zebra"),
        ..leaf(FileName::Named(b"zebra.exe"))
    }];
    let facts = Facts {
        leaves: &leaves,
        ..CLEAN
    };
    let input = format!("{facts:?}");
    assert!(input.contains("name: Named(..)"), "{input}");
    let output = format!("{:?}", one_each(&facts, ENOUGH));
    let error = JunkThreshold::new(122_101).expect_err("above 10");
    assert_eq!(format!("{error:?}"), "ThresholdOutOfRange");
    for shown in [input, output] {
        assert!(!shown.contains("zebra"), "{shown}");
        // The bytes of "ze", as a slice prints them.
        assert!(!shown.contains("122, 101"), "{shown}");
    }
    assert_eq!(format!("{:?}", FileName::Absent), "Absent");
    assert_eq!(format!("{:?}", FileName::Undetermined), "Undetermined");
}
