//! The failures here are made up. The databases are in ordinary temporary
//! directories, as explained in `src/tests.rs`.

use super::{EnumerationFailure, Error, MachinePass, MachineSource, Recovered, SaveError};
use crate::save::Request;
use crate::save::tests::{
    FIRST_ATTEMPT, MACHINE_SCOPE, rows, save_then_fail_check, save_while_mapped, scope,
};
use crate::tests::{Fixture, altered_database, snapshot};

const FRESH: EnumerationFailure = EnumerationFailure {
    attempted: 50,
    error: 234,
    has_gaps: true,
};

fn recover_and_begin(fixture: &Fixture, source: MachineSource) -> MachinePass {
    fixture.recover().expect("recover");
    fixture.begin(source).expect("begin")
}

fn record(
    fixture: &Fixture,
    pass: MachinePass,
    failure: EnumerationFailure,
) -> Result<Recovered, SaveError> {
    pass.record(failure, |request| fixture.save(request))
}

#[test]
fn a_fresh_pass_continues_after_an_unconfirmed_save() {
    type Save = fn(&Fixture, Request) -> Result<i64, SaveError>;
    let cases: [(&str, Save, Error, i64); 2] = [
        ("kept", save_then_fail_check, Error::UnprotectedFile, 2),
        ("undone", save_while_mapped, Error::SidecarPresent, 1),
    ];
    for (name, save, error, recovered_revision) in cases {
        let fixture = Fixture::new(&format!("pass-{name}"));
        fixture.create().expect("create database");
        let pass = recover_and_begin(&fixture, MachineSource::Registry64);
        assert_eq!(record(&fixture, pass, FIRST_ATTEMPT).map(drop), Ok(()));

        let pass = fixture.begin(MachineSource::Registry64).expect("begin");
        let lost = EnumerationFailure {
            attempted: 200,
            ..FIRST_ATTEMPT
        };
        let unconfirmed = pass.record(lost, |request| save(&fixture, request));
        let expected = Err(SaveError::Unconfirmed(error));
        assert_eq!(unconfirmed.map(drop), expected, "{name}");

        let pass = recover_and_begin(&fixture, MachineSource::Registry64);
        assert_eq!(pass.revision, recovered_revision, "{name}");
        assert_eq!(record(&fixture, pass, FRESH).map(drop), Ok(()), "{name}");
        let expected = scope("r64", recovered_revision + 1, None, (50, 234, 1), 1);
        assert_eq!(rows(&fixture.open(), MACHINE_SCOPE), [expected], "{name}");
    }
}

#[test]
fn a_stale_pass_changes_nothing() {
    let fixture = Fixture::new("pass-stale");
    fixture.create().expect("create database");
    let first = recover_and_begin(&fixture, MachineSource::Registry64);
    let stale = recover_and_begin(&fixture, MachineSource::Registry64);
    let other = recover_and_begin(&fixture, MachineSource::Registry32);

    assert_eq!(record(&fixture, first, FIRST_ATTEMPT).map(drop), Ok(()));
    let before = snapshot(&fixture.0);
    let conflict = Err(SaveError::Conflict { current: 1 });
    assert_eq!(record(&fixture, stale, FRESH).map(drop), conflict);
    assert_eq!(snapshot(&fixture.0), before);

    // Each source has its own revision.
    assert_eq!(record(&fixture, other, FRESH).map(drop), Ok(()));
    let expected = [
        scope("r32", 1, None, (50, 234, 1), 1),
        scope("r64", 1, None, (100, 5, 0), 1),
    ];
    assert_eq!(rows(&fixture.open(), MACHINE_SCOPE), expected);
}

#[test]
fn a_pass_needs_a_revision_that_can_be_continued() {
    let fixture = Fixture::new("pass-revision");
    for (revision, expected) in [
        (-1, Err(Error::Malformed)),
        (0, Ok(0)),
        (i64::MAX - 1, Ok(i64::MAX - 1)),
        (i64::MAX, Err(Error::Malformed)),
    ] {
        fixture.write(&altered_database(
            "pass-revision-altered",
            &format!(
                "PRAGMA ignore_check_constraints = ON;
                 INSERT INTO scope(kind, sid, revision, outcome, uncertainty)
                 VALUES ('r64', '', {revision}, 'unread', 1)"
            ),
        ));
        let before = snapshot(&fixture.0);
        let begun = fixture.begin(MachineSource::Registry64);
        assert_eq!(begun.map(|pass| pass.revision), expected, "{revision}");
        assert_eq!(snapshot(&fixture.0), before, "{revision}");
    }
}
