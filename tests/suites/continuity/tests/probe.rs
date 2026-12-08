// SPDX-License-Identifier: Apache-2.0

use continuity::probe::Probe;

#[test]
fn reads_when_the_first_process_started() {
    let output = "1700000000\nSHA256:abc\nbtime 1699990000\n100\n\
                  1 (openshell sandbox) S 0 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 1500000 0 0\n";
    assert_eq!(
        Probe::parse(output).unwrap(),
        Probe {
            seeded: 1_700_000_000,
            fingerprint: "SHA256:abc".to_string(),
            started: 1_700_005_000,
        }
    );
}
