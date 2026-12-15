// SPDX-License-Identifier: Apache-2.0

use continuity::probe::Probe;

const HOST_KEY: &str = "SHA256:abc";
const BOOT_ID: &str = "3d136d1b-5202-40fe-b892-23b3682cb1cb";
const NEXT_BOOT_ID: &str = "5076ee96-ff06-4176-ad4c-588ed3ae86bf";

fn stat(start_ticks: u64) -> String {
    format!("1 (openshell sandbox) S 0 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {start_ticks} 0 0")
}

fn probe(boot_id: &str, start_ticks: u64) -> Probe {
    let before = stat(1500);
    let after = stat(start_ticks);
    Probe::parse(&format!(
        "{HOST_KEY}\n{BOOT_ID}\n{before}\n{boot_id}\n{after}\n"
    ))
    .unwrap()
}

#[test]
fn accepts_a_restart_within_the_same_second() {
    let observed = probe(BOOT_ID, 1501);
    assert!(observed.restarted());
    assert_eq!(observed.fingerprint, HOST_KEY);
}

#[test]
fn rejects_an_unchanged_process() {
    assert!(!probe(BOOT_ID, 1500).restarted());
}

#[test]
fn accepts_a_new_boot_with_reused_start_ticks() {
    assert!(probe(NEXT_BOOT_ID, 1500).restarted());
}
