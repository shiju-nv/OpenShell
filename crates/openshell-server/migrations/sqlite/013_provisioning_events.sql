-- SPDX-License-Identifier: Apache-2.0
CREATE TABLE sandbox_provisioning_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    sandbox_id TEXT NOT NULL REFERENCES objects(id) ON DELETE CASCADE,
    event_key BLOB NOT NULL,
    payload BLOB NOT NULL,
    expires_at_ms BIGINT NOT NULL,
    handed_off BOOLEAN NOT NULL DEFAULT FALSE,
    UNIQUE (sandbox_id, event_key)
);
CREATE INDEX sandbox_provisioning_events_sandbox_idx
    ON sandbox_provisioning_events (sandbox_id, sequence);
CREATE INDEX sandbox_provisioning_events_expiry_idx
    ON sandbox_provisioning_events (expires_at_ms);
