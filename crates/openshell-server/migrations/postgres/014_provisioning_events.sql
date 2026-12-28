-- SPDX-License-Identifier: Apache-2.0
CREATE TABLE sandbox_provisioning_events (
    sequence BIGSERIAL PRIMARY KEY,
    sandbox_id TEXT NOT NULL REFERENCES objects(id) ON DELETE CASCADE,
    event_key BYTEA NOT NULL,
    payload BYTEA NOT NULL,
    expires_at_ms BIGINT NOT NULL,
    handed_off BOOLEAN NOT NULL DEFAULT FALSE,
    UNIQUE (sandbox_id, event_key)
);
CREATE INDEX sandbox_provisioning_events_sandbox_idx
    ON sandbox_provisioning_events (sandbox_id, sequence);
CREATE INDEX sandbox_provisioning_events_expiry_idx
    ON sandbox_provisioning_events (expires_at_ms);
