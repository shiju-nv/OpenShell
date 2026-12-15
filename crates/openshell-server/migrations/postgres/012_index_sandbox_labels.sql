-- SPDX-License-Identifier: Apache-2.0

CREATE INDEX IF NOT EXISTS objects_sandbox_page_idx
    ON objects (object_type, workspace, (labels ->> 'sandbox'),
                created_at_ms, COALESCE(name, ''), id)
    WHERE jsonb_typeof(labels -> 'sandbox') = 'string';
