-- Durable inbox for Linq webhooks (order.processing / completed / failed).
--
-- Each delivery is persisted here FIRST, keyed by a dedupe hash of the raw
-- body, then applied to its offramp order. This is the "queue" that makes the
-- flow survive out-of-order delivery, duplicate delivery, and a crash between
-- receive and apply: an event whose order isn't found (or that failed to
-- apply) stays with applied = false for the poll/reconcile path to finish.
--
-- Linq delivers each event once (10s timeout), so we never rely on the HTTP
-- status to guarantee processing — the row is the record of truth.
CREATE TABLE linq_webhook_events (
    id                UUID PRIMARY KEY,
    linq_order_id     TEXT,
    event             TEXT,
    status            TEXT,
    tx_hash           TEXT,
    amount_ngn        TEXT,
    amount_stablecoin TEXT,
    chain             TEXT,
    currency          TEXT,
    payload           JSONB NOT NULL,
    -- SHA-256 of the exact raw body: identical re-deliveries collapse to one.
    dedupe_key        TEXT NOT NULL,
    applied           BOOLEAN NOT NULL DEFAULT FALSE,
    received_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX linq_webhook_events_dedupe_idx ON linq_webhook_events (dedupe_key);
CREATE INDEX linq_webhook_events_order_idx ON linq_webhook_events (linq_order_id);
-- Lets a reconciler find events that still need applying.
CREATE INDEX linq_webhook_events_unapplied_idx ON linq_webhook_events (applied) WHERE NOT applied;
