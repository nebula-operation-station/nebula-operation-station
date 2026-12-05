-- 0033_event_signature_alg.sql (spec 03 v32-03-01, designfragen #10 A,
-- pq05): the signature algorithm identifier of the event keys and the
-- events. Every row written before this migration is Ed25519, so the
-- default is 'ed25519'. The identifier is stored with the row, not in the
-- signed body: no event is re-hashed or re-signed. The column only bounds
-- the length; which identifiers are known is the verifiers' rule
-- (internal/events), so an unknown value fails verification instead of
-- being read as ed25519. Adding a column fires no UPDATE trigger, so the
-- append-only triggers of 0012 and 0013 stay as they are.
ALTER TABLE event_keys ADD COLUMN alg TEXT NOT NULL DEFAULT 'ed25519'
    CHECK (length(alg) BETWEEN 1 AND 32);
ALTER TABLE events ADD COLUMN alg TEXT NOT NULL DEFAULT 'ed25519'
    CHECK (length(alg) BETWEEN 1 AND 32);
