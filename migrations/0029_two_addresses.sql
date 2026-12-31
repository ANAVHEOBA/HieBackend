-- Hie can answer on more than one web address. Google sends people back to the
-- address they started from, so remember which one that was.
ALTER TABLE google_auth_challenges ADD COLUMN origin TEXT;
