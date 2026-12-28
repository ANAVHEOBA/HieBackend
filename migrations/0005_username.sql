-- Letters, digits, underscore; must start with a letter; 3-20 chars.
-- Case-insensitive uniqueness (store as typed, compare/index folded to lowercase)
-- so "Bob" and "bob" can't both be claimed.
ALTER TABLE users ADD COLUMN username TEXT
    CONSTRAINT username_format CHECK (username ~ '^[A-Za-z][A-Za-z0-9_]{2,19}$');

CREATE UNIQUE INDEX users_username_lower_idx ON users (lower(username));
