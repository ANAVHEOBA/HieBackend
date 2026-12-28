-- Greeting name for the home header ("Hi, Abraham"), captured from Google's
-- verified profile claims at sign-in. Display-only: never used for identity.
ALTER TABLE users ADD COLUMN first_name TEXT;
