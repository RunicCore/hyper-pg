-- Standalone PostgreSQL 17 integration test initialization script.

CREATE ROLE pgmtls LOGIN;

SET password_encryption = 'md5';
CREATE ROLE pgmd5 LOGIN PASSWORD 'md5_secret';

SET password_encryption = 'scram-sha-256';

GRANT ALL PRIVILEGES ON DATABASE hyperpg_test TO pgmtls, pgmd5;
GRANT ALL ON SCHEMA public TO pgmtls, pgmd5;

CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy');
