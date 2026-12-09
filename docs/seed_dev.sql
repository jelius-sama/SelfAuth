PRAGMA foreign_keys = ON;

BEGIN;

-- Users (password for all three: "password")
INSERT OR IGNORE INTO users (id, username, email, display_name, password_hash, role, status, source) VALUES
    (1, 'kazuma',   'personal@jelius.dev', 'Jelius',   '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8', 'admin', 'active',   'config'),
    (2, 'guest',    'guest@jelius.dev',    'Guest',    '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8', 'user',  'active',   'manual'),
    (3, 'disabled', 'disabled@jelius.dev', 'Disabled', '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8', 'user',  'disabled', 'manual');

-- Services covering every auth policy combination
INSERT OR IGNORE INTO services (id, slug, name, host, require_pow, pow_difficulty, require_otp, stepup_ttl_seconds, enabled) VALUES
    (1, 'tv',    'Jellyfin', 'tv.jelius.dev',    0, NULL, 0, 900, 1), -- immediate next:"done"
    (2, 'zaimu', 'Zaimu',    'zaimu.jelius.dev', 1, 12,   1, 900, 1), -- next:"pow" -> next:"otp" -> done
    (3, 'git',   'Forgejo',  'git.jelius.dev',   0, NULL, 1, 900, 1), -- immediate next:"otp"
    (4, 'local', 'LocalDev', 'localhost:8080',   0, NULL, 0, 900, 1); -- browser dev on :8080

-- Access mapping (guest only gets tv; admin bypasses user_services)
INSERT OR IGNORE INTO user_services (user_id, service_id) VALUES
    (1, 1), (1, 2), (1, 3), (1, 4),
    (2, 1);

-- Hard-blocked test IP (for testing reason:"blocked")
INSERT OR IGNORE INTO blocks (ip, user_id, reason, reference, expires_at) VALUES
    ('198.51.100.10', NULL, 'dev test block', 'BLK-DEV-001', NULL);

COMMIT;
