import os
import sqlite3

DB_PATH = os.environ.get("ROOTPULSE_DB", "/data/rootpulse.db")
os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)

# Single connection, only used from the asyncio event loop thread (all routes are async).
conn = sqlite3.connect(DB_PATH, isolation_level=None, check_same_thread=False)
conn.row_factory = sqlite3.Row
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA foreign_keys=ON")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    pw_hash TEXT NOT NULL,
    created REAL NOT NULL,
    source TEXT NOT NULL DEFAULT 'local',
    display_name TEXT NOT NULL DEFAULT '',
    ldap_dn TEXT NOT NULL DEFAULT '',
    ldap_role_ids TEXT NOT NULL DEFAULT '[]',
    last_login REAL,
    disabled INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 22,
    username TEXT NOT NULL,
    password_enc TEXT NOT NULL,
    root_username TEXT NOT NULL DEFAULT 'root',
    root_password_enc TEXT NOT NULL,
    use_sudo INTEGER NOT NULL DEFAULT 0,
    host_key TEXT,
    facts_json TEXT NOT NULL DEFAULT '{}',
    last_seen REAL,
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    device_name TEXT NOT NULL,
    username TEXT NOT NULL,
    kind TEXT NOT NULL,
    command TEXT NOT NULL,
    status TEXT NOT NULL,
    batch_id TEXT,
    exit_code INTEGER,
    started REAL NOT NULL,
    finished REAL
);
CREATE INDEX IF NOT EXISTS actions_device ON actions(device_id, id);
CREATE INDEX IF NOT EXISTS actions_status ON actions(status);
CREATE TABLE IF NOT EXISTS action_log (
    id INTEGER PRIMARY KEY,
    action_id INTEGER NOT NULL REFERENCES actions(id) ON DELETE CASCADE,
    ts REAL NOT NULL,
    stream TEXT NOT NULL,
    data TEXT NOT NULL,
    username TEXT
);
CREATE INDEX IF NOT EXISTS action_log_action ON action_log(action_id, id);
CREATE TABLE IF NOT EXISTS device_groups (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS device_group_members (
    group_id INTEGER NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, device_id)
);
CREATE TABLE IF NOT EXISTS roles (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    permissions TEXT NOT NULL DEFAULT '[]',
    all_devices INTEGER NOT NULL DEFAULT 1,
    builtin INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS role_device_groups (
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    group_id INTEGER NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, group_id)
);
CREATE TABLE IF NOT EXISTS user_roles (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);
CREATE TABLE IF NOT EXISTS ldap_group_roles (
    id INTEGER PRIMARY KEY,
    group_dn TEXT NOT NULL,
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    UNIQUE (group_dn, role_id)
);
CREATE TABLE IF NOT EXISTS trusted_cas (
    id INTEGER PRIMARY KEY,
    subject TEXT NOT NULL,
    issuer TEXT NOT NULL,
    fingerprint TEXT NOT NULL UNIQUE,
    not_after REAL NOT NULL,
    is_ca INTEGER NOT NULL,
    pem TEXT NOT NULL,
    added REAL NOT NULL,
    added_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS schedules (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    command TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL,
    cron TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    owner_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    next_run REAL,
    last_run REAL,
    last_result TEXT,
    last_link TEXT,
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- AUTOINCREMENT: ids are permission keys ("tpl:<id>") in roles and must never be reused
CREATE TABLE IF NOT EXISTS command_templates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    command TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT '',
    updated REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS device_packages (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    arch TEXT NOT NULL,
    size_kb INTEGER,
    summary TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (device_id, name, arch)
);
-- what changed between two inventories; old/new_version NULL = not installed before/after
CREATE TABLE IF NOT EXISTS package_changes (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    action_id INTEGER REFERENCES actions(id) ON DELETE SET NULL,
    ts REAL NOT NULL,
    name TEXT NOT NULL,
    arch TEXT NOT NULL,
    old_version TEXT,
    new_version TEXT
);
CREATE INDEX IF NOT EXISTS package_changes_device ON package_changes(device_id, ts);
-- NVD CVSS per CVE id (app/cvss.py); severity '' = NVD has not rated it yet
CREATE TABLE IF NOT EXISTS cve_scores (
    id TEXT PRIMARY KEY,
    score REAL,
    severity TEXT NOT NULL DEFAULT '',
    fetched REAL NOT NULL
);
-- RHEL 10: Red Hat's package states per CVE (app/secdata.rh_sync); packages = JSON list without a fix, fetched NULL = queued
CREATE TABLE IF NOT EXISTS rh_cves (
    id TEXT PRIMARY KEY,
    severity TEXT NOT NULL DEFAULT '',
    packages TEXT NOT NULL DEFAULT '[]',
    fetched REAL
);
-- CVEs without a fix in the distribution, per device and source package (app/secdata.py)
CREATE TABLE IF NOT EXISTS device_vulns (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    source TEXT NOT NULL,
    cve TEXT NOT NULL,
    urgency TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (device_id, source, cve)
);
"""


def _add_column(table: str, column: str, ddl: str):
    if column not in {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def init():
    conn.executescript(SCHEMA)
    # migrations for databases created by older versions
    _add_column("devices", "use_sudo", "INTEGER NOT NULL DEFAULT 0")
    _add_column("devices", "vulns_checked", "REAL")  # last secdata match, NULL = never
    _add_column("device_packages", "source", "TEXT NOT NULL DEFAULT ''")
    _add_column("device_packages", "source_version", "TEXT NOT NULL DEFAULT ''")
    _add_column("actions", "batch_id", "TEXT")
    conn.execute("CREATE INDEX IF NOT EXISTS actions_batch ON actions(batch_id)")
    _add_column("users", "source", "TEXT NOT NULL DEFAULT 'local'")
    _add_column("users", "display_name", "TEXT NOT NULL DEFAULT ''")
    _add_column("users", "ldap_dn", "TEXT NOT NULL DEFAULT ''")
    _add_column("users", "ldap_role_ids", "TEXT NOT NULL DEFAULT '[]'")
    _add_column("users", "last_login", "REAL")
    _add_column("users", "disabled", "INTEGER NOT NULL DEFAULT 0")
    _add_column("users", "totp_enc", "TEXT NOT NULL DEFAULT ''")  # Fernet-encrypted base32 secret, '' = no 2FA
    _add_column("users", "totp_last", "INTEGER NOT NULL DEFAULT 0")  # last accepted time step (replay guard)


def q(sql, *args):
    return conn.execute(sql, args).fetchall()


def q1(sql, *args):
    return conn.execute(sql, args).fetchone()


def x(sql, *args):
    return conn.execute(sql, args).lastrowid
