"""Roles and permissions.

A role grants a set of permissions either on all devices or only on the devices in its device groups.
A user's roles are the directly assigned ones (user_roles) plus, for LDAP users, the roles mapped from
their directory groups at the last login (users.ldap_role_ids). The built-in Administrator role grants
every permission on every device, including permissions added in later versions.
"""
import json

from . import db

# key: (label, device_scoped). Device-scoped permissions follow the role's device scope;
# the others are global and ignore it.
PERMISSIONS = {
    "device.view": ("Geräte, Inventar und Aktionslog ansehen", True),
    "action.inventory": ("Inventar aktualisieren", True),
    "action.update": ("Paketlisten aktualisieren (apt update / dnf makecache)", True),
    "action.upgrade": ("System-Upgrade", True),
    "action.reboot": ("Neustart", True),
    "action.service": ("Dienste starten, stoppen, neu starten, (de)aktivieren", True),
    "action.accounts": ("Lokale Linux-Benutzer und SSH-Schlüssel verwalten (gleichwertig mit root-Zugang)", True),
    "action.custom": ("Eigene Befehle als root ausführen", True),
    "action.answer": ("Rückfragen beantworten", True),
    "action.cancel": ("Aktionen abbrechen", True),
    "device.edit": ("Geräte bearbeiten, löschen, Host-Key zurücksetzen", True),
    "device.create": ("Geräte anlegen", False),
    "groups.manage": ("Gerätegruppen verwalten", False),
    "templates.manage": ("Befehlsvorlagen verwalten (laufen als root)", False),
    "schedules.manage": ("Zeitpläne verwalten (laufen mit den Rechten des Speichernden)", False),
    "users.manage": ("Benutzer und Rollen verwalten", False),
    "ldap.manage": ("LDAP-Anbindung konfigurieren", False),
    "system.update": ("RootPulse aktualisieren", False),
    "system.backup": ("Backups herunterladen und wiederherstellen (ersetzt alle Daten)", False),
}
PERMISSION_SECTIONS = [
    ("Geräte", ["device.view", "device.edit", "device.create"]),
    ("Aktionen", ["action.inventory", "action.update", "action.upgrade", "action.reboot", "action.service",
                  "action.accounts", "action.custom", "action.answer", "action.cancel"]),
    ("Verwaltung", ["groups.manage", "templates.manage", "schedules.manage", "users.manage", "ldap.manage", "system.update", "system.backup"]),
]
DEVICE_PERMS = [p for p, (_, scoped) in PERMISSIONS.items() if scoped]

# Roles created on first start. Existing users of older versions all become Administrators.
SEED_ROLES = [
    ("Administrator", "Alle Rechte auf allen Geräten.", list(PERMISSIONS), 1),
    ("Operator", "Updates, Neustarts und Rückfragen – keine Verwaltung.",
     ["device.view", "action.inventory", "action.update", "action.upgrade", "action.reboot",
      "action.answer", "action.cancel"], 0),
    ("Nur lesen", "Geräte, Inventar und Aktionslog ansehen.", ["device.view"], 0),
]


def template_key(template_id: int) -> str:
    """Each command template is its own device-scoped permission."""
    return f"tpl:{template_id}"


def seed():
    if db.q1("SELECT 1 FROM roles WHERE builtin=1"):
        return
    for name, desc, perms, builtin in SEED_ROLES:
        rid = db.x("INSERT OR IGNORE INTO roles(name, description, permissions, all_devices, builtin) VALUES (?,?,?,1,?)",
                   name, desc, json.dumps(perms), builtin)
        if builtin:
            db.x("INSERT OR IGNORE INTO user_roles(user_id, role_id) SELECT id, ? FROM users", rid)


def admin_role_id() -> int:
    return db.q1("SELECT id FROM roles WHERE builtin=1")[0]


def has_local_admin() -> bool:
    """Lockout guard: at least one enabled local user must keep the Administrator role."""
    return bool(db.q1("SELECT 1 FROM users u JOIN user_roles ur ON ur.user_id=u.id JOIN roles r ON r.id=ur.role_id "
                      "WHERE r.builtin=1 AND u.source='local' AND u.disabled=0"))


def user_role_ids(user) -> set[int]:
    ids = {r[0] for r in db.q("SELECT role_id FROM user_roles WHERE user_id=?", user["id"])}
    if user["source"] == "ldap":
        ids |= set(json.loads(user["ldap_role_ids"] or "[]"))
    return ids


class Access:
    """Effective permissions of one user. scopes[perm] is None for all devices, else a set of device ids."""

    def __init__(self, role_ids):
        self.scopes: dict[str, set | None] = {}
        role_ids = list(role_ids)
        if not role_ids:
            return
        marks = ",".join("?" * len(role_ids))
        members: dict[int, set] = {}
        for r in db.q(f"SELECT rg.role_id, m.device_id FROM role_device_groups rg "
                      f"JOIN device_group_members m ON m.group_id=rg.group_id WHERE rg.role_id IN ({marks})", *role_ids):
            members.setdefault(r[0], set()).add(r[1])
        templates = [template_key(r[0]) for r in db.q("SELECT id FROM command_templates")]
        for role in db.q(f"SELECT * FROM roles WHERE id IN ({marks})", *role_ids):
            perms = list(PERMISSIONS) + templates if role["builtin"] else json.loads(role["permissions"])
            devices = None if role["all_devices"] or role["builtin"] else members.get(role["id"], set())
            for p in perms:
                if p not in PERMISSIONS and p not in templates:
                    continue
                scoped = PERMISSIONS[p][1] if p in PERMISSIONS else True
                self._grant(p, devices if scoped else None)
                if scoped:  # any device permission implies seeing those devices
                    self._grant("device.view", devices)

    def _grant(self, perm, devices):
        cur = self.scopes.get(perm, set())
        self.scopes[perm] = None if cur is None or devices is None else cur | devices

    def has(self, perm: str) -> bool:
        """Granted on at least one device (or globally)."""
        return perm in self.scopes

    def can(self, perm: str, device_id: int | None = None) -> bool:
        if perm not in self.scopes:
            return False
        scope = self.scopes[perm]
        return scope is None or device_id in scope

    def devices(self, perm: str) -> set | None:
        """None = all devices."""
        return self.scopes.get(perm, set())

    def sql_filter(self, perm: str, column: str = "device_id") -> tuple[str, list]:
        """SQL condition restricting rows to devices covered by perm (rows with deleted devices need full scope)."""
        scope = self.devices(perm)
        if scope is None:
            return "1=1", []
        if not scope:
            return "0=1", []
        return f"{column} IN ({','.join('?' * len(scope))})", sorted(scope)
