"""Scheduled actions: 5-field cron expressions evaluated in ROOTPULSE_TZ (default Europe/Berlin).

Runs missed while RootPulse was down are skipped, not caught up. A schedule runs with the current permissions of
its owner (the user who last saved it), so editing a schedule can never exceed the editor's own rights.
"""
import asyncio
import os
import time
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from . import db

TZ = ZoneInfo(os.environ.get("ROOTPULSE_TZ") or os.environ.get("TZ") or "Europe/Berlin")
FIELDS = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]  # minute hour day-of-month month day-of-week (0/7 = Sunday)
DAYS = ["So", "Mo", "Di", "Mi", "Do", "Fr", "Sa"]
ONCE = "@once "  # one-time schedule: "@once YYYY-MM-DDTHH:MM" in TZ, stored in the cron column


def _once(expr: str) -> datetime:
    return datetime.strptime(expr[len(ONCE):], "%Y-%m-%dT%H:%M").replace(tzinfo=TZ)


def _field(text: str, lo: int, hi: int) -> set[int]:
    values = set()
    for part in text.split(","):
        rng, _, step = part.partition("/")
        step = int(step) if step else 1
        if rng == "*":
            a, b = lo, hi
        elif "-" in rng:
            a, b = (int(x) for x in rng.split("-"))
        else:
            a = b = int(rng)
            if step > 1:
                b = hi
        if not (lo <= a <= b <= hi) or step < 1:
            raise ValueError
        values.update(range(a, b + 1, step))
    return values


def parse(expr: str) -> tuple:
    parts = expr.split()
    if len(parts) != 5:
        raise ValueError("Cron-Ausdruck braucht 5 Felder: Minute Stunde Tag Monat Wochentag.")
    try:
        sets = [_field(p, lo, hi) for p, (lo, hi) in zip(parts, FIELDS)]
    except ValueError:
        raise ValueError(f"Ungültiger Cron-Ausdruck: {expr}") from None
    if 7 in sets[4]:
        sets[4] = (sets[4] - {7}) | {0}
    return (*sets, parts[2] != "*", parts[4] != "*")


def next_run(expr: str, after: float) -> float | None:
    """Next matching minute strictly after `after` (epoch seconds), within ~4 years. One-time: None once past."""
    if expr.startswith(ONCE):
        t = _once(expr).timestamp()
        return t if t > after else None
    minutes, hours, mdays, months, wdays, mday_set, wday_set = parse(expr)
    t = datetime.fromtimestamp(after, TZ).replace(second=0, microsecond=0) + timedelta(minutes=1)
    end = t + timedelta(days=4 * 366)
    while t < end:
        day_ok = (t.day in mdays or t.isoweekday() % 7 in wdays) if (mday_set and wday_set) else \
            (t.day in mdays and t.isoweekday() % 7 in wdays)
        if t.month not in months or not day_ok:
            t = (t + timedelta(days=1)).replace(hour=0, minute=0)
        elif t.hour not in hours:
            t = (t + timedelta(hours=1)).replace(minute=0)
        elif t.minute not in minutes:
            t += timedelta(minutes=1)
        else:
            return t.timestamp()
    return None


def build(mode: str, time_of_day: str, weekdays: list[int], minute: int, cron: str, at: str = "") -> str:
    """Cron expression (or "@once …") from the schedule form."""
    if mode == "once":
        try:
            expr = ONCE + datetime.strptime(at[:16], "%Y-%m-%dT%H:%M").strftime("%Y-%m-%dT%H:%M")
        except ValueError:
            raise ValueError("Bitte Datum und Uhrzeit angeben.") from None
        if _once(expr).timestamp() <= time.time():
            raise ValueError("Der Zeitpunkt liegt in der Vergangenheit.")
        return expr
    if mode == "cron":
        expr = " ".join(cron.split())
    elif mode == "hourly":
        expr = f"{minute % 60} * * * *"
    else:
        try:
            h, m = (int(x) for x in time_of_day.split(":"))
        except ValueError:
            raise ValueError("Bitte eine Uhrzeit angeben.") from None
        if mode == "weekly":
            if not weekdays:
                raise ValueError("Bitte mindestens einen Wochentag wählen.")
            expr = f"{m} {h} * * {','.join(str(d) for d in sorted(set(weekdays)))}"
        else:
            expr = f"{m} {h} * * *"
    parse(expr)
    return expr


def describe(expr: str) -> str:
    if expr.startswith(ONCE):
        return f"einmalig am {_once(expr):%d.%m.%Y um %H:%M} Uhr"
    p = expr.split()
    simple = len(p) == 5 and p[0].isdigit() and p[2] == p[3] == "*"
    if simple and p[1] == "*" and p[4] == "*":
        return f"stündlich zur Minute {int(p[0])}"
    if simple and p[1].isdigit():
        at = f"{int(p[1]):02d}:{int(p[0]):02d} Uhr"
        if p[4] == "*":
            return f"täglich um {at}"
        try:
            days = sorted(int(d) % 7 for d in p[4].split(","))
            return f"{', '.join(DAYS[d] for d in days)} um {at}"
        except ValueError:
            pass
    return f"Cron: {expr}"


def form_values(expr: str) -> dict:
    """Pre-fill the form from a stored expression."""
    if expr.startswith(ONCE):
        return {"mode": "once", "at": expr[len(ONCE):]}
    p = expr.split()
    d = describe(expr)
    if d.startswith("stündlich"):
        return {"mode": "hourly", "minute": int(p[0])}
    if d.startswith("täglich"):
        return {"mode": "daily", "time": f"{int(p[1]):02d}:{int(p[0]):02d}"}
    if not d.startswith("Cron"):
        return {"mode": "weekly", "time": f"{int(p[1]):02d}:{int(p[0]):02d}", "days": {int(x) % 7 for x in p[4].split(",")}}
    return {"mode": "cron", "cron": expr}


def reschedule(sid: int, now: float | None = None):
    row = db.q1("SELECT cron FROM schedules WHERE id=?", sid)
    if row:
        db.x("UPDATE schedules SET next_run=? WHERE id=?", next_run(row["cron"], now or time.time()), sid)


async def loop(run):
    """`run(schedule_row)` starts the actions and returns (result text, link)."""
    while True:
        now = time.time()
        for s in db.q("SELECT * FROM schedules WHERE enabled=1 AND next_run IS NOT NULL AND next_run<=?", now):
            try:
                result, link = run(s)
            except Exception as e:  # a broken schedule must not stop the others
                result, link = f"Interner Fehler: {type(e).__name__}: {e}", None
            db.x("UPDATE schedules SET last_run=?, last_result=?, last_link=?, next_run=? WHERE id=?",
                 now, result, link, next_run(s["cron"], now), s["id"])
        await asyncio.sleep(30 - time.time() % 30 + 0.5)
