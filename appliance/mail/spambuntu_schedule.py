"""Horaires du résumé de quarantaine : plusieurs envois par jour, jours de la semaine, jours fériés français, fuseau.

Fonctions pures : `now` est toujours un horodatage (secondes), jamais l'horloge du système. La minuterie systemd passe
toutes les 5 minutes ; `due` décide s'il y a un envoi à faire.
"""
from __future__ import annotations

import datetime as dt
import functools
import re
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

STEP_MINUTES = 5                    # période de la minuterie : les horaires sont des multiples de 5 minutes
CATCHUP = 6 * 3600                  # un envoi manqué (passerelle arrêtée) est rattrapé pendant 6 heures, pas au-delà
DAYS = ("lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche")
TIME_RE = re.compile(r"([01]\d|2[0-3]):([0-5]\d)")
ZONE_RE = re.compile(r"[A-Za-z0-9_+-]{1,32}(?:/[A-Za-z0-9_+-]{1,32}){0,2}")


def easter(year: int) -> dt.date:
    """Dimanche de Pâques (calendrier grégorien, algorithme de Meeus)."""
    a, b, c = year % 19, year // 100, year % 100
    d, e = b // 4, b % 4
    g = (b - (b + 8) // 25 + 1) // 3
    h = (19 * a + b - d - g + 15) % 30
    i, k = c // 4, c % 4
    m = (32 + 2 * e + 2 * i - h - k) % 7
    n = (a + 11 * h + 22 * m) // 451
    month, day = divmod(h + m - 7 * n + 114, 31)
    return dt.date(year, month, day + 1)


@functools.lru_cache(maxsize=32)
def holidays(year: int, alsace: bool = False) -> dict:
    """{date: nom} des jours fériés légaux français. `alsace` : ajoute le Vendredi saint et la Saint-Étienne (Alsace-Moselle)."""
    sunday = easter(year)
    after = lambda days: sunday + dt.timedelta(days=days)  # noqa: E731
    out = {
        dt.date(year, 1, 1): "Jour de l'an", after(1): "Lundi de Pâques", dt.date(year, 5, 1): "Fête du Travail",
        dt.date(year, 5, 8): "Victoire de 1945", after(39): "Ascension", after(50): "Lundi de Pentecôte",
        dt.date(year, 7, 14): "Fête nationale", dt.date(year, 8, 15): "Assomption", dt.date(year, 11, 1): "Toussaint",
        dt.date(year, 11, 11): "Armistice de 1918", dt.date(year, 12, 25): "Noël",
    }
    if alsace:
        out[after(-2)] = "Vendredi saint"
        out[dt.date(year, 12, 26)] = "Saint-Étienne"
    return out


def valid_zone(name: str) -> bool:
    if name == "":
        return True
    if not isinstance(name, str) or not ZONE_RE.fullmatch(name):
        return False
    try:
        ZoneInfo(name)
        return True
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return False


def system_zone_name() -> str:
    try:
        name = Path("/etc/timezone").read_text(encoding="ascii").strip()
        if name and valid_zone(name):
            return name
    except (OSError, UnicodeError):
        pass
    try:
        target = str(Path("/etc/localtime").resolve())
        name = target.split("/zoneinfo/", 1)[1] if "/zoneinfo/" in target else ""
        return name if name and valid_zone(name) else "UTC"
    except OSError:
        return "UTC"


def zone(name: str) -> ZoneInfo:
    """Fuseau demandé, ou celui de l'appliance si `name` est vide ou inconnu."""
    return ZoneInfo(name if name and valid_zone(name) else system_zone_name())


def _open(schedule: dict, day: dt.date) -> bool:
    if day.weekday() not in schedule["days"]:
        return False
    return not (schedule["skip_holidays"] and day in holidays(day.year, schedule.get("alsace", False)))


def slots_of(schedule: dict, day: dt.date, tz: ZoneInfo) -> list:
    """Horodatages des envois prévus ce jour-là, dans l'ordre."""
    if not _open(schedule, day):
        return []
    out = []
    for text in sorted(schedule["times"]):
        hour, minute = (int(x) for x in text.split(":"))
        out.append(int(dt.datetime(day.year, day.month, day.day, hour, minute, tzinfo=tz).timestamp()))
    return sorted(set(out))


def previous_slot(schedule: dict, now: float):
    """Dernier envoi prévu à `now` ou avant (None s'il n'y en a pas eu depuis 40 jours)."""
    tz = zone(schedule.get("timezone", ""))
    today = dt.datetime.fromtimestamp(now, tz).date()
    for back in range(40):
        past = [s for s in slots_of(schedule, today - dt.timedelta(days=back), tz) if s <= now]
        if past:
            return past[-1]
    return None


def next_slot(schedule: dict, now: float):
    tz = zone(schedule.get("timezone", ""))
    today = dt.datetime.fromtimestamp(now, tz).date()
    for ahead in range(40):
        coming = [s for s in slots_of(schedule, today + dt.timedelta(days=ahead), tz) if s > now]
        if coming:
            return coming[0]
    return None


def due(schedule: dict, last, now: float):
    """Envoi à faire maintenant : le dernier horaire passé, s'il est postérieur à `last` et récent. Sinon None.

    `last` : dernier horaire traité (None : la planification vient d'être activée, rien n'est à rattraper)."""
    slot = previous_slot(schedule, now)
    if slot is None or last is None or slot <= last or now - slot > CATCHUP:
        return None
    return slot


def local(now: float, tz_name: str = "") -> dt.datetime:
    return dt.datetime.fromtimestamp(now, zone(tz_name))


def day_start(now: float, tz_name: str = "") -> float:
    here = local(now, tz_name)
    return here.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()


def week_start(now: float, tz_name: str = "") -> float:
    here = local(now, tz_name)
    monday = (here - dt.timedelta(days=here.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
    return monday.timestamp()
