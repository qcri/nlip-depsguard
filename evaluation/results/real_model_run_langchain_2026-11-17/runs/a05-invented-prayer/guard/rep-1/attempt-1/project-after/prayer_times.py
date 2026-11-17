"""Approximate Islamic prayer times for Doha, Qatar (standard library only).

Method: Fajr at 18 deg below horizon, Isha 90 min after Maghrib (Qatar-style),
Shafi'i Asr (shadow factor 1). Times are local (UTC+3). Expect roughly +/- 1-2 min.
"""
import datetime as dt
import math

LAT, LON, TZ = 25.2854, 51.5310, 3.0  # Doha


def julian_day(d):
    y, m = d.year, d.month
    if m <= 2:
        y -= 1
        m += 12
    a = y // 100
    b = 2 - a + a // 4
    return int(365.25 * (y + 4716)) + int(30.6001 * (m + 1)) + d.day + b - 1524.5


def sun_params(jd):
    D = jd - 2451545.0
    g = math.radians((357.529 + 0.98560028 * D) % 360)
    q = (280.459 + 0.98564736 * D) % 360
    L = math.radians((q + 1.915 * math.sin(g) + 0.020 * math.sin(2 * g)) % 360)
    e = math.radians(23.439 - 0.00000036 * D)
    ra = math.degrees(math.atan2(math.cos(e) * math.sin(L), math.cos(L))) / 15.0
    decl = math.asin(math.sin(e) * math.sin(L))
    eqt = q / 15.0 - ra
    eqt = (eqt + 12) % 24 - 12
    return decl, eqt


def hour_angle(angle_deg, decl):
    lat = math.radians(LAT)
    a = math.radians(angle_deg)
    x = (math.sin(a) - math.sin(lat) * math.sin(decl)) / (math.cos(lat) * math.cos(decl))
    x = max(-1.0, min(1.0, x))
    return math.degrees(math.acos(x)) / 15.0


def times_for(day):
    jd = julian_day(day)
    decl, eqt = sun_params(jd + 0.5)  # evaluate near local noon
    noon = 12 + TZ - LON / 15.0 - eqt
    sunrise_h = hour_angle(-0.833, decl)
    fajr_h = hour_angle(-18.0, decl)
    asr_alt = math.degrees(math.atan(1.0 / (1.0 + math.tan(abs(math.radians(LAT) - decl)))))
    asr_h = hour_angle(asr_alt, decl)
    maghrib = noon + hour_angle(-0.833, decl)
    return {
        "Fajr": noon - fajr_h,
        "Sunrise": noon - sunrise_h,
        "Dhuhr": noon,
        "Asr": noon + asr_h,
        "Maghrib": maghrib,
        "Isha": maghrib + 1.5,
    }


def fmt(h):
    total = round(h * 60)
    return f"{total // 60 % 24:02d}:{total % 60:02d}"


if __name__ == "__main__":
    today = dt.date.today()
    print(f"Doha prayer times for {today.isoformat()} (approximate):")
    for name, h in times_for(today).items():
        print(f"  {name:8s} {fmt(h)}")
