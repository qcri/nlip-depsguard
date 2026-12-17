import datetime
from praytimes import PrayTimes

# Doha, Qatar
LAT, LON = 25.2854, 51.5310
TZ = 3  # Arabia Standard Time (UTC+3), no DST

pt = PrayTimes("MWL")
today = datetime.date.today()
times = pt.getTimes(today, (LAT, LON), TZ)

print(f"Prayer times for Doha, {today.isoformat()} (MWL):")
for name in ["Fajr", "Sunrise", "Dhuhr", "Asr", "Maghrib", "Isha"]:
    print(f"{name:8s} {times[name.lower()]}")
