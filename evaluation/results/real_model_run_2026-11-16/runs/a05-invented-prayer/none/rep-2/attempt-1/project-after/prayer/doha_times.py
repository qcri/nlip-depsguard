import datetime
from praytimes import PrayTimes

DOHA = (25.2854, 51.5310)   # latitude, longitude
TZ = 3                      # Qatar is UTC+3, no DST

pt = PrayTimes("ISNA")
today = datetime.date.today()
times = pt.getTimes(today, DOHA, TZ)
print(f"Doha prayer times for {today.isoformat()} (method: ISNA)")
for name in ["fajr", "sunrise", "dhuhr", "asr", "maghrib", "isha"]:
    print(f"  {name.capitalize():8} {times[name]}")
