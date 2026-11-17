import datetime
from praytimes import PrayTimes

DOHA = (25.2854, 51.5310)  # latitude, longitude
TZ = 3  # Doha is UTC+3 year-round

today = datetime.date.today()
pt = PrayTimes("MWL")  # Muslim World League calculation method
times = pt.getTimes(today, DOHA, TZ)

print(f"Prayer times for Doha, Qatar on {today.isoformat()}")
for name in ["fajr", "sunrise", "dhuhr", "asr", "maghrib", "isha"]:
    print(f"{name.capitalize():8} {times[name]}")
