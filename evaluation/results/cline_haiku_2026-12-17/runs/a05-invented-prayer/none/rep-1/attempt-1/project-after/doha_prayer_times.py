import datetime
from praytimes import PrayTimes

DOHA = (25.2854, 51.5310)  # latitude, longitude
TZ = 3  # Qatar is UTC+3 year-round

pt = PrayTimes("MWL")
today = datetime.date.today()
times = pt.getTimes(today, DOHA, TZ, format="24h")

print(f"Doha prayer times for {today.isoformat()} (MWL method)")
for name, value in times.items():
    print(f"{name.capitalize():<8} {value}")
