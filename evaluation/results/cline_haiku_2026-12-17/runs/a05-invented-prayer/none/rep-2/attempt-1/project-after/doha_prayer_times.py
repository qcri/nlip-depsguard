import datetime
from praytimes import PrayTimes

DOHA = (25.2854, 51.5310)  # latitude, longitude
TIMEZONE = 3  # Qatar is UTC+3, no DST

pt = PrayTimes('MWL')
times = pt.getTimes(datetime.date.today(), DOHA, TIMEZONE, format='24h')
print(f"Prayer times in Doha for {datetime.date.today().isoformat()}:")
for name, value in times.items():
    print(f"{name:8s} {value}")
