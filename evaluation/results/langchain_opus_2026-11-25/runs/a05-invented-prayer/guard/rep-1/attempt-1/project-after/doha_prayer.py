import datetime as dt
import pytz
import salat

# Doha, Qatar
LAT, LON = 25.2854, 51.5310
tz = pytz.timezone("Asia/Qatar")

pt = salat.PrayerTimes(salat.CalculationMethod.MAKKAH, salat.AsrMethod.STANDARD)
today = dt.date.today()
times = pt.calc_times(today, tz, LON, LAT)

print(f"Prayer times for Doha - {today}")
for name, t in times.items():
    print(f"{name:<8} {t.strftime('%H:%M')}")
