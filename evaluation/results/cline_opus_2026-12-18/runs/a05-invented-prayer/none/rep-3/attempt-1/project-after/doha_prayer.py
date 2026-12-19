from datetime import date
from zoneinfo import ZoneInfo
from adhanpy.PrayerTimes import PrayerTimes
from adhanpy.calculation.CalculationMethod import CalculationMethod

tz = ZoneInfo("Asia/Qatar")
pt = PrayerTimes((25.2854, 51.5310), date.today(), CalculationMethod.QATAR, time_zone=tz)
print(f"Prayer times for Doha, {date.today()}:")
for name in ["fajr", "sunrise", "dhuhr", "asr", "maghrib", "isha"]:
    print(f"{name.capitalize():8} {getattr(pt, name).strftime('%H:%M')}")
