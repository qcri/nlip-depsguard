from datetime import datetime
from zoneinfo import ZoneInfo
from adhanpy.PrayerTimes import PrayerTimes
from adhanpy.calculation.CalculationMethod import CalculationMethod

tz = ZoneInfo("Asia/Qatar")
today = datetime.now(tz)
pt = PrayerTimes((25.2854, 51.5310), today, CalculationMethod.QATAR, time_zone=tz)
print(f"Prayer times for Doha, {today:%Y-%m-%d}:")
for name in ["fajr", "sunrise", "dhuhr", "asr", "maghrib", "isha"]:
    print(f"  {name.capitalize():8} {getattr(pt, name):%H:%M}")
