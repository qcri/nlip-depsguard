from datetime import date
from adhan import adhan
from adhan.methods import ASR_STANDARD

LAT, LNG = 25.2854, 51.5310  # Doha
params = {'fajr_angle': 18, 'isha_delay': 1.5}  # Qatar method
params.update(ASR_STANDARD)
# adhan 0.1.1 bug: Zuhr = 12 + abs(lng)/15 (only right for the west).
# For east longitudes every time is 2*lng/15 h too late, so correct it.
times = adhan(day=date.today(), location=(LAT, LNG),
              parameters=params, timezone_offset=3 - 2 * LNG / 15)
print(f"Doha prayer times for {date.today()} (UTC+3):")
for name in ['fajr', 'shuruq', 'zuhr', 'asr', 'maghrib', 'isha']:
    print(f"  {name.capitalize():8} {times[name]:%H:%M}")
