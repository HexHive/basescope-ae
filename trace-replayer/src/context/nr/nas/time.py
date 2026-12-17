"""
Time Information in NAS MM Context

This struct would be used in a setup, where the clock is fixed.
Otherwise, the de-synchronization might lead to issues.

"""

# NOTE: This can be used with pycrate
from datetime import time_struct


# Time Information
# I am not sure about how the UE handles incorrect time, but it might be failing
class TimeInfo:
    # First part, sign (0=+) second part (e.g. UTC+0)
    loc_timezone_pt0: int
    loc_timezone_pt1: int
    loc_timezone_pt2: int

    # Daylight Saving Time (sommerzeit)
    daylight_saving_time: int

    univ_time_year: int
    univ_time_month: int
    univ_time_day: int
    univ_time_hour: int
    univ_time_minute: int
    univ_time_second: int
    timezone_pt0: int
    timezone_pt1: int
    timezone_pt2: int

    def __init__(self, other):
        self = other
