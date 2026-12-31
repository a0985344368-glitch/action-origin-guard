"""Offline advisory over explicitly supplied observations.

Never reads a device, changes settings, starts a connection, or asserts safety.
None denotes missing evidence; reject values that aren't actual booleans.
"""

def assess_debug_state(wireless, usb, retained_pairings):
    if wireless is True or usb is True:
        return "REVIEW_ENABLED"
    if retained_pairings is True:
        return "REVIEW_RETAINED_TRUST"
    if wireless is False and usb is False and retained_pairings is False:
        return "OBSERVED_CLOSED"
    return "UNKNOWN"
