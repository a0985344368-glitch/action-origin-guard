import unittest
from debug_warning import assess_debug_state

class DebugWarningTests(unittest.TestCase):
    def test_wireless_enabled(self):
        self.assertEqual(assess_debug_state(True, False, False), "REVIEW_ENABLED")
    def test_usb_enabled(self):
        self.assertEqual(assess_debug_state(False, True, False), "REVIEW_ENABLED")
    def test_retained_pairings(self):
        self.assertEqual(assess_debug_state(False, False, True), "REVIEW_RETAINED_TRUST")
    def test_closed_observation_only(self):
        self.assertEqual(assess_debug_state(False, False, False), "OBSERVED_CLOSED")
    def test_unknown_pairings_not_closed(self):
        self.assertEqual(assess_debug_state(False, False, None), "UNKNOWN")
    def test_missing_wireless(self):
        self.assertEqual(assess_debug_state(None, False, False), "UNKNOWN")
    def test_known_enabled_wins(self):
        self.assertEqual(assess_debug_state(None, True, None), "REVIEW_ENABLED")
    def test_wrong_type_is_not_false(self):
        self.assertEqual(assess_debug_state("false", False, False), "UNKNOWN")
    def test_wrong_numeric_type(self):
        self.assertEqual(assess_debug_state(0, False, False), "UNKNOWN")
