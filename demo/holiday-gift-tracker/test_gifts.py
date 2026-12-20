import unittest
from gifts import Gift, calculate_total


class TestHolidayGiftTracker(unittest.TestCase):
    def test_basic_total_without_discount(self):
        gifts = [Gift("Alice", "Mechanical Keyboard", 100.0, tax_rate=0.21)]
        self.assertEqual(calculate_total(gifts), 121.0)

    def test_holiday_discount_subtracts_percentage(self):
        gifts = [
            Gift("Alice", "Mechanical Keyboard", 100.0, tax_rate=0.0),
            Gift("Bob", "Coffee Beans", 25.0, tax_rate=0.0),
        ]
        # 125.00 with 20% Clawmas discount should be 100.00
        self.assertEqual(calculate_total(gifts, holiday_discount_pct=20.0), 100.0)

    def test_invalid_discount_raises(self):
        with self.assertRaises(ValueError):
            calculate_total([], holiday_discount_pct=150.0)


if __name__ == "__main__":
    unittest.main()
