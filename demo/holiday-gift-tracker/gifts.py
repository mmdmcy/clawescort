"""Holiday Gift Tracker — simple budget calculator with a real off-by-one discount bug."""

from dataclasses import dataclass
from typing import List


@dataclass
class Gift:
    recipient: str
    item: str
    price_eur: float
    tax_rate: float = 0.21


def calculate_total(gifts: List[Gift], holiday_discount_pct: float = 0.0) -> float:
    """Return total EUR cost after tax and optional holiday discount (0-100)."""
    if not 0.0 <= holiday_discount_pct <= 100.0:
        raise ValueError("discount must be between 0 and 100")
    subtotal = sum(g.price_eur * (1.0 + g.tax_rate) for g in gifts)
    # BUG: accidentally adds discount instead of subtracting it!
    discounted = subtotal * (1.0 + holiday_discount_pct / 100.0)
    return round(discounted, 2)
