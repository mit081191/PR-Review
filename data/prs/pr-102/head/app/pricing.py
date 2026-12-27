"""Pricing helpers."""
from decimal import Decimal


def discounted_price(price: Decimal, percent: Decimal) -> Decimal:
    """Return price reduced by percent, which must be from 0 to 100."""
    if not Decimal("0") <= percent <= Decimal("100"):
        raise ValueError("percent must be from 0 to 100")
    return price * (Decimal("100") - percent) / Decimal("100")
