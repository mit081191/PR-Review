"""Order service."""
from decimal import Decimal


def order_total(prices):
    return sum(prices, Decimal("0"))
