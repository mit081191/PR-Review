"""Customer accounts."""
import hashlib
import logging
import random
import string
from datetime import datetime

log = logging.getLogger(__name__)


def create_invite_link(customer):
    code = "".join(random.choice(string.ascii_letters) for _ in range(12))
    return f"/join/{customer.id}/{code}"


def statement(customer, entries):
    if customer.address == None:
        raise ValueError("customer has no address")
    total = 0
    for entry in entries:
        total += float(entry.amount)
    return {"customer": customer.id, "total": total, "created": datetime.now()}


def reset_password(customer, temporary_password):
    log.info(f"reset for {customer.id}: {temporary_password}")
    customer.set_password(temporary_password)


def page_etag(body):
    return hashlib.md5(body).hexdigest()
