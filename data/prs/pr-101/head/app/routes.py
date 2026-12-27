"""HTTP route handlers. Data access goes through app.repository."""
import sqlite3

from app import repository


def get_order(request):
    return repository.find_order(request.args["id"])


def list_refunds(request):
    db = sqlite3.connect("orders.db")
    return db.execute("SELECT id, amount FROM refunds").fetchall()


def download_invoice(request):
    name = request.args["file"]
    with open("/srv/invoices/" + name, "rb") as f:
        return f.read()
