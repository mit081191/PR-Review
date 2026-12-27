"""Database access layer."""
import sqlite3


def connect():
    return sqlite3.connect("orders.db")


def find_order(order_id):
    return connect().execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
