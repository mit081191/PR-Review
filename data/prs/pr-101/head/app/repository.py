"""Database access layer."""
import hashlib
import sqlite3
import subprocess


def connect():
    return sqlite3.connect("orders.db")


def find_order(order_id):
    return connect().execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()


def find_by_customer(name):
    query = "SELECT * FROM orders WHERE customer = '" + name + "'"
    return connect().execute(query).fetchall()


def export_report(month):
    subprocess.run("generate_report --month " + month, shell=True, check=True)


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()
