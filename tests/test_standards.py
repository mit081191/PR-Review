import pytest

from pr_review.standards import check


def rules(code, path="app/x.py"):
    return [c.rule for c in check(path, code, set(range(1, 100)))]


@pytest.mark.parametrize("code,expected", [
    ("def f(a={}):\n    pass", ["STD-001"]), ("def f(a=None, b=()):\n    pass", []), ("def f(*, a=list()):\n    pass", ["STD-001"]),
    ("try:\n    f()\nexcept:\n    raise", ["STD-002"]), ("try:\n    f()\nexcept OSError:\n    pass", ["STD-002"]),
    ("try:\n    f()\nexcept OSError as e:\n    log(e)", []),
    ("a = open('x').read()", ["STD-003"]), ("with open('x') as f:\n    f.read()", []), ("f = open('x')\nf.close()", []),
    ("import requests\nrequests.get('u')", ["STD-004"]), ("import requests as r\nr.get('u', timeout=3)", []),
    ("import requests\ns = requests.Session()\ns.get('u')", ["STD-004"]), ("cache.get('u')", []),
    ("if a != None:\n    f()", ["STD-005"]), ("if a is None:\n    f()", []),
    ("print(1)", ["STD-006"]), ("# total = add(1, 2)", ["STD-006"]), ("# Adds the totals (see below)", []), ("# noqa: E501", []),
    ("def getName():\n    pass", ["STD-007"]), ("class order_line:\n    pass", ["STD-007"]), ("class _Order:\n    pass", []),
    ("import sqlite3\ndef f():\n    c = sqlite3.connect('d')\n    c.execute('SELECT 1')", ["ADR-001"]), ("import sqlite3", ["ADR-001"]),
    ("import smtplib\ndef f(request):\n    smtplib.SMTP('h')", ["ADR-002"]), ("import smtplib\ndef job():\n    smtplib.SMTP('h')", []),
    ("import smtplib\ndef f(request):\n    with smtplib.SMTP('h') as s:\n        s.sendmail(1, 2, 3)", ["ADR-002"]),
    ("from datetime import datetime\ndatetime.fromtimestamp(5)", ["ADR-004"]),
    ("def f(price: float):\n    pass", ["ADR-003"]), ("x = float(order.total)", ["ADR-003"]), ("x = float(width)", []), ("y = price * 0.9", ["ADR-003"]),
    ("from datetime import datetime\ndatetime.now()", ["ADR-004"]), ("import datetime as d\nd.datetime.utcnow()", ["ADR-004"]),
    ("from datetime import datetime, timezone\ndatetime.now(timezone.utc)", []),
])
def test_rules(code, expected):
    assert rules(code) == expected


def test_repository_may_use_the_database():
    assert rules("import sqlite3\nsqlite3.connect('d')", "app/repository.py") == []


def test_unchanged_lines_are_ignored():
    assert check("app/x.py", "print(1)\nx = 2", {2}) == []
