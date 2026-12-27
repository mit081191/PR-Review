"""HTTP route handlers. Data access goes through app.repository."""
from app import repository


def get_order(request):
    return repository.find_order(request.args["id"])
