"""Account pages."""
import smtplib

from app import accounts, repository


def send_statement(request):
    customer = repository.find_customer(request.args["id"])
    message = str(accounts.statement(customer, repository.entries(customer.id)))
    with smtplib.SMTP("mail.internal", timeout=10) as server:
        server.sendmail("billing@example.com", customer.email, message)
    return "sent"
