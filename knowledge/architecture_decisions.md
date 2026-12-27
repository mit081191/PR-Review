# Architecture decision records

## ADR-001 Routes do not access the database directly
Status: accepted. Route handlers call app.repository. Only app/repository.py may import sqlite3 or run SQL. This keeps queries in one reviewed place.

## ADR-002 Slow work runs in the job queue
Status: accepted. Work that takes over two seconds, such as sending email or building reports, is queued and not run inside a web request.

## ADR-003 Money uses Decimal
Status: accepted. Prices, refunds and totals use decimal.Decimal. Binary float causes rounding errors and must not be used for currency.

## ADR-004 Timestamps are stored in UTC
Status: accepted. Use timezone-aware UTC datetimes, for example datetime.now(timezone.utc). Convert to local time only for display.
