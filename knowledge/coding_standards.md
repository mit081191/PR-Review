# Coding standards

## STD-001 No mutable default arguments
Do not use a list, dict or set as a default parameter value. It is shared between calls. Default to None and create the object inside the function.

## STD-002 No bare or silent except
Catch specific exception types. A bare except, or an except that only passes, hides failures. Log or re-raise.

## STD-003 Close resources
Open files, sockets and connections in a with block so they are closed when an error occurs.

## STD-004 Set a timeout on network calls
Every requests or httpx call must pass a timeout. Without one a slow service can block a worker forever.

## STD-005 Compare to None with is
Use "is None" and "is not None", not == or !=.

## STD-006 No debugging leftovers
Remove print calls, breakpoint() and commented-out code before merging. Use the logging module.

## STD-007 Name things clearly
Functions and variables use snake_case and classes use PascalCase. Avoid single-letter names except for loop counters.
