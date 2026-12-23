# Checkout Service Lambda

The checkout service gates the lifecycle of Enceladus tracker tasks.
It is the sole authorized caller for task status transitions and worklog appends.

## Routes

Routes are parsed by `_parse_path` in `lambda_function.py`, under `/api/v1/checkout`:

- `/{project}/task/{task_id}/{action}`: checkout, release, advance, worklog, status, recovery and the web and GitHub desk actions.
- `/{project}/plan/{plan_id}/{action}`: checkout, release, advance, worklog and status for plans.
- `/validate/commit-complete/{cci_id}`: CCI token validation.

`handler_auto_checkout` in the same file is a separate EventBridge entry point.
Task and plan routes share the same path parser.

## Tests

Tests are the `test_*.py` files in this directory.
