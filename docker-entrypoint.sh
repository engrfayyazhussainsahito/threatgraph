#!/bin/sh
set -e
# Apply database migrations, then start the API (which also serves the built frontend).
alembic upgrade head
exec uvicorn app.main:create_app --factory --host 0.0.0.0 --port 8000
