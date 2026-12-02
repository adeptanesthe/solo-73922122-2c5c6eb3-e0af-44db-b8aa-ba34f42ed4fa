#!/bin/sh
# Container entry point: ensure the schema exists, optionally seed the sample
# scenario, then serve under gunicorn (Flask) with the stdlib WSGI app as the
# same importable application object.
set -e

cd /app

python -c "from app.database import connect, init_db; c=connect(); init_db(c); c.close()"

if [ "${SEED_SAMPLE:-0}" = "1" ]; then
  python -m scripts.seed_sample || true
fi

exec gunicorn --bind "${HOST:-0.0.0.0}:${PORT:-8000}" \
              --workers 1 --threads 4 \
              --access-logfile - --error-logfile - \
              app.wsgi:app
