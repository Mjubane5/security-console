"""WSGI entry point for gunicorn:  gunicorn wsgi:app

Run a single worker process (background monitors live in-process) with
threads for concurrency, e.g. --workers 1 --threads 16 --worker-class gthread.
"""

from console import create_app

app = create_app()
