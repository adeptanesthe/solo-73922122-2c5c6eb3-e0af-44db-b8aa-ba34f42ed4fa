"""WSGI entry point: ``python -m app.wsgi`` or gunicorn ``app.wsgi:app``."""

from .web import create_app

app = create_app()


if __name__ == "__main__":
    from wsgiref.simple_server import make_server
    import os

    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8000"))
    httpd = make_server(host, port, app)
    print(f"multisig drill listening on http://{host}:{port}")
    httpd.serve_forever()
