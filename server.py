"""The identity the development server gives itself.

Werkzeug's built-in server answers every request with
`Server: Werkzeug/<version> Python/<version>`, which tells an attacker which
known bugs to try against this exact build. The handler below sends the product
name and nothing else, and `run.py` uses it.

It only covers `python run.py`. Behind a production WSGI server or reverse
proxy, that server sends its own Server header: configure it the same way
(`server_tokens off` in nginx, `server_header` off in gunicorn/waitress) rather
than trusting this class to reach it.
"""

from werkzeug.serving import WSGIRequestHandler


class SecureShopRequestHandler(WSGIRequestHandler):
    """The ordinary handler, minus the framework and interpreter versions."""

    server_version = 'SecureShop'
    sys_version = ''

    def version_string(self):
        return self.server_version
