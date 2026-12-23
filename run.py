import ipaddress
import os

from app import create_app
from server import SecureShopRequestHandler

app = create_app()


def _is_loopback(host):
    if host in {'localhost', '127.0.0.1', '::1'}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


if __name__ == '__main__':
    debug = os.environ.get('FLASK_DEBUG', '').strip().lower() in {'1', 'true', 'yes'}
    # Bind locally by default. Put a production WSGI server and reverse proxy
    # in front of the app when remote access is needed.
    host = os.environ.get('HOST', '127.0.0.1')
    port = int(os.environ.get('PORT', '5000'))

    if debug and not _is_loopback(host):
        # The Werkzeug debugger gives anyone who reaches it remote code
        # execution. It is a local development tool, not a deployment mode.
        raise SystemExit(
            'Refusing to start: FLASK_DEBUG is on while binding to %s. '
            'Use the debugger only on 127.0.0.1.' % host)

    # request_handler replaces the Server header's version banner; see server.py.
    app.run(debug=debug, host=host, port=port,
            request_handler=SecureShopRequestHandler)
