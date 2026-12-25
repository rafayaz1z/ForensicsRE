"""LAB ONLY: a small web server on this computer (127.0.0.1:8443) with TLS and a certificate of our own that has expired. For the capabilities tour.

    py -3.14 lab/demo_files/tls_server.py        stop it with Ctrl+C

The key in tls_demo.pem is a throw-away key for this demo: it protects nothing."""
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"demo page\n")

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    def handle_error(self, request, address):              # a check that ends a connection early is no fault of the server
        pass


if __name__ == "__main__":
    server = Server(("127.0.0.1", 8443), Page)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(Path(__file__).with_name("tls_demo.pem"))
    server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    print("TLS test server on 127.0.0.1 port 8443; stop it with Ctrl+C", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
