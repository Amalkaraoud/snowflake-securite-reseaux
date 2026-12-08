#!/usr/bin/env python3
"""Expérience locale : que voit un capteur réseau quand le SQL voyage dans TLS ?

Un serveur factice écoute sur 127.0.0.1 (ce n'est PAS Snowflake). Un client envoie la
même instruction deux fois : en HTTP clair puis en HTTPS. tcpdump enregistre les deux
échanges. À lancer en root :  python3 capture_tls.py
"""
import http.client, http.server, ssl, subprocess, threading, time, tempfile, os

SQL = b"COPY INTO @~/tmp FROM (SELECT * FROM SALES_DB.PUBLIC.CUSTOMERS)"
SNI = "exampleco.snowflake.test"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self, *a):
        pass


def serve(port, ctx=None):
    srv = http.server.HTTPServer(("127.0.0.1", port), Handler)
    if ctx:
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def capture(name, port, send):
    cap = subprocess.Popen(["tcpdump", "-i", "lo", "-U", "-w", name, f"tcp port {port}"],
                           stderr=subprocess.DEVNULL)
    time.sleep(1.0); send(); time.sleep(1.0); cap.terminate(); cap.wait()
    raw = open(name, "rb").read()
    print(f"{name:16} {len(raw):6} octets | SQL lisible : {'OUI' if SQL in raw else 'NON'}"
          f" | nom SNI lisible : {'OUI' if SNI.encode() in raw else 'NON'}")


with tempfile.TemporaryDirectory() as tmp:
    key, crt = os.path.join(tmp, "k.pem"), os.path.join(tmp, "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-keyout", key,
                    "-out", crt, "-subj", f"/CN={SNI}", "-addext", f"subjectAltName=DNS:{SNI}"],
                   check=True, capture_output=True)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sctx.load_cert_chain(crt, key)
    cctx = ssl.create_default_context(cafile=crt)

    def clear():
        c = http.client.HTTPConnection("127.0.0.1", 18080)
        c.request("POST", "/query", SQL); c.getresponse().read(); c.close()

    def tls():
        import socket
        with socket.create_connection(("127.0.0.1", 18443)) as s:
            with cctx.wrap_socket(s, server_hostname=SNI) as t:
                t.sendall(b"POST /query HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s" % (len(SQL), SQL))
                t.recv(200)
                print("version TLS négociée :", t.version())

    a, b = serve(18080), serve(18443, sctx)
    capture("clair.pcap", 18080, clear)
    capture("tls.pcap", 18443, tls)
    a.shutdown(); b.shutdown()
