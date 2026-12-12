import importlib.util
import pathlib
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest

spec=importlib.util.spec_from_file_location("lane",pathlib.Path(__file__).resolve().parents[1]/"scripts/render-haos-router-proxy-lane.py")
lane=importlib.util.module_from_spec(spec);spec.loader.exec_module(lane)
SIG=b"\r\n\r\n\0\r\nQUIT\n"

def listen():
    s=socket.socket();s.bind(("127.0.0.1",0));s.listen(16);return s

def free_port():
    with listen() as s:return s.getsockname()[1]

def exact(sock,n):
    b=b""
    while len(b)<n:
        x=sock.recv(n-len(b))
        if not x:raise EOFError()
        b+=x
    return b

@unittest.skipUnless(shutil.which("haproxy") and shutil.which("openssl"),"requires HAProxy and OpenSSL")
class RouterLaneTests(unittest.TestCase):
    def test_raw_and_proxy_v1_v2_preserve_sni_and_peer(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);cert=root/"cert";key=root/"key"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=one.test","-addext","subjectAltName=DNS:one.test,DNS:two.test","-keyout",str(key),"-out",str(cert)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
            serverctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);serverctx.load_cert_chain(cert,key)
            clientctx=ssl.create_default_context(cafile=str(cert))
            def serve(s,label):
                while True:
                    try:c,_=s.accept()
                    except OSError:return
                    try:
                        c.settimeout(3)
                        head=exact(c,16)
                        assert head[:12]==SIG and head[12:14]==b"\x21\x11"
                        body=exact(c,int.from_bytes(head[14:16],"big"))
                        source=socket.inet_ntoa(body[:4])
                        with serverctx.wrap_socket(c,server_side=True) as tls:
                            assert exact(tls,4)==b"PING"
                            tls.sendall((label+" "+source+"\n").encode())
                    except (OSError,EOFError):c.close()
                    finally:c.close()
            origins=[listen(),listen()]
            for s,label in zip(origins,["one","two"]):threading.Thread(target=serve,args=(s,label),daemon=True).start()
            raw,private=free_port(),free_port()
            base=f"""global
    maxconn 64
    nbthread 1
defaults
    mode tcp
    timeout connect 3s
    timeout client 5s
    timeout server 5s
frontend recovery_https_tcp
    bind :8443
    tcp-request inspect-delay 2s
    tcp-request content accept if {{ req.ssl_hello_type 1 }}
    use_backend two if {{ req.ssl_sni -i two.test }}
    default_backend one
backend one
    server origin 127.0.0.1:{origins[0].getsockname()[1]} send-proxy-v2
backend two
    server origin 127.0.0.1:{origins[1].getsockname()[1]} send-proxy-v2
"""
            changed=lane.render(base).replace("bind :8443",f"bind 127.0.0.1:{raw}").replace("127.0.0.1:18443",f"127.0.0.1:{private}").replace("src 10.77.0.10","src 127.0.0.2")
            cfg=root/"haproxy.cfg";cfg.write_text(changed)
            subprocess.run(["haproxy","-c","-q","-f",str(cfg)],check=True)
            proc=subprocess.Popen(["haproxy","-db","-f",str(cfg)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            v1=b"PROXY TCP4 203.0.113.8 127.0.0.1 12345 443\r\n"
            body=socket.inet_aton("203.0.113.9")+socket.inet_aton("127.0.0.1")+struct.pack("!HH",12345,443)
            v2=SIG+b"\x21\x11"+struct.pack("!H",len(body))+body
            def ping(host,source,prefix=b"",fragment=False):
                with socket.create_connection(("127.0.0.1",raw),timeout=4,source_address=(source,0)) as s:
                    if fragment:
                        for i,x in enumerate(prefix):
                            try:s.sendall(bytes([x]))
                            except OSError as e:raise RuntimeError(f"header fragmented: failed at byte {i} of {len(prefix)}") from e
                            time.sleep(.005)
                    elif prefix:s.sendall(prefix)
                    tls=clientctx.wrap_socket(s,server_hostname=host,do_handshake_on_connect=False)
                    with tls:
                        tls.do_handshake();tls.sendall(b"PING");out=b""
                        while not out.endswith(b"\n"):out+=exact(tls,1)
                        return out.decode().strip()
            try:
                time.sleep(.25)
                for host,label in [("one.test","one"),("two.test","two")]:
                    self.assertEqual(ping(host,"127.0.0.3"),label+" 127.0.0.3")
                    self.assertEqual(ping(host,"127.0.0.2"),label+" 127.0.0.2")
                    self.assertEqual(ping(host,"127.0.0.2",v1,True),label+" 203.0.113.8")
                    self.assertEqual(ping(host,"127.0.0.2",v2,True),label+" 203.0.113.9")
                for header in (v1,v2):
                    with self.assertRaises((OSError,EOFError)):ping("one.test","127.0.0.3",header)
                # A nested preface must not be interpreted on a decoded connection.
                with self.assertRaises((OSError,EOFError)):ping("one.test","127.0.0.2",v1+v2)
            finally:
                proc.terminate();proc.wait(5)
                for s in origins:s.close()

if __name__=="__main__":unittest.main()
