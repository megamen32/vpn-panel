# Sourced by the tests of the full VPN. Makes two network namespaces: `bvhome`
# with one computer, and `bvworld` with its home router, a VPN server and sites.
# The router answers a blocked site with its own address, as a home Smart DNS
# does. `1.1.1.1` tells which country an exit is in, as Cloudflare does: the file
# `$work/country` holds the answer, `$work/world.pem` is its certificate.
# `github.com` gives the files of `$work/releases`; the home router does not know
# its address, as if the site were closed in this network.
# `panel.example` is a site with accounts: an invitation is good for the first
# device that uses it, `$work/account.json` is the configuration it gives.
# `www.gstatic.com` and `t.me` answer the checks of a new connection.
# `lose_server` and `find_server` close and open the first port of the server;
# the port 4450 stays open for a program that goes its own way.
# The caller sets `work` (a folder), `xray` and `fail`.
id=7c1d3c3e-3d53-4d5b-9f0e-6d2a9a1c1f11
six=; [[ ! -e /proc/net/if_inet6 ]] || six=yes
gone() { ip netns pids "$1" 2>/dev/null | xargs -r kill -9 2>/dev/null || true; ip netns del "$1" 2>/dev/null || true; }
at_home() { ip netns exec bvhome "$@"; }
outside() { ip netns exec bvworld "$@"; }
# Tries for the given number of seconds.
within() { local end=$((SECONDS + $1)); shift; until "$@" >/dev/null 2>&1; do ((SECONDS < end)) || return 1; sleep 0.2; done; }
page() { at_home curl --silent --max-time 4 --noproxy '*' "http://$1/"; }
# The first question can be lost while the network starts, and the system asks
# again only after five seconds.
the_home_lies() { within 20 opens blocked.example router || fail "the home network does not lie as it should"; }
opens() { [[ $(page "$1") == "$2 "* ]]; }
shut() { ! page "$1"; }
lose_server() { outside nft "add table ip lost; add chain ip lost in { type filter hook input priority 0; }; add rule ip lost in tcp dport 4430 reject with tcp reset"; }
find_server() { outside nft delete table ip lost; }
the_world() {
  gone bvhome; gone bvworld
  ip netns add bvhome; ip netns add bvworld
  ip link add card0 netns bvhome type veth peer name home netns bvworld
  at_home ip link set lo up; outside ip link set lo up
  at_home ip addr add 10.50.0.2/24 dev card0
  for address in 10.50.0.1/24 10.50.0.9/24; do outside ip addr add $address dev home; done
  if [[ $six ]]; then at_home ip addr add fd50::2/64 dev card0 nodad; outside ip addr add fd50::1/64 dev home nodad; fi
  at_home ip link set card0 up; outside ip link set home up
  at_home ip route add default via 10.50.0.1
  if [[ $six ]]; then at_home ip -6 route add default via fd50::1; fi
  for address in 93.184.0.5 93.184.0.10 93.184.0.20 93.184.0.30 93.184.0.40 93.184.0.50 1.1.1.1; do outside ip addr add $address/32 dev lo; done
  if [[ $six ]]; then outside ip addr add 2a00:1450::10/128 dev lo nodad; fi
  # Most systems check the way back of every packet.
  at_home sysctl -qw net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.card0.rp_filter=2
  mkdir -p /etc/netns/bvhome
  # As in many networks, the second name server never answers.
  printf 'nameserver %s\n' 10.50.0.1 10.77.0.20 > /etc/netns/bvhome/resolv.conf
  echo 'hosts: files dns' > /etc/netns/bvhome/nsswitch.conf
  # A name with an address answers the other questions with "nothing", as real
  # servers do. A refusal instead makes the resolver of the system ask for seconds.
  names() { outside dnsmasq --keep-in-foreground --no-resolv --no-hosts --bind-interfaces --pid-file= --log-queries --log-facility="$work/$1.log" --listen-address="$2" "${@:3}" $(printf -- "%s\n" "${@:3}" | sed "s|^--address=\(/.*/\).*|--local=\1|") & }
  # The router answers a blocked site with its own address, as a home Smart DNS does.
  names home-names 10.50.0.1 --address=/blocked.example/10.50.0.9 --address=/direct.example/93.184.0.20 --address=/server.example/93.184.0.5 --address=/nas.lan/10.50.0.9 --address=/panel.example/93.184.0.40
  names far-names 1.1.1.1 --address=/blocked.example/93.184.0.10 --address=/direct.example/93.184.0.20 --address=/github.com/93.184.0.30 --address=/www.gstatic.com/93.184.0.50 --address=/t.me/93.184.0.50 --address=/panel.example/93.184.0.40
  echo FI > "$work/country"
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=world -addext subjectAltName=IP:1.1.1.1,DNS:server.example,DNS:github.com,DNS:www.gstatic.com,DNS:t.me,DNS:panel.example,DNS:blocked.example -keyout "$work/world.key" -out "$work/world.pem" 2>/dev/null || fail "openssl"
  cat > "$work/world.py" <<'PY'
import http.server, io, json, pathlib, socket, socketserver, ssl, sys, threading
here = pathlib.Path(sys.argv[1])
class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"{self.server.name} {self.client_address[0]}\n".encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *args): pass
class Country(Page):
    def do_GET(self):
        # Without the length an older curl takes the end of the connection for a broken one.
        body = b"ip=8.8.4.4\nloc=" + (here / "country").read_bytes()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
class Six(http.server.ThreadingHTTPServer): address_family = socket.AF_INET6
class Echo(socketserver.BaseRequestHandler):
    def handle(self): self.request[1].sendto(self.request[0] + self.client_address[0].encode(), self.client_address)
def start(server, name=None): server.name = name; threading.Thread(target=server.serve_forever).start()
for address, name in (("93.184.0.10", "site"), ("93.184.0.20", "direct"), ("10.50.0.9", "router")):
    start(http.server.ThreadingHTTPServer((address, 80), Page), name)
country = http.server.ThreadingHTTPServer(("1.1.1.1", 443), Country)
safe = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); safe.load_cert_chain(here / "world.pem", here / "world.key")
country.socket = safe.wrap_socket(country.socket, server_side=True, do_handshake_on_connect=False)
start(country)
class Check(Page):
    def do_GET(self):
        self.send_response(204 if self.path == "/generate_204" else 200); self.send_header("Content-Length", "0"); self.end_headers()
    do_HEAD = do_GET
site = http.server.ThreadingHTTPServer(("93.184.0.10", 443), Page)
site.socket = safe.wrap_socket(site.socket, server_side=True, do_handshake_on_connect=False)
start(site, "site")
check = http.server.ThreadingHTTPServer(("93.184.0.50", 443), Check)
check.socket = safe.wrap_socket(check.socket, server_side=True, do_handshake_on_connect=False)
start(check)
class Releases(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args): super().__init__(*args, directory=here / "releases")
    def log_message(self, *args): pass
    # A client that does not want the rest of a file just closes.
    def copyfile(self, *args):
        try: super().copyfile(*args)
        except OSError: pass
    # While `$work/breaks` is there, every file breaks once: a list before the
    # first byte, a program in the middle. What is left of it is given on request.
    broken = set()
    def do_GET(self):
        start = int(self.headers.get("Range", "bytes=0-")[6:-1])
        breaks = (here / "breaks").exists() and self.path not in self.broken
        if not breaks and not start: return super().do_GET()
        try: data = pathlib.Path(self.translate_path(self.path)).read_bytes()
        except OSError: return super().do_GET()
        self.broken.add(self.path)
        if start:
            with open(here / "continued", "a") as log: log.write(f"{start} {self.path}\n")
            self.send_response(206); self.send_header("Content-Range", f"bytes {start}-{len(data) - 1}/{len(data)}")
        elif len(data) < 65536: self.connection.close(); return
        else: self.send_response(200)
        self.send_header("Content-Length", str(len(data) - start)); self.end_headers()
        self.copyfile(io.BytesIO(data[start:len(data) // 2] if breaks else data[start:]), self.wfile)
releases = http.server.ThreadingHTTPServer(("93.184.0.30", 443), Releases)
releases.socket = safe.wrap_socket(releases.socket, server_side=True)
start(releases)
class Panel(Page):
    taken = {}
    def answer(self, code, body):
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        given = lambda key: self.answer(200, {"schema": "bez.native.provision.v1", "version": "1.5.0", "baseUrl": "https://panel.example", "configToken": key})
        device = asked["device"]
        if self.taken.setdefault(self.path, device) != device: return self.answer(410, {"error": "used", "reason": "used"})
        given(self.path[-4:])
    def do_GET(self):
        # The key is the end of the code: an account without servers ends in NNNN.
        if self.path.startswith("/api/user/client-xray-config") and self.headers["Authorization"] == "Bearer GGGG":
            return self.answer(200, (here / "account.json").read_bytes())
        self.answer(404, {"error": "nothing here"})
panel = http.server.ThreadingHTTPServer(("93.184.0.40", 443), Panel)
panel.socket = safe.wrap_socket(panel.socket, server_side=True)
start(panel)
if sys.argv[2:]: start(Six(("2a00:1450::10", 80), Page), "six")
start(socketserver.ThreadingUDPServer(("93.184.0.10", 7), Echo))
PY
  outside python3 -I "$work/world.py" "$work" $six &
  cat > "$work/server.json" <<JSON
{"log":{"loglevel":"warning"},"dns":{"servers":["1.1.1.1"]},"outbounds":[{"protocol":"freedom","settings":{"domainStrategy":"UseIP"}}],
"inbounds":[{"listen":"93.184.0.5","port":4430,"protocol":"vless","settings":{"clients":[{"id":"$id"}],"decryption":"none"}},
{"listen":"93.184.0.5","port":4450,"protocol":"vless","settings":{"clients":[{"id":"$id"}],"decryption":"none"}},
{"listen":"93.184.0.5","port":4440,"protocol":"hysteria","settings":{"version":2,"clients":[{"auth":"$id"}]},
"streamSettings":{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2,"auth":"$id"},"tlsSettings":{"alpn":["h3"],"certificates":[{"certificateFile":"$work/world.pem","keyFile":"$work/world.key"}]}}}]}
JSON
  outside "$xray" run -config "$work/server.json" > "$work/server.log" 2>&1 &
}
