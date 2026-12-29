"""Linux, Chromium and websockets 15. Synthetic HTTPS/WSS only; no DevTools."""
import json, os, pathlib, shutil, ssl, subprocess, tempfile, threading, time
from websockets.sync.server import serve

Path = pathlib.Path
page = b'''<script>
for (const host of ['other.test','claude.ai']) {
 const ws = new WebSocket('wss://'+host+'/voice');
 ws.onopen = () => ws.send(JSON.stringify({type:'media_offer',data:{sdp:'a=ice-ufrag:local'}}));
}
</script>'''


def socket(ws):
    ws.recv(timeout=5)
    valid = ws.request.headers['Origin'] == 'https://claude.ai' and ws.request.headers['Host'] == 'claude.ai'
    for ip in (['8.8.8.8', '1.1.1.1'] if valid else ['9.9.9.9']):
        sdp = '\r\n'.join(['a=ice-lite', 'a=ice-ufrag:remote', 'a=ice-pwd:synthetic',
            'a=candidate:x 1 udp 1 8.8.4.4 3478 typ host',
            'a=candidate:x 1 tcp 1 8.8.4.4 443 typ host tcptype active',
            f'a=candidate:x 1 udp 1 {ip} 3478 typ host',
            f'a=candidate:x 1 tcp 1 {ip} 443 typ host tcptype passive'])
        for kind in ['noise', 'media_answer']:
            ws.send(json.dumps(dict(type=kind, data=dict(sdp=sdp))))
        time.sleep(1)


def request(conn, req):
    if req.path != '/voice':
        response = conn.respond(200, page.decode())
        del response.headers['Content-Type']
        response.headers['Content-Type'] = 'text/html'
        return response


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    ext = root/'extension'
    shutil.copytree('browser/bez-recovery', ext)
    with (ext/'background.js').open('a') as f:
        f.write("\nsetVoice(true).then(() => ['other.test','claude.ai'].forEach(host => chrome.tabs.create({url:'https://'+host+'/'})));\n")
    identity = json.loads((ext/'identity.json').read_text())
    hosts = root/'.config/chromium/NativeMessagingHosts'
    hosts.mkdir(parents=True)
    for folder in ['profile','.config/google-chrome-for-testing','.config/google-chrome']:
        (root/folder).mkdir(parents=True)
        (root/folder/'NativeMessagingHosts').symlink_to(hosts)
    mock = root/'mock'
    mock.write_text('''#!/usr/bin/env python3
import sys,json,struct,pathlib
f=sys.stdin.buffer
msg=json.loads(f.read(struct.unpack('=I',f.read(4))[0]))
if msg['op']=='voice':
    assert msg['voice']['username']=='remote:local' and msg['voice']['key']=='synthetic'
    with pathlib.Path(__file__).with_name('seen').open('a') as out: print(msg['voice']['ips'],file=out)
    reply=json.dumps(dict(ok=True)).encode()
    sys.stdout.buffer.write(struct.pack('=I',len(reply))+reply)
    sys.stdout.buffer.flush()
    f.read()
''')
    mock.chmod(0o700)
    name = identity['host_name']
    (hosts/(name+'.json')).write_text(json.dumps(dict(name=name,description='fixture',path=str(mock),type='stdio',
        allowed_origins=['chrome-extension://'+identity['extension_id']+'/'])))
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-subj','/CN=claude.ai',
                    '-keyout','key','-out','cert'],cwd=root,check=True,stderr=subprocess.DEVNULL)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root/'cert', root/'key')
    with serve(socket,'127.0.0.1',0,ssl=tls,process_request=request) as server:
        threading.Thread(target=server.serve_forever,daemon=True).start()
        port = server.socket.getsockname()[1]
        chrome = subprocess.Popen([os.environ['CHROMIUM'],'--headless=new','--no-first-run','--disable-background-networking',
            '--no-proxy-server','--ignore-certificate-errors',f'--user-data-dir={root}/profile',f'--load-extension={ext}',
            f'--host-resolver-rules=MAP claude.ai 127.0.0.1:{port}, MAP other.test 127.0.0.1:{port}, MAP * ~NOTFOUND',
            'about:blank'],env={**os.environ,'HOME':tmp,'XDG_CONFIG_HOME':tmp+'/.config'},stderr=subprocess.DEVNULL)
        try:
            time.sleep(5)
            assert chrome.poll() is None, 'Chromium failed to launch'
            seen = (root/'seen').read_text().splitlines() if (root/'seen').exists() else []
            assert seen == ["['8.8.8.8']", "['1.1.1.1']"], seen
            print('PASS: two rotated authenticated inputs; unrelated origins and incomplete pairs excluded')
        finally:
            chrome.terminate()
            chrome.wait(timeout=10)
