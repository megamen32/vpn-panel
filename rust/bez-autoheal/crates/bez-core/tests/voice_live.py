"""One Xray process; both exits are redirected to isolated loopback sinks."""
import json, math, os, socket, struct, subprocess, sys, time
import socks

config = json.loads(sys.argv[1])
tunnel = os.getenv('VOICE_TUN')
native = tunnel == 'native-xray'
if tunnel and '--isolated' not in sys.argv:
    os.environ['VOICE_ORIGINAL_NET'] = os.readlink('/proc/self/ns/net')
    os.execvp('unshare',['unshare','-Urn',sys.executable,*sys.argv,'--isolated'])

def ip(*args):
    return subprocess.check_output(['ip',*args],text=True)

if tunnel:
    assert os.readlink('/proc/self/ns/net') != os.environ['VOICE_ORIGINAL_NET']
    ip('link','set','lo','up')
    ip('link','add','physical','type','dummy')
    ip('link','set','physical','up')
    ip('addr','add','10.1.1.1/24','dev','physical')
    ip('route','add','default','dev','physical')
local = '127.0.0.1'
def bound(kind):
    s = socket.socket(type=kind)
    s.bind((local, 0))
    s.settimeout(2)
    return s

config['outbounds'] = []
sinks = {}
for tag in ('direct', 'sticky'):
    server = bound(socket.SOCK_STREAM)
    server.listen()
    media = socket.socket(type=socket.SOCK_DGRAM)
    media.bind(server.getsockname())
    media.settimeout(2)
    sinks[tag] = server, media
    config['outbounds'].append(dict(tag=tag,protocol='freedom',settings={'redirect':f'{local}:{server.getsockname()[1]}'}))
for inbound in config['inbounds']:
    with bound(socket.SOCK_STREAM) as s:
        inbound['port'] = s.getsockname()[1]
    inbound.setdefault('settings', {})['udp'] = True

def connect(index,kind):
    client = socks.socksocket(type=kind)
    client.set_proxy(socks.SOCKS5,local,config['inbounds'][index]['port'],rdns=kind==socket.SOCK_STREAM)
    client.settimeout(2)
    return client

box = None
with subprocess.Popen(['xray','run','-config','stdin:'],stdin=subprocess.PIPE) as process:
    try:
        process.stdin.write(json.dumps(config).encode())
        process.stdin.close()
        for _ in range(100):
            try:
                signal = connect(0,socket.SOCK_STREAM)
                signal.connect(('claude.ai',443))
                break
            except OSError:
                signal.close()
                time.sleep(.02)
        peer = sinks['sticky'][0].accept()[0]
        peer.settimeout(2)
        if native:
            fixture = json.loads(sys.argv[2])
            fixture['outbounds'][-1]['settings']['servers'][0]['port'] = config['inbounds'][1]['port']
            box = subprocess.Popen(['xray','run','-config','stdin:'],stdin=subprocess.PIPE)
            box.stdin.write(json.dumps(fixture).encode())
            box.stdin.close()
            for _ in range(100):
                assert box.poll() is None
                if 'utun17' in ip('link'): break
                time.sleep(.02)
            ip('addr','add','172.31.255.245/32','dev','utun17')
            ip('link','set','utun17','up')
        elif tunnel:
            dns = json.loads(sys.argv[2])
            tun = dns['inbounds'][2]
            tun['interface_name'] = 'media'
            outbound = dns['outbounds'][2]
            outbound['server_port'] = config['inbounds'][1]['port']
            rules = [r for r in dns['route']['rules'] if r.get('inbound')==['voice']]
            fixture = dict(inbounds=[tun],outbounds=[dns['outbounds'][0],outbound],
                           route=dict(rules=rules,final='direct',auto_detect_interface=True))
            box = subprocess.Popen([tunnel,'run','-c','stdin'],stdin=subprocess.PIPE)
            box.stdin.write(json.dumps(fixture).encode())
            box.stdin.close()
            for _ in range(100):
                assert box.poll() is None
                if 'media' in ip('link'): break
                time.sleep(.02)
        previous = None
        for address in ('8.8.4.4','9.9.9.9'):
            start = time.monotonic()
            if tunnel:
                assert 'dev physical' in ip('route','get',address)
                device = 'utun17' if native else 'media'
                ip('route','add',address+'/32','dev',device)
                assert 'dev '+device in ip('route','get',address)
                if previous:
                    ip('route','del',previous+'/32','dev',device)
                    assert 'dev physical' in ip('route','get',previous)
                previous = address
            with connect(0,socket.SOCK_DGRAM) as control:
                control.sendto(b'direct',(address,3478))
                assert sinks['direct'][1].recv(32)==b'direct'
            with (socket.socket() if tunnel else connect(1,socket.SOCK_STREAM)) as fallback:
                fallback.settimeout(3)
                fallback.connect((address,443))
                fallback.sendall(b'ice')
                with sinks['sticky'][0].accept()[0] as remote:
                    assert remote.recv(3)==b'ice'
            with (socket.socket(type=socket.SOCK_DGRAM) if tunnel else connect(1,socket.SOCK_DGRAM)) as audio:
                audio.settimeout(3)
                for frame in range(801):
                    signal.sendall(b'?')
                    assert peer.recv(1)==b'?'
                    peer.sendall(b'!')
                    assert signal.recv(1)==b'!'
                    pcm = struct.pack('<160h',*(int(8000*math.sin(i*.35)) for i in range(160)))
                    packet = struct.pack('!I',frame)+pcm
                    audio.sendto(packet,(address,3478))
                    data, source = sinks['sticky'][1].recvfrom(512)
                    assert data==packet
                    sinks['sticky'][1].sendto(packet[::-1],source)
                    assert audio.recvfrom(512)[0]==packet[::-1]
                    if not frame: assert time.monotonic()-start<10
                    time.sleep(max(0,start+(frame+1)*.02-time.monotonic()))
            print('801 bidirectional frames and signaling heartbeats passed')
            if native:
                assert box.poll() is None and process.poll() is None
                assert all('sing-box' not in open('/proc/%s/comm'%p).read() for p in (box.pid,process.pid))
    finally:
        if box:
            box.terminate()
            box.wait(timeout=4)
        process.terminate()
