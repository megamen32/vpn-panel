"""GitHub-hosted fixture: receive the actual guarded utun, then close on STOP."""
import array
import hashlib
import os
import pathlib
import re
import socket
import subprocess
import sys
import time

lease, ready = map(pathlib.Path,sys.argv[1:])
binding=hashlib.sha256((lease/"setup-binding.json").read_bytes()).hexdigest().encode()+b"\n"
a,b=socket.socketpair()
a.settimeout(8)
helper=subprocess.Popen(["/usr/bin/sudo","-n","/Library/PrivilegedHelperTools/com.bezrabotnyi.bez","native-watchdog-fd"],
    stdin=subprocess.DEVNULL,stdout=b)
b.close()
fd=None
try:
    a.sendall(binding)
    ints=array.array("i")
    data,msgs,flags,_=a.recvmsg(16,socket.CMSG_SPACE(ints.itemsize))
    assert re.fullmatch(rb"utun[0-9]{1,6}",data), "guarded broker did not return real utun name"
    assert flags & socket.MSG_CTRUNC == 0
    assert len(msgs)==1 and msgs[0][:2]==(socket.SOL_SOCKET,socket.SCM_RIGHTS)
    ints.frombytes(msgs[0][2]); assert len(ints)==1
    fd=ints[0]
    assert socket.if_nametoindex(data.decode())>0
    a.sendall(b"A")
    assert a.recv(1)==b"R" and helper.wait(timeout=8)==0
    a.close()
    with ready.open("x") as stream: stream.write(data.decode())
    stop=lease.parent/"STOP.json"
    deadline=time.monotonic()+80
    while time.monotonic()<deadline and not os.path.lexists(stop):
        time.sleep(0.1)
    assert os.path.lexists(stop), "watchdog STOP never reached held utun"
finally:
    if fd is not None: os.close(fd)
    a.close()
    if helper.poll() is None: helper.kill(); helper.wait(timeout=5)
