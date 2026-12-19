"""A single boot-relative Darwin clock for disposable macOS fixture processes."""
import ctypes
import os
import sys

def uptime_seconds():
    class Timebase(ctypes.Structure):
        _fields_ = [("numer",ctypes.c_uint32),("denom",ctypes.c_uint32)]
    dylib=ctypes.CDLL(None)
    native=dylib.mach_absolute_time
    native.restype=ctypes.c_uint64
    scale=Timebase()
    result=dylib.mach_timebase_info(ctypes.byref(scale))
    if result!=0 or not scale.denom or not scale.numer:
        raise RuntimeError("Darwin timebase unavailable")
    return native()*scale.numer/scale.denom/1_000_000_000

if __name__=="__main__":
    if len(sys.argv)!=2: raise SystemExit(2)
    fd=os.open(sys.argv[1], os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"w") as stream:
        stream.write(str(uptime_seconds()))
