"""Synthetic common NanoKVM archive contract; no build or live data."""
import gzip
import hashlib
import io
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import unittest

HERE = Path(__file__).parent
VERSION = re.search(r'^version = "([^"]+)"$', (HERE.parents[1] / "rust/bez-gateway/Cargo.toml").read_text(), re.M).group(1)
ROOT = f"bezvpn-nanokvm-{VERSION}"
VERIFY = HERE / "verify_package.py"
FILES = {
    "LICENSE.xray": (b"synthetic license", 0o644),
    "README.md": ((HERE / "README.md").read_bytes(), 0o644),
    "acceptance.sh": ((HERE / "acceptance.sh").read_bytes(), 0o755),
    "bez-gateway": (b"synthetic binary placeholder", 0o755),
    "xray": (b"synthetic binary placeholder", 0o755),
    "protected-metadata.sha256": (hashlib.sha256(b"synthetic binary placeholder").hexdigest().encode()+b"\n", 0o644),
}

class Package(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / f"{ROOT}.tar.gz"

    def sidecar(self):
        self.path.with_name(self.path.name+".sha256").write_text(
            hashlib.sha256(self.path.read_bytes()).hexdigest()+"  "+self.path.name+"\n")

    def archive(self, *, files=None, mutation=None, extra_tail=b"", mtime=0):
        files = FILES if files is None else files
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            root = tarfile.TarInfo(ROOT)
            root.type=tarfile.DIRTYPE
            root.mode=0o755
            root.mtime=mtime
            tar.addfile(root)
            for name,(data,mode) in sorted(files.items()):
                member=tarfile.TarInfo(ROOT+"/"+name)
                member.mode=mode
                member.mtime=mtime
                member.size=len(data)
                member.uid=member.gid=0
                if mutation:
                    mutation(name,member)
                tar.addfile(member,io.BytesIO(data) if member.isfile() else None)
        with self.path.open("wb") as stream:
            with gzip.GzipFile(filename="",mode="wb",fileobj=stream,mtime=0,compresslevel=9) as gz:
                gz.write(raw.getvalue()+extra_tail)
        self.sidecar()

    def verify(self,*args):
        return subprocess.run(["python3",str(VERIFY),str(self.path),*args],capture_output=True,text=True)

    def rejected(self):
        r=self.verify()
        self.assertNotEqual(r.returncode,0,r.stdout+r.stderr)
        self.assertIn("package=FAIL",r.stderr+r.stdout)
        self.assertNotIn("private-sentinel",r.stderr+r.stdout)

    def test_exact_manifest_and_reproducibility(self):
        self.archive()
        first=self.path.read_bytes()
        r=self.verify()
        self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        self.assertIn("package=PASS",r.stdout)
        self.archive()
        self.assertEqual(first,self.path.read_bytes())
        self.archive(mtime=123)
        self.rejected()
        self.assertEqual(self.verify("--mtime","123").returncode,0)

    def test_missing_acceptance_or_tampered_content_refuses(self):
        self.archive(files={k:v for k,v in FILES.items() if k!="acceptance.sh"})
        self.rejected()
        self.archive(files={**FILES,"acceptance.sh":(b"private-sentinel",0o755)})
        self.rejected()

    def test_metadata_pin_exactly_matches_gateway_member(self):
        self.archive(files={k:v for k,v in FILES.items() if k!="protected-metadata.sha256"})
        self.rejected()
        self.archive(files={**FILES,"protected-metadata.sha256":(b"0"*64+b"\n",0o644)})
        self.rejected()
        self.archive(files={**FILES,"protected-metadata.sha256":(FILES["protected-metadata.sha256"][0]+b"extra",0o644)})
        self.rejected()
        self.archive(files={**FILES,"bez-gateway":(b"other binary",0o755)})
        self.rejected()

    def test_private_extra_nested_traversal_and_duplicate_refuse(self):
        for name in ("settings.json","private/private-sentinel","../private-sentinel","xray.key"):
            with self.subTest(name=name):
                self.archive(files={**FILES,name:(b"private-sentinel",0o644)})
                self.rejected()
        self.archive(mutation=lambda n,m: setattr(m,"name",ROOT+"/README.md") if n=="xray" else None)
        self.rejected()

    def test_links_special_modes_and_owner_refuse(self):
        for mutation in (
            lambda n,m: (setattr(m,"type",tarfile.SYMTYPE),setattr(m,"linkname","private-sentinel"),setattr(m,"size",0)) if n=="xray" else None,
            lambda n,m: (setattr(m,"type",tarfile.LNKTYPE),setattr(m,"linkname",ROOT+"/README.md"),setattr(m,"size",0)) if n=="xray" else None,
            lambda n,m: (setattr(m,"type",tarfile.FIFOTYPE),setattr(m,"size",0)) if n=="xray" else None,
            lambda n,m: setattr(m,"mode",0o4755) if n=="xray" else None,
            lambda n,m: setattr(m,"uid",1000) if n=="xray" else None,
            lambda n,m: setattr(m,"uname","private-sentinel") if n=="xray" else None,
        ):
            self.archive(mutation=mutation)
            self.rejected()

    def test_trailing_content_and_wrong_checksum_refuse(self):
        self.archive(extra_tail=b"private-sentinel")
        self.rejected()
        self.archive()
        self.path.with_name(self.path.name+".sha256").write_text("0"*64+"  "+self.path.name+"\n")
        self.rejected()
        self.archive()
        self.path.with_name(self.path.name+".sha256").unlink()
        self.rejected()

    def test_hidden_tar_header_bytes_refuse_even_with_valid_checksum(self):
        self.archive()
        raw=bytearray(gzip.decompress(self.path.read_bytes()))
        # GNU/POSIX tar ignores the bytes after the first NUL in name.
        end=raw.index(0)
        raw[end+1:end+17]=b"private-sentinel"
        raw[148:156]=b" "*8
        raw[148:156]=("%06o\0 " % sum(raw[:512])).encode("ascii")
        with self.path.open("wb") as stream:
            with gzip.GzipFile(filename="",mode="wb",fileobj=stream,mtime=0) as gz:
                gz.write(raw)
        self.sidecar()
        self.rejected()

    def test_concatenated_gzip_member_with_hidden_filename_refuses(self):
        self.archive()
        with self.path.open("ab") as stream:
            with gzip.GzipFile(filename="private-sentinel",mode="wb",fileobj=stream,mtime=0) as gz:
                gz.write(b"\0"*512)
        self.sidecar()
        self.rejected()

    def test_actual_gnu_tar_gzip_layout(self):
        directory=Path(self.temp.name)/ROOT
        directory.mkdir(mode=0o755)
        directory.chmod(0o755)
        for name,(data,mode) in FILES.items():
            f=directory/name
            f.write_bytes(data)
            f.chmod(mode)
        tar=subprocess.run(["tar","-C",self.temp.name,"--owner=0","--group=0","--numeric-owner",
            "--sort=name","--mtime=@0","-cf","-",ROOT],capture_output=True,check=True)
        self.path.write_bytes(subprocess.run(["gzip","-9n"],input=tar.stdout,capture_output=True,check=True).stdout)
        self.sidecar()
        r=self.verify()
        self.assertEqual(r.returncode,0,r.stderr+r.stdout)

if __name__=="__main__":
    unittest.main()
