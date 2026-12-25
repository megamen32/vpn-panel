#!/usr/bin/env python3
"""Real HTTP catalog ownership acceptance; temporary Unix-socket-only PostgreSQL."""
import argparse
import hashlib
import fcntl
import concurrent.futures
import time
import http.client
import json
import os
from pathlib import Path
import select
import re
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from urllib.parse import urlencode

ORIGIN = "https://panel.example.test"
REV = "2024-02-29"
PORT = 55497  # unique socket directory, never a TCP listener
API = "/api/admin/service-catalog"

def invoke(binary, manifest, observation):
    subprocess.run([binary, "--publish-catalog-generation", manifest],
        input=json.dumps(observation), text=True, capture_output=True, check=True)

def request(address, method, path, body=None, cookie="admin-fixture", extra=None):
    connection = http.client.HTTPConnection(address, timeout=5)
    headers = {"Accept":"application/json"}
    if cookie is not None:
        headers["Cookie"] = "vpn_panel_sid=" + cookie
    if extra:
        headers.update(extra)
    try:
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        return response.status, {key.lower():value for key,value in response.getheaders()}, response.read()
    finally:
        connection.close()

def form(revision, direct=True):
    fields = {"revision":revision,"serviceId":"fixture","enabled":"on",
        "workInLan":"on","workInExternal":"on",
        "routeKind":"direct" if direct else "vps-pool"}
    if not direct:
        fields["allowedVpsIds"] = ["vpn2","vusa"]
    return urlencode(fields, doseq=True)

def assert_status(result, status):
    assert result[0] == status, (status,result)
    return result

@contextmanager
def fixture_directory():
    root=Path(tempfile.mkdtemp(prefix="bez-catalog-http-",dir="/var/tmp"))
    try:
        yield root
    finally:
        # Never delete a data directory if the dedicated test postmaster could
        # not be stopped. Leave only this clearly named fixture for diagnosis.
        if not (root/"db/postmaster.pid").exists():
            shutil.rmtree(root)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--launcher", type=Path)
    parser.add_argument("--source-start", action="store_true")
    parser.add_argument("--legacy-fence", action="store_true")
    parser.add_argument("--page-start", action="store_true")
    parser.add_argument("--legacy-tsx", type=Path)
    parser.add_argument("--pg-bin", required=True, type=Path)
    parser.add_argument("--vps-roster", action="store_true")
    parser.add_argument("--prior-binary", type=Path)
    parser.add_argument("--prior-launcher", type=Path)
    args = parser.parse_args()
    if args.vps_roster and not (args.page_start and args.prior_binary):
        parser.error("--vps-roster requires --page-start and --prior-binary")
    if args.legacy_fence and not (args.source_start and args.legacy_tsx):
        parser.error("--legacy-fence requires --source-start and --legacy-tsx")
    if args.page_start and not args.legacy_fence: parser.error("--page-start requires --legacy-fence")
    checkout = Path(__file__).resolve().parents[4]
    tsx = args.legacy_tsx.resolve(strict=True) if args.legacy_tsx else None

    binary = args.binary.resolve(strict=True)
    launcher = args.launcher.resolve(strict=True) if args.launcher else None
    prior_binary=args.prior_binary.resolve(strict=True) if args.prior_binary else None
    prior_launcher=args.prior_launcher.resolve(strict=True) if args.prior_launcher else None
    pg = args.pg_bin.resolve(strict=True)
    with fixture_directory() as root:
        tmp=str(root)
        db = root/"db"
        socket = root/"socket"
        socket.mkdir(mode=0o700)
        assets = root/"assets"
        assets.mkdir()
        manifest = root/"manifest.json"
        generation = root/"generation.json"
        manifest.write_text(json.dumps({"schemaVersion":1,"generation":generation.name}))
        manifest.chmod(0o600)
        legacy=root/"old-draft.json"
        marker=legacy.with_name(legacy.name+".native-owner")
        lock=legacy.with_name(legacy.name+".owner-lock")
        fenced=False

        observation = {
            "schemaVersion":1, "draft":None, "edgeState":{"activeEdgeId":"vpn2"},
            "restrictedCatalog":{"schemaVersion":1,"updatedAt":REV,"description":"fixture",
                "services":[{"id":"fixture","label":"Fixture","probeUrl":"https://example.test/health",
                    "route":"proxy","restriction":"fixture","domains":["example.test"]}]},
            "targetCapabilities":[
                {"id":"vpn2","publicDnsEdge":True,"lanEgress":True,"lanBalancerTag":"edge"},
                {"id":"vusa","publicDnsEdge":True,"lanEgress":True,"lanBalancerTag":"usa"}]
        }
        env = {"PATH":"/usr/bin:/bin","HOME":tmp,"LANG":"C"}
        rev=REV
        legacy_before=None
        if args.legacy_fence:
            seeded=subprocess.run([tsx,checkout/"tests/service-catalog-legacy-fence-probe.ts","seed"],
                cwd=checkout,env={**env,"VPN_PANEL_SERVICE_CATALOG":str(legacy),
                  "VPN_PANEL_INFRA_CONFIG":str(checkout/"config/infrastructure.example.json")},
                text=True,capture_output=True,timeout=20)
            assert seeded.returncode==0,seeded.stderr
            observation["draft"]=json.loads(seeded.stdout)
            rev=observation["draft"]["updatedAt"]
            legacy_before=legacy.read_bytes()
        invoke(binary, manifest, observation)
        source_manifest=root/"sources.json"
        def page_oracle(mode, observed="", query=""):
            child=subprocess.run([tsx,checkout/"tests/smart-dns-page-runtime-oracle.ts",mode,str(root),observed,query],
                cwd=checkout,env={**env,"VPN_PANEL_INFRA_CONFIG":str(checkout/"config/infrastructure.example.json")},
                text=True,capture_output=True,timeout=20)
            assert child.returncode==0,child.stderr
            return child.stdout
        def page_parity(address,query=""):
            path="/admin/smart-dns"+("?"+query if query else "")
            body=assert_status(request(address,"GET",path),200)[2].decode()
            assert 'id="smart-dns-check"' in body
            stamp=re.search(r"Scanned: ([^ ]+) · other files:",body)
            assert stamp, "native page omitted observation clock"
            expected=page_oracle("render",stamp[1],query)
            if body!=expected:
                i=next((i for i,(a,b) in enumerate(zip(body,expected)) if a!=b),min(len(body),len(expected)))
                raise AssertionError(f"whole page differs at {i}: native={body[max(0,i-60):i+100]!r} expected={expected[max(0,i-60):i+100]!r}")
            return body
        if args.page_start: page_oracle("prepare")

        def handoff(command, expect_success=True):
            result=subprocess.run([binary,command,legacy,manifest],env=env,timeout=10,
                capture_output=True,text=True)
            assert (result.returncode==0)==expect_success,(command,result.returncode,result.stderr)
        def stale_legacy_processes():
            old_env={**env,"VPN_PANEL_SERVICE_CATALOG":str(legacy),
                "VPN_PANEL_INFRA_CONFIG":str(checkout/"config/infrastructure.example.json")}
            write=subprocess.run([tsx,checkout/"tests/service-catalog-legacy-fence-probe.ts"],
                cwd=checkout,env=old_env,text=True,capture_output=True,timeout=20)
            assert write.returncode==0 and write.stdout.strip()=="legacy-write-denied",write.stderr
            restart=subprocess.run([tsx,checkout/"src/server.ts"],cwd=checkout,env=old_env,
                text=True,capture_output=True,timeout=20)
            assert restart.returncode!=0 and "native catalog owner fence is active" in restart.stderr,restart.stderr
            assert legacy.read_bytes()==legacy_before

        roster_variant=0
        def roster_rows():
            return [{"id":"vusa","host":"vusa.example.invalid","port":2202+roster_variant,"username":"ops","label":"VUSA fixture "+str(roster_variant)},
                    {"id":"vpn2","host":"vpn2.example.invalid","port":22,"username":"root","label":"VPN2 fixture"}]
        def assert_roster():
            envelope=json.loads(generation.read_bytes())
            assert envelope["schemaVersion"]==3
            expected={"secureSha256":hashlib.sha256((root/"secure.json").read_bytes()).hexdigest(),"rows":roster_rows()}
            assert envelope["vpsRoster"]==expected
            assert b"fixture-roster-credential" not in generation.read_bytes()
            return envelope["vpsRoster"]
        def capture(mode="native-refresh",version=None):
            version=version or (3 if args.vps_roster else 2 if args.page_start else 1)
            selection={"schemaVersion":version,"mode":mode,"draft":None if mode=="native-refresh" else str(root/"old-draft.json")}
            if version>=2: selection["adminDisplayOutput"]=None
            source_values={
                "infrastructure":{"version":1,"vpsRegistry":[],"smartEdgePresets":{}},
                "secure":{"nodes":[],"syntheticSecret":"never-output"},
                "restrictedCatalog":observation["restrictedCatalog"],
                "overrides":{"targets":[{"id":row["id"],"sshHost":"fixture.invalid","publicIp":"203.0.113.1",
                    "capabilities":{key:row[key] for key in ["publicDnsEdge","lanEgress","lanBalancerTag"]}}
                    for row in observation["targetCapabilities"]]},
                "edgeState":{"activeEdgeId":"vpn2","syntheticSecret":"never-output"}
            }
            if args.vps_roster:
                source_values["secure"]["vps_list"]=[{**r,"password":"fixture-roster-credential","private_key":"fixture-roster-credential","passphrase":"fixture-roster-credential"} for r in roster_rows()]
            if args.page_start:
                source_values["infrastructure"]=json.loads((checkout/"config/infrastructure.example.json").read_text())
                source_values["restrictedCatalog"]={**observation["restrictedCatalog"],"lanEdgeIp":"203.0.113.8","lanDnsServer":"192.0.2.1",
                    "sources":[{"id":"fixture","repository":"fixture/repo","homepage":"https://example.test","role":"evidence-only","refreshHours":24,
                        "feeds":[{"id":"feed","repository":"fixture/repo","url":"https://example.test/feed"}]}],
                    "publicEdges":[{"id":"file-only","label":"File edge","ip":"203.0.113.9"}],
                    "lanProxies":[{"id":"proxy","label":"Fixture proxy","url":"http://proxy.example.test:8080"}]}
            for field,value in source_values.items():
                path=root/(field+".json");path.write_text(json.dumps(value));path.chmod(0o600)
                selection[field]=str(path)
            if args.vps_roster and version==3 and mode=="external-bootstrap":
                prior=subprocess.run([prior_binary,"--capture-catalog-sources"],input=json.dumps(selection),
                    capture_output=True,text=True,env=env,timeout=10)
                assert prior.returncode!=0 and not prior.stdout,"prior package unexpectedly admitted v3"
            captured=subprocess.run([binary,"--capture-catalog-sources"],input=json.dumps(selection),
                capture_output=True,text=True,env=env,timeout=10)
            assert captured.returncode==0, captured.stderr
            assert "never-output" not in captured.stdout and "never-output" not in captured.stderr
            assert "fixture-roster-credential" not in captured.stdout and "fixture-roster-credential" not in captured.stderr
            source_manifest.write_text(captured.stdout);source_manifest.chmod(0o600)

        started = False
        panel = None
        def pgcmd(name, *arguments, **kwargs):
            return subprocess.run([pg/name,*arguments], env=env, check=True, text=True,
                capture_output=True, timeout=30, **kwargs)
        def sql(query, user="fixture_owner"):
            return pgcmd("psql","-X","-A","-t","-h",socket,"-p",str(PORT),"-U",user,"-d","postgres",
                "-v","ON_ERROR_STOP=1","-c",query).stdout
        def start_panel(refresh=False, expect_failure=False, prior=False):
            config = json.dumps({"socket":str(socket),"port":PORT,
                "user":"fixture_catalog_admin","database":"postgres"})
            selected_binary=prior_binary if prior else binary
            selected_launcher=prior_launcher if prior else launcher
            command = [selected_launcher] if selected_launcher else [selected_binary, assets]
            command += ["0",ORIGIN,"--admin-users-pg-env","BEZ_TEST_CATALOG_PG"]
            if args.page_start:
                command += ["--smart-dns-delivery-manifest",root/"delivery-manifest.json"]
            command += ["--service-catalog-plan-manifest",manifest]
            if refresh:
                command += ["--service-catalog-source-manifest",source_manifest]
            if fenced:
                command += ["--catalog-legacy-owner-path",legacy]
            if args.page_start and fenced and refresh:
                command += ["--smart-dns-page-manifest",root/"page-manifest.json"]


            process = subprocess.Popen(command,
                env={**env,"BEZ_TEST_CATALOG_PG":config},cwd=root,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,text=True)
            if expect_failure:
                try: stdout,stderr=process.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    process.terminate();process.wait(timeout=5)
                    raise AssertionError("incompatible startup did not reject before listener")
                assert process.returncode!=0 and not stdout.startswith("127.0.0.1:"), (stdout,stderr)
                return None,None
            if not select.select([process.stdout],[],[],10)[0]:
                process.kill(); process.wait()
                raise RuntimeError("native listener did not become ready")
            address = process.stdout.readline().strip()
            if not address.startswith("127.0.0.1:"):
                if process.poll() is None:
                    process.kill()
                stdout, stderr=process.communicate(timeout=5)
                raise RuntimeError(f"native listener unavailable: {address} {stdout} {stderr}")
            return process,address
        def stop_panel():
            nonlocal panel
            if panel is not None:
                panel.terminate()
                try:
                    panel.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    panel.kill(); panel.wait(timeout=5)
                panel = None
        try:
            pgcmd("initdb","-D",db,"-A","trust","--no-locale","--no-sync","-U","fixture_owner")
            pgcmd("pg_ctl","-D",db,"-l",root/"postgres.log","-w","-o",
                f"-k {socket} -p {PORT} -c listen_addresses=","start")
            started = True
            assert sql("select inet_server_addr() is null and current_setting('listen_addresses') = ''").strip()=="t"
            sql("""create role fixture_catalog_admin login noinherit;
                create table accounts(id bigint primary key, role text not null, enabled boolean not null);
                create table sessions(id text primary key, account_id bigint references accounts(id), expires_at timestamptz not null);
                insert into accounts values(1,'admin',true),(2,'user',true),(3,'admin',false);
                insert into sessions values ('admin-fixture',1,now()+interval '1 hour'),
                    ('user-fixture',2,now()+interval '1 hour'),('disabled-fixture',3,now()+interval '1 hour'),
                    ('expired-fixture',1,now()-interval '1 hour');
                grant usage on schema public to fixture_catalog_admin;
                grant select(id,role,enabled) on accounts to fixture_catalog_admin;
                grant select(id,account_id,expires_at) on sessions to fixture_catalog_admin;""")
            assert sql("select not has_table_privilege('accounts','UPDATE') and not has_table_privilege('sessions','DELETE')",
                "fixture_catalog_admin").strip()=="t"
            good={"Content-Type":"application/x-www-form-urlencoded","Origin":ORIGIN,
                  "Sec-Fetch-Site":"same-origin"}
            panel,address=start_panel()
            assert_status(request(address,"GET",API+"/plan"),200)
            assert_status(request(address,"POST",API,form(rev),extra=good),404)
            stop_panel()
            if args.legacy_fence:
                lock.mkdir(mode=0o700)
                handoff("--fence-legacy-catalog",False)
                assert not marker.exists()
                lock.rmdir()
                handoff("--fence-legacy-catalog")
                assert marker.is_file()
                handoff("--rollback-catalog-fence")
                assert not marker.exists() and json.loads(manifest.read_text())["schemaVersion"]==1
                handoff("--fence-legacy-catalog")
            if args.source_start:
                capture("external-bootstrap")
                before=generation.read_bytes()
                start_panel(refresh=True,expect_failure=True)
                assert generation.read_bytes()==before
                subprocess.run([binary,"--publish-catalog-sources",manifest,source_manifest],
                    check=True,stdout=subprocess.DEVNULL,env=env,timeout=10)
                assert json.loads(generation.read_bytes())["draft"]==observation["draft"]
                if args.vps_roster:assert_roster()
            if args.legacy_fence:
                legacy.write_bytes(legacy_before+b"\n")
                handoff("--activate-catalog-fence",False)
                assert json.loads(manifest.read_text())["schemaVersion"]==1
                legacy.write_bytes(legacy_before)
                changed=json.loads(legacy_before);changed["description"]="synthetic interference"
                legacy.write_text(json.dumps(changed))
                handoff("--activate-catalog-fence",False)
                assert json.loads(manifest.read_text())["schemaVersion"]==1
                legacy.write_bytes(legacy_before)
                handoff("--activate-catalog-fence")
                assert json.loads(manifest.read_text())["draftOwner"]=="native"
                handoff("--rollback-catalog-fence")
                assert not marker.exists() and json.loads(manifest.read_text())["schemaVersion"]==1
                handoff("--fence-legacy-catalog")
                handoff("--activate-catalog-fence")
                fenced=True
                stale_legacy_processes()
            else:
                manifest.write_text(json.dumps({"schemaVersion":2,"generation":generation.name,"draftOwner":"native"}))
            if args.source_start:
                capture()
                before=generation.read_bytes()
                secure=root/"secure.json"
                secure.write_text('{"nodes":[],"syntheticSecret":"changed"}')
                start_panel(refresh=True,expect_failure=True)
                assert generation.read_bytes()==before
                capture()
            panel,address=start_panel(refresh=args.source_start)
            assert json.loads(assert_status(request(address,"GET",API+"/plan"),200)[2])["draftRevision"]==rev
            if args.legacy_fence:
                handoff("--rollback-catalog-fence")
                assert not marker.exists() and json.loads(manifest.read_text())["schemaVersion"]==1
                assert_status(request(address,"POST",API,form(rev),extra=good),500)
                stop_panel()
                handoff("--fence-legacy-catalog")
                handoff("--activate-catalog-fence")
                panel,address=start_panel(refresh=True)
            if args.page_start:
                assert_status(request(address,"GET","/admin/smart-dns",cookie=None),401)
                page_parity(address)
                page_parity(address,urlencode({"check":" HTTPS://example.test/path ","edgeMessage":"<fixture>"}))
                page_parity(address,urlencode({"check":"."}))
                assert_status(request(address,"GET","/admin/smart-dns?check=a&check=b"),400)
                (root/"restricted-status.json").write_text("{broken")
                warning=page_parity(address)
                assert "status file error" in warning
                (root/"restricted-status.json").unlink()
            old=generation.read_bytes()
            for cookie in [None,"user-fixture","disabled-fixture","expired-fixture"]:
                assert_status(request(address,"POST",API,form(rev),cookie=cookie,extra=good),401)
            for extra in [
                {**good,"Origin":"https://evil.example.test"},
                {**good,"Sec-Fetch-Site":"cross-site"},
                {**good,"Origin":"null"},
                {"Content-Type":good["Content-Type"]}
            ]:
                assert_status(request(address,"POST",API,form(rev),extra=extra),403)
            assert_status(request(address,"POST",API,form(rev),extra={**good,"Content-Type":"text/plain"}),415)
            assert_status(request(address,"POST",API,"revision="+rev,extra=good),400)
            assert generation.read_bytes()==old
            status,headers,_=assert_status(request(address,"POST",API,form(rev),extra=good),303)
            assert headers["location"]=="/admin/smart-dns#service-catalog"
            saved= generation.read_bytes()
            first=json.loads(saved)["draft"]["updatedAt"]
            assert first > rev
            if args.vps_roster:assert_roster()
            if args.legacy_fence:
                handoff("--rollback-catalog-fence",False)
                assert marker.is_file() and generation.read_bytes()==saved
                assert json.loads(manifest.read_text())["draftOwner"]=="native"
                stale_legacy_processes()

            assert json.loads(assert_status(request(address,"GET",API+"/plan"),200)[2])["draftRevision"]==first
            if args.page_start:
                page_parity(address)
                altered=json.loads(saved);altered["adminDisplay"]["smartEdge"]["state"]["activeEdgeId"]="stale-display"
                generation.write_text(json.dumps(altered))
                assert_status(request(address,"GET","/admin/smart-dns"),500)
                generation.write_bytes(saved)
                if args.vps_roster:
                    altered=json.loads(saved);altered["vpsRoster"]["rows"][0]["private_key"]="fixture-roster-credential"
                    generation.write_text(json.dumps(altered))
                    assert_status(request(address,"GET",API+"/plan"),500)
                    assert_status(request(address,"GET","/admin/smart-dns"),500)
                    generation.write_bytes(saved)

            conflict=assert_status(request(address,"POST",API,form(rev),extra=good),409)
            assert json.loads(conflict[2])["error"]==f"service catalog revision conflict: expected {rev}, current {first}"
            assert generation.read_bytes()==saved
            referer={"Content-Type":good["Content-Type"],"Referer":ORIGIN+"/admin/smart-dns",
                     "Sec-Fetch-Site":"same-origin"}
            assert_status(request(address,"POST",API,form(first,direct=False),extra=referer),303)
            second=json.loads(generation.read_bytes())["draft"]
            assert second["updatedAt"]>first
            assert second["services"][0]["routeTo"]["allowedVpsIds"]==["vpn2","vusa"]
            assert json.loads(assert_status(request(address,"GET",API+"/plan"),200)[2])["draftRevision"]==second["updatedAt"]
            if args.source_start:
                stop_panel()
                panel,address=start_panel(refresh=True)
                assert json.loads(assert_status(request(address,"GET",API+"/plan"),200)[2])["draftRevision"]==second["updatedAt"]
                assert json.loads(generation.read_bytes())["draft"]==second
            if args.vps_roster:
                assert_roster()
                # Real contention: hold the exact shared advisory directory
                # lock until a source refresh and HTTP draft save are waiting.
                roster_variant=1
                capture()
                fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    fcntl.flock(fd,fcntl.LOCK_EX)
                    proc=None
                    try:
                        proc=subprocess.Popen([binary,"--publish-catalog-sources",manifest,source_manifest],
                            stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,text=True)
                        update=pool.submit(request,address,"POST",API,form(second["updatedAt"],direct=True),extra=good)
                        time.sleep(0.1)
                        assert proc.poll() is None and not update.done(),"fixture did not establish contention"
                    finally:
                        fcntl.flock(fd,fcntl.LOCK_UN);os.close(fd)
                    try:
                        assert_status(update.result(timeout=10),303)
                        out,err=proc.communicate(timeout=10);assert proc.returncode==0,(out,err)
                    finally:
                        if proc.poll() is None:proc.terminate();proc.wait(timeout=5)
                revised=json.loads(generation.read_bytes())["draft"]
                assert revised["updatedAt"]>second["updatedAt"]
                second=revised
                assert_roster()
                assert json.loads(assert_status(request(address,"GET",API+"/plan"),200)[2])["draftRevision"]==second["updatedAt"]
                page_parity(address)
                stop_panel()
                before=generation.read_bytes()
                start_panel(refresh=True,expect_failure=True,prior=True)
                assert generation.read_bytes()==before
                # The *new* admitted source publisher performs a v2 projection
                # downgrade under the native-owner lock, retaining current draft.
                capture(version=2)
                subprocess.run([binary,"--publish-catalog-sources",manifest,source_manifest],check=True,
                    stdout=subprocess.DEVNULL,env=env,timeout=10)
                downgraded=json.loads(generation.read_bytes())
                assert downgraded["schemaVersion"]==2 and "vpsRoster" not in downgraded and downgraded["draft"]==second
                panel,address=start_panel(refresh=True,prior=True)
                assert json.loads(assert_status(request(address,"GET",API+"/plan"),200)[2])["draftRevision"]==second["updatedAt"]
                page_parity(address)
                stop_panel()
                capture()
                panel,address=start_panel(refresh=True)
                assert_roster()
                assert json.loads(generation.read_bytes())["draft"]==second
                print("v3 canonical VPS roster: source digest/secret exclusion, shared-lock refresh+POST, tamper denied, prior v3 rejected, explicit v2 downgrade and prior package boot, v3 re-upgrade preserve draft")
            old=generation.read_bytes()
            other=root/"other.json";other.write_bytes(old)
            manifest.write_text(json.dumps({"schemaVersion":2,"generation":other.name,"draftOwner":"native"}))
            assert_status(request(address,"POST",API,form(second["updatedAt"]),extra=good),500)
            assert generation.read_bytes()==old and other.read_bytes()==old
            if args.source_start:
                print("native source handoff: digest-only capture, forbidden bootstrap restart, stale input prevents listener, authenticated draft survives restart")
            if args.page_start:
                print("native admin Smart DNS page: whole Node HTML oracle, query/verdict/error, current draft, stale display rejection passed")
            if args.legacy_fence:
                print("legacy owner fence: in-flight lock denied, pre/post-activation interrupted rollback passed, old write/restart denied, divergence rollback rejected")
            print("native catalog HTTP: external owner denied write; auth, CSRF, form, 303, 409, POST→GET, manifest pin passed")
        finally:
            stop_panel()
            if started or (db/"postmaster.pid").exists():
                pgcmd("pg_ctl","-D",db,"-m","fast","-w","stop")

if __name__=="__main__":
    main()
