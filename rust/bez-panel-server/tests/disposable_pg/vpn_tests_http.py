#!/usr/bin/env python3
"""Actual installed admin telemetry reads, only synthetic disposable PostgreSQL."""
import argparse
import json
from pathlib import Path
import select
import subprocess
from catalog_owner_http import fixture_directory, request, assert_status, ORIGIN

PORT=55498
API="/api/admin/vpn-tests/runs"

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary",required=True,type=Path)
    parser.add_argument("--launcher",type=Path)
    parser.add_argument("--pg-bin",required=True,type=Path)
    parser.add_argument("--node-oracle",type=Path)
    parser.add_argument("--full",action="store_true")
    parser.add_argument("--probes",action="store_true")
    args=parser.parse_args()
    binary=args.binary.resolve(strict=True)
    pg=args.pg_bin.resolve(strict=True)
    with fixture_directory() as root:
        db=root/"db"; sock=root/"socket"; sock.mkdir(mode=0o700)
        assets=root/"assets"; assets.mkdir()
        (root/"bench-results").mkdir(mode=0o700)
        (root/"vpn-testing/results").mkdir(parents=True,mode=0o700)
        env={"PATH":"/usr/bin:/bin","HOME":str(root),"LANG":"C"}
        def pgcmd(name,*arguments):
            return subprocess.run([pg/name,*arguments],env=env,check=True,text=True,capture_output=True,timeout=30)
        def sql(query,user="fixture_owner"):
            return pgcmd("psql","-X","-A","-t","-h",sock,"-p",str(PORT),"-U",user,"-d","postgres",
                         "-v","ON_ERROR_STOP=1","-c",query).stdout
        panel=None
        try:
            pgcmd("initdb","-D",db,"-A","trust","--no-locale","--no-sync","-U","fixture_owner")
            pgcmd("pg_ctl","-D",db,"-l",root/"postgres.log","-w","-o",f"-k {sock} -p {PORT} -c listen_addresses=","start")
            sql("""create role fixture_catalog_admin login noinherit;
                create role fixture_telemetry_reader login noinherit;
                create table accounts(id bigint primary key, role text not null, enabled boolean not null);
                create table sessions(id text primary key, account_id bigint references accounts(id), expires_at timestamptz not null);
                insert into accounts values(1,'admin',true),(2,'user',true),(3,'admin',false);
                insert into sessions values ('admin-fixture',1,now()+interval '1 hour'),
                    ('user-fixture',2,now()+interval '1 hour'),('disabled-fixture',3,now()+interval '1 hour');
                grant usage on schema public to fixture_catalog_admin,fixture_telemetry_reader;
                grant select(id,role,enabled) on accounts to fixture_catalog_admin;
                grant select(id,account_id,expires_at) on sessions to fixture_catalog_admin;
                create table vpn_test_runs(run_id text primary key,profile text,target_id text,client text,access_method text,
                    wire_method text,host_role text,network_class text,engine text,status text,summary jsonb,artifact_url text,
                    started_at timestamptz,finished_at timestamptz,last_event_at timestamptz,received_at timestamptz);
                create table vpn_test_events(event_id text,run_id text,sequence integer,event_timestamp timestamptz,event_type text,
                    profile text,target_id text,client text,access_method text,wire_method text,host_role text,network_class text,
                    endpoint_id text,stage text,payload jsonb,received_at timestamptz);
                insert into vpn_test_runs values
                    ('older','quick','fixture','xray','socks-proxy','wifi','mac','lan',null,'passed','{"total":1}',null,
                     '2026-01-01 01:02:03.456+00',null,'2026-01-01 01:02:03.456+00','2026-01-01 01:02:03.456+00'),
                    ('newer','health','fixture','sing-box','http-proxy','wifi','mac','lan','sing-box','running','{}',null,
                     '2026-01-02 01:02:03.456+00',null,'2026-01-02 01:02:03.456+00','2026-01-02 01:02:03.456+00');
                insert into vpn_test_events values
                    ('e2','older',2,'2026-01-01 01:02:03.456+00','stage_finished','quick','fixture','xray','socks-proxy','wifi','mac','lan','endpoint-1','tls','{"ok":true}','2026-01-01 01:02:03.456+00'),
                    ('e1','older',1,'2026-01-01 01:02:03.456+00','run_started','quick','fixture','xray','socks-proxy','wifi','mac','lan',null,null,'{}','2026-01-01 01:02:03.456+00');
                grant select on vpn_test_runs,vpn_test_events to fixture_telemetry_reader;""")
            if args.full:
                (root/"bench-results/fixture.json").write_text('{"fixture":true}\n')
                (root/"outside.json").write_text('{"mustNotRead":true}')
                (root/"bench-results/link.json").symlink_to(root/"outside.json")
                sql("""insert into vpn_test_events values
                  ('a1','complete',1,now(),'endpoint_finished','quick','fixture','xray','socks-proxy','wifi','mac','lan','endpoint-live',null,'{"eligible":true}',now()),
                  ('a2','complete',2,now(),'stage_finished','quick','fixture','xray','socks-proxy','wifi','mac','lan','endpoint-live','telegram','{"ok":true,"latencyMs":100,"mbps":20}',now()),
                  ('a3','complete',3,now(),'stage_finished','quick','fixture','xray','socks-proxy','wifi','mac','lan','endpoint-live','telegram','{"reachable":true,"contentOk":false,"latency_ms":200,"mbps":30}',now()),
                  ('a4','failure',1,now(),'endpoint_finished','health','fixture','sing-box','http-proxy','wifi','mac','lan','endpoint-live',null,'{"eligible":false}',now()),
                  ('a5','runnerfail',1,now(),'endpoint_finished','health','fixture','sing-box','http-proxy','wifi','mac','lan','endpoint-live',null,'{"eligible":false,"error":"runner"}',now()),
                  ('a6','old',1,now()-interval '10 days','endpoint_finished','health','fixture','xray','socks-proxy','wifi','mac','lan','endpoint-live',null,'{"eligible":false}',now()),
                  ('art1','artifact',1,now(),'run_finished','quick','fixture','xray','socks-proxy','wifi','mac','lan',null,null,'{"artifactPath":"bench-results/fixture.json"}',now()),
                  ('art2','escape',1,now(),'run_finished','quick','fixture','xray','socks-proxy','wifi','mac','lan',null,null,'{"artifactPath":"outside.json"}',now()),
                  ('art3','link',1,now(),'run_finished','quick','fixture','xray','socks-proxy','wifi','mac','lan',null,null,'{"artifactPath":"bench-results/link.json"}',now()),
                  ('art4','absent',1,now(),'run_finished','quick','fixture','xray','socks-proxy','wifi','mac','lan',null,null,'{"artifactPath":"bench-results/missing.json"}',now());""")
            assert sql("select not has_table_privilege('vpn_test_runs','UPDATE') and not has_table_privilege('accounts','SELECT')",
                       "fixture_telemetry_reader").strip()=="t"
            def dsn(user):
                return json.dumps({"socket":str(sock),"port":PORT,"user":user,"database":"postgres"})
            command=[args.launcher.resolve(strict=True)] if args.launcher else [binary,assets]
            command += ["0",ORIGIN,"--admin-users-pg-env","STAGE_ADMIN_DB","--vpn-tests-read-pg-env","STAGE_TELEMETRY_DB"]
            if args.full or args.probes:command += ["--vpn-tests-artifact-root",root]
            if args.probes:command += ["--probe-results-read"]
            panel=subprocess.Popen(command,env={**env,"STAGE_ADMIN_DB":dsn("fixture_catalog_admin"),
                "STAGE_TELEMETRY_DB":dsn("fixture_telemetry_reader")},cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            assert select.select([panel.stdout],[],[],10)[0],"native listener timeout"
            address=panel.stdout.readline().strip()
            if not address.startswith("127.0.0.1:"):
                stdout,stderr=panel.communicate(timeout=5)
                raise AssertionError(f"native listener unavailable: {address} {stdout} {stderr}")
            def get(path,cookie="admin-fixture",status=200):
                result=assert_status(request(address,"GET",path,cookie=cookie),status)
                return json.loads(result[2])
            for cookie in [None,"user-fixture","disabled-fixture"]:
                get(API,cookie,401);get(API+"/older",cookie,401)
            result=get(API); assert result["total"]==2
            assert [r["run_id"] for r in result["runs"]]==["newer","older"]
            assert result["runs"][1]["started_at"]=="2026-01-01T01:02:03.456Z"
            assert result["runs"][1]["received_at"]=="2026-01-01T01:02:03.456Z"
            assert result["runs"][1]["summary"]=={"total":1}
            assert get(API+"?client=xray&endpoint=endpoint-1")["total"]==1
            assert get(API+"?limit=1&offset=1")["runs"][0]["run_id"]=="older"
            assert get(API+"?limit=1&offset=2")=={"runs":[],"total":0}
            assert get(API+"?from=2026-01-02T00:00:00Z")["total"]==1
            assert get(API+"?status=nonsense",status=400)["error"]=="invalid filters"
            assert get(API+"?limit=201",status=400)["error"]=="invalid filters"
            assert get(API+"?client=xray&client=sing-box",status=400)["error"]=="invalid filters"
            events=get(API+"/older");assert events["runId"]=="older"
            assert [row["event_id"] for row in events["events"]]==["e1","e2"]
            assert events["events"][1]["payload"]=={"ok":True}
            assert get(API+"/missing")=={"runId":"missing","events":[]}
            if args.full:
                summary_api="/api/admin/vpn-tests/endpoints/"
                for cookie in [None,"user-fixture","disabled-fixture"]:
                    get(summary_api+"endpoint-live/summary",cookie,401);get(API+"/artifact/artifact",cookie,401)
                summary=get(summary_api+"endpoint-live/summary?days=3")
                assert summary["summary"]["totalObservations"]==3 and summary["summary"]["score"]==50
                assert len(summary["matrix"])==2 and summary["matrix"][0]["client"]=="xray"
                assert get(summary_api+"unknown/summary")["summary"]["score"] is None
                get(summary_api+"endpoint-live/summary?days=31",status=400)
                result=assert_status(request(address,"GET",API+"/artifact/artifact"),200)
                assert result[1]["content-type"]=="application/json; charset=utf-8" and result[2]==b'{"fixture":true}\n'
                assert get(API+"/escape/artifact",status=403)["error"]=="artifact path is outside allowed roots"
                assert get(API+"/link/artifact",status=404)["error"]=="artifact file is unavailable"
                assert get(API+"/absent/artifact",status=404)["error"]=="artifact file is unavailable"
                assert get(API+"/missing/artifact",status=404)["error"]=="artifact not found"
            if args.probes:
                results_dir=root/"vpn-testing/results"
                for name,value in [
                    ("b-mac-1.json",{"timestamp":"2026-01-01T02:00:00+02:00","result":"b"}),
                    ("a-mac-2.json",{"timestamp":"2026-01-01T00:00:00Z","result":"a","_filename":"fake","_sortTime":3}),
                    ("c-linux-3.json",{"timestamp":"2026-01-02T00:00:00.123Z","result":"c"}),
                    ("old-mac-4.json",{"timestamp":"not-a-date","result":"old"}),
                ]:
                    (results_dir/name).write_text(json.dumps(value))
                (results_dir/"bad-mac-5.json").write_text("not JSON")
                (results_dir/"ignored.txt").write_text('{"ignored":true}')
                probe="/api/admin/probe/results"
                for cookie in [None,"user-fixture","disabled-fixture"]:
                    get(probe,cookie,401)
                result=get(probe)
                assert [row["_filename"] for row in result["results"]]==["c-linux-3.json","a-mac-2.json","b-mac-1.json","old-mac-4.json"]
                assert all("_sortTime" not in row for row in result["results"])
                if args.node_oracle:
                    repo=Path(__file__).resolve().parents[4]
                    oracle=subprocess.run([args.node_oracle,repo/"tests/admin-probe-results-oracle.mjs",results_dir],
                        check=True,text=True,capture_output=True,timeout=30)
                    expected=json.loads(oracle.stdout)
                    for query,body in expected:
                        assert get(probe+("?"+query if query else ""))==body,query
                (root/"outside.json").write_text('{"mustNotRead":true}')
                (results_dir/"x-mac-link.json").symlink_to(root/"outside.json")
                assert get(probe)["total"]==4
                (results_dir/"oversize-mac-result.json").write_text(" "*(2*1024*1024+1))
                assert get(probe)["error"]=="probe result limits exceeded"
                (results_dir/"oversize-mac-result.json").unlink()
                results_dir.rename(root/"old-results")
                assert get(probe)=={"results":[],"total":0,"error":"probe results directory is unavailable"}
                print("native probe results: auth, exact Node filter/order/limit wire, symlink rejected, byte cap and missing directory passed")
            if args.node_oracle:
                repo=Path(__file__).resolve().parents[4]
                node=subprocess.run([args.node_oracle,repo/"tests/vpn-tests-telemetry-read-oracle.mjs",
                    json.dumps({"host":str(sock),"port":PORT,"user":"fixture_telemetry_reader","database":"postgres"})],
                    check=True,text=True,capture_output=True,timeout=30)
                expected=json.loads(node.stdout)
                queries=["","client=xray&endpoint=endpoint-1","limit=1&offset=1","limit=1&offset=2",
                         "from=2026-01-02T00:00:00Z","status=nonsense","limit=201","client=xray&client=sing-box",
                         "from=2026-01-02T00:00Z","limit=0x1","limit=1.2","limit=x","endpoint=","target=a&target=b","from=bad","offset=-1","offset=9007199254740992"]
                actual=[get(API+("?"+query if query else ""),status=400 if "error" in expected["results"][i] else 200) for i,query in enumerate(queries)]
                for query,a,b in zip(queries,actual,expected["results"]):
                    assert a==b,(query,a,b)
                assert events==expected["events"]
                if args.full:
                    assert summary==expected["summary3"]
                    assert get(summary_api+"endpoint-live/summary?days=30")==expected["summary30"]
                    assert get(summary_api+"unknown/summary")==expected["unknownSummary"]
                    print("Node telemetry oracle: summary/matrix exact for 3/30 days and missing endpoint")
                print(f"Node telemetry oracle: {len(queries)} exact list/error cases and ordered events")
            if args.full:
                print("native artifact HTTP: exact payload, auth, outside root 403, symlink/missing 404")
            print("native telemetry HTTP: auth, exact wire dates, filtered lists/pagination, event sequence and read-only role passed")
        finally:
            if panel and panel.poll() is None:panel.terminate();panel.wait(timeout=5)
            if (db/"postmaster.pid").exists():pgcmd("pg_ctl","-D",db,"-m","fast","-w","stop")

if __name__=="__main__":main()
