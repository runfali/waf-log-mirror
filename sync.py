#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Incrementally pull SafeLine detect logs into local SQLite. Read-only toward WAF."""
import csv, fcntl, shlex, subprocess, sys, time
from config import DATA_DIR, SSH_HOST
from store import connect, get_state, init_db, set_state

EXPECTED_COLUMNS = 23
OVERLAP_SECONDS = 3600
BATCH_SIZE = 500

SYNC_SQL = """COPY (
SELECT b.event_id, b.created_at, COALESCE(b.host,''), COALESCE(b.src_ip,''),
 COALESCE(b.country,''), COALESCE(b.province,''), COALESCE(b.city,''), COALESCE(b.asn_org,''),
 COALESCE(b.attack_type,0), COALESCE(b.risk_level,0), COALESCE(b.action,0),
 COALESCE(b.rule_id,''), COALESCE(b.policy_name,''), COALESCE(b.url_path,''),
 COALESCE(b.ja4_fingerprint,''), COALESCE(d.method,''), COALESCE(d.status_code,0),
 COALESCE(d.query_string,''), COALESCE(left(d.payload,8192),''),
 COALESCE(left(d.req_body,16384),''), COALESCE(left(d.req_header,4096),''),
 COALESCE(d.location,''), COALESCE(d.decode_path,'')
FROM mgt_detect_log_basic b LEFT JOIN mgt_detect_log_detail d ON d.event_id=b.event_id
WHERE b.created_at >= {start} ORDER BY b.created_at, b.event_id
) TO STDOUT WITH CSV HEADER"""

UPSERT = """INSERT INTO events (
event_id,created_at,host,src_ip,country,province,city,asn_org,attack_type,risk_level,action,
rule_id,policy_name,url_path,ja4_fingerprint,method,status_code,query_string,payload,req_body,
req_header,location,decode_path) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(event_id) DO UPDATE SET created_at=excluded.created_at,host=excluded.host,
src_ip=excluded.src_ip,country=excluded.country,province=excluded.province,city=excluded.city,
asn_org=excluded.asn_org,attack_type=excluded.attack_type,risk_level=excluded.risk_level,
action=excluded.action,rule_id=excluded.rule_id,policy_name=excluded.policy_name,
url_path=excluded.url_path,ja4_fingerprint=excluded.ja4_fingerprint,method=excluded.method,
status_code=excluded.status_code,query_string=excluded.query_string,payload=excluded.payload,
req_body=excluded.req_body,req_header=excluded.req_header,location=excluded.location,
decode_path=excluded.decode_path"""

def _int(v, d=0):
    try: return int(float(v))
    except Exception: return d

def _remote(start):
    sql = SYNC_SQL.format(start=int(start))
    psql = " ".join(["docker","exec","safeline-pg","psql","-U","safeline-ce","-d","safeline-ce",
        "-q","-v","ON_ERROR_STOP=1","-c",shlex.quote("SET default_transaction_read_only=on"),
        "-c",shlex.quote("SET statement_timeout=30000"),"-c",shlex.quote(sql)])
    return psql

def pull(conn, start):
    cmd = ["ssh","-o","BatchMode=yes","-o","ConnectTimeout=10","-o","StrictHostKeyChecking=yes",SSH_HOST,_remote(start)]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, encoding="utf-8", errors="replace", bufsize=1)
    reader = csv.reader(proc.stdout)
    try: header = next(reader)
    except StopIteration:
        err = proc.stderr.read() if proc.stderr else ""
        proc.wait(timeout=5); raise RuntimeError("no CSV header: " + err.strip()[:800])
    if len(header) != EXPECTED_COLUMNS:
        err = proc.stderr.read() if proc.stderr else ""; proc.kill()
        raise RuntimeError("bad CSV columns %s: %s" % (len(header), err.strip()[:800]))
    batch=[]; rows=0; max_ts=0
    for raw in reader:
        if not raw or not raw[0]: continue
        created=_int(raw[1]); max_ts=max(max_ts,created)
        batch.append((raw[0],created,raw[2],raw[3],raw[4],raw[5],raw[6],raw[7],
            _int(raw[8]),_int(raw[9]),_int(raw[10]),raw[11],raw[12],raw[13],raw[14],raw[15],
            _int(raw[16]),raw[17],raw[18],raw[19],raw[20],raw[21],raw[22]))
        rows+=1
        if len(batch)>=BATCH_SIZE:
            conn.executemany(UPSERT,batch); conn.commit(); batch.clear()
    if batch: conn.executemany(UPSERT,batch); conn.commit()
    err = proc.stderr.read() if proc.stderr else ""; code=proc.wait()
    if code != 0: raise RuntimeError("ssh/psql failed (%s): %s" % (code, err.strip()[:1200]))
    return rows, max_ts

def main():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    lock=open(DATA_DIR/"sync.lock","w")
    try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:
        print("sync already running",flush=True); return 0
    conn=connect(); init_db(conn)
    run_id=conn.execute("INSERT INTO sync_runs(started_at,status) VALUES(?,'running')",(int(time.time()),)).lastrowid
    conn.commit(); rows=0; max_ts=0
    try:
        last=_int(get_state(conn,"last_ts","0")); start=max(0,last-OVERLAP_SECONDS) if last else 0
        rows,max_ts=pull(conn,start)
        if max_ts: set_state(conn,"last_ts",str(max_ts))
        conn.execute("UPDATE sync_runs SET finished_at=?,status='success',rows=?,max_ts=? WHERE id=?",(int(time.time()),rows,max_ts or None,run_id))
        conn.commit(); print("sync ok rows=%s max_ts=%s" % (rows,max_ts),flush=True); return 0
    except Exception as exc:
        conn.rollback(); msg=str(exc)[:1800]
        conn.execute("UPDATE sync_runs SET finished_at=?,status='error',rows=?,max_ts=?,error=? WHERE id=?",(int(time.time()),rows,max_ts or None,msg,run_id))
        conn.commit(); print("sync failed: "+msg,file=sys.stderr,flush=True); return 1
    finally:
        conn.close(); lock.close()

if __name__ == "__main__":
    sys.exit(main())
