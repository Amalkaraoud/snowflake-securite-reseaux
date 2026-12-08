import sys, copy, json
from collections import Counter
from datetime import datetime, timedelta, timezone
sys.path.insert(0,'.')
from lab import generate_logs as G, policy_sim as P
from detection.logs import AuditLogs
from detection.rules import run_all, stage_exfiltration, suspicious_clients, no_mfa_unusual_ip
from detection.timeline import build_timeline

def mk(v): v=copy.deepcopy(v); return AuditLogs(v["login_history"],v["sessions"],v["query_history"])
base=G.generate()
ATT={"203.0.113.61","198.51.100.23"}
print("== P1 rejeu des politiques sur TOUTES les connexions reussies legitimes")
L=mk(base)
for name in ["mfa_only","network_only","hardened"]:
    p=P.load_policy(name)
    for phase,cond in (("avant 18/04",lambda r:r["EVENT_TIMESTAMP"]<"2024-04-18"),("apres",lambda r:r["EVENT_TIMESTAMP"]>="2024-04-18")):
        rows=[r for r in L.logins if r["IS_SUCCESS"]=="YES" and r["CLIENT_IP"] not in ATT and cond(r)]
        rej=Counter(r["USER_NAME"] for r in rows if not P.evaluate(r,p).allowed)
        print(name,phase,f"{sum(rej.values())}/{len(rows)}",dict(rej))

print("== P2 variantes d'attaque sur SF-04")
def unload_variant(label, fn):
    v=copy.deepcopy(base)
    atk=[q for q in v["query_history"] if q["SESSION_ID"]==19250007071450]
    fn(v,atk)
    L=mk(v)
    f=[x for x in stage_exfiltration(L) if x.user=="CONTRACTOR_JSMITH"]
    print(f"{label:40}", [(x.severity) for x in f] or "NON DETECTE")
def sub(a,b):
    def f(v,atk):
        for q in atk: q["QUERY_TEXT"]=q["QUERY_TEXT"].replace(a,b)
    return f
unload_variant("reference", lambda v,a:None)
unload_variant("user stage @~", sub("@SALES_DB.PUBLIC.TMP_STG_7F3A","@~/tmp"))
unload_variant("table stage @%ORDERS", sub("@SALES_DB.PUBLIC.TMP_STG_7F3A","@%ORDERS"))
unload_variant("unload direct s3://", sub("@SALES_DB.PUBLIC.TMP_STG_7F3A","'s3://x'"))
def comment(v,a):
    for q in a: q["QUERY_TEXT"]="/* job */ "+q["QUERY_TEXT"]
unload_variant("commentaire devant la requete", comment)
def perm_split(v,a):
    for q in a:
        q["QUERY_TEXT"]=q["QUERY_TEXT"].replace("OR REPLACE TEMPORARY STAGE","STAGE")
        if q["QUERY_TYPE"]=="GET_FILES": q["SESSION_ID"]=19250007069268
unload_variant("stage permanent, GET autre session", perm_split)

print("== P3 timeline")
v=copy.deepcopy(base)
q=[x for x in v["query_history"] if x["QUERY_TYPE"]=="UNLOAD" and x["SESSION_ID"]==19250007071450][0]
d=dict(q,QUERY_ID="dup",START_TIME="2024-04-15T22:59:00.000Z"); v["query_history"].append(d)
L=mk(v); t=build_timeline(L,run_all(L)); print("table dedoublee: attendu",8990039+q["ROWS_UNLOADED"],"obtenu",sum(t.tables.values()))
v=copy.deepcopy(base)
a=dict(q,QUERY_ID="np",QUERY_TEXT="ALTER ACCOUNT UNSET NETWORK_POLICY",QUERY_TYPE="ALTER_ACCOUNT",ROWS_UNLOADED=0,START_TIME="2024-04-15T22:48:00.000Z"); v["query_history"].append(a)
L=mk(v); t=build_timeline(L,run_all(L)); print("attaquant retire la network policy -> containment =",t.contained, [e.phase for e in t.events if "UNSET" in e.text])
v=copy.deepcopy(base)
v["login_history"]=[r for r in v["login_history"] if r["CLIENT_IP"] not in ATT]
ids={r["EVENT_ID"] for r in v["login_history"]}
v["sessions"]=[s for s in v["sessions"] if s["LOGIN_EVENT_ID"] in ids]
sids={s["SESSION_ID"] for s in v["sessions"]}
v["query_history"]=[x for x in v["query_history"] if x["SESSION_ID"] in sids]
L=mk(v)
try:
    t=build_timeline(L,run_all(L)); print("journaux sains:",len(t.events)); print(t.first)
except Exception as e: print("journaux sains -> exception",type(e).__name__,e)
from detection.cli import format_timeline
try: format_timeline(build_timeline(L,run_all(L)))
except Exception as e: print("CLI journaux sains ->",type(e).__name__)

print("== P4 DBeaver Ultimate benin sous Windows 11 / renommage client / IP corporate")
v=copy.deepcopy(base)
s=[s for s in v["sessions"] if s["USER_NAME"]=="ANALYST_RCHEN"][-1]
s["CLIENT_ENVIRONMENT"]=json.dumps({"APPLICATION":"DBeaver_DBeaverUltimate","OS":"Windows 11"})
print("faux positif SF-01:",[(f.severity,f.user) for f in suspicious_clients(mk(v)) if f.user=="ANALYST_RCHEN"])
v=copy.deepcopy(base)
for s in v["sessions"]:
    if s["USER_NAME"]=="CONTRACTOR_JSMITH": 
        e=json.loads(s["CLIENT_ENVIRONMENT"]); 
        if e["APPLICATION"]!="Snowsight": e["APPLICATION"]="Snowsight"; s["CLIENT_ENVIRONMENT"]=json.dumps(e)
L=mk(v); print("client renomme:",Counter((f.rule,f.severity) for f in run_all(L) if f.user=="CONTRACTOR_JSMITH"))
v=copy.deepcopy(base)
for r in v["login_history"]:
    if r["CLIENT_IP"] in ATT: r["CLIENT_IP"]="192.0.2.80"
for s in v["sessions"]:
    e=json.loads(s["CLIENT_ENVIRONMENT"])
    if e["APPLICATION"] in ("rapeflake","DBeaver_DBeaverUltimate"): e["APPLICATION"]="Snowsight"; s["CLIENT_ENVIRONMENT"]=json.dumps(e)
L=mk(v); fs=run_all(L); print("depuis IP de confiance + client banal:",[(f.rule,f.severity) for f in fs if f.severity in("HIGH","CRITICAL","MEDIUM")])
print("== P5 attaque pendant la fenetre de reference de 7 jours")
v=copy.deepcopy(base)
for r in v["login_history"]:
    if r["CLIENT_IP"] in ATT and r["EVENT_TIMESTAMP"]<"2024-04-18": r["EVENT_TIMESTAMP"]=r["EVENT_TIMESTAMP"].replace("2024-04-14","2024-04-06").replace("2024-04-15","2024-04-07")
print("SF-02:",len(no_mfa_unusual_ip(mk(v))))
