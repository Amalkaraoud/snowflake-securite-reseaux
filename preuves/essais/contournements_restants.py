import sys, copy
sys.path.insert(0,'.')
from lab import generate_logs as G
from detection.logs import AuditLogs
from detection.rules import stage_exfiltration
base=G.generate(); SID=19250007071450; ST="@SALES_DB.PUBLIC.TMP_STG_7F3A"
def run(label, fn):
    v=copy.deepcopy(base); fn(v,[q for q in v["query_history"] if q["SESSION_ID"]==SID])
    L=AuditLogs(v["login_history"],v["sessions"],v["query_history"])
    print(f"{label:55}", [f.severity for f in stage_exfiltration(L) if f.user=="CONTRACTOR_JSMITH"] or "NON DETECTE")
def select_only(v,a):
    for q in a:
        if q["QUERY_TYPE"] in("UNLOAD","GET_FILES") or "STAGE" in q["QUERY_TEXT"]:
            q["QUERY_TEXT"]="SELECT * FROM SALES_DB.PUBLIC.ORDERS"; q["QUERY_TYPE"]="SELECT"; q["ROWS_UNLOADED"]=0
def named_ext(v,a):
    for q in a:
        q["QUERY_TEXT"]=q["QUERY_TEXT"].replace("OR REPLACE TEMPORARY STAGE","STAGE")
        if q["QUERY_TYPE"]=="GET_FILES": q["QUERY_TEXT"]="SELECT 1"; q["QUERY_TYPE"]="SELECT"
def late(v,a):
    for q in a:
        q["QUERY_TEXT"]=q["QUERY_TEXT"].replace("OR REPLACE TEMPORARY STAGE","STAGE")
        if q["QUERY_TYPE"]=="GET_FILES": q["START_TIME"]=q["START_TIME"].replace("2024-04-15","2024-04-17")
def dyn(v,a):
    for q in a:
        if q["QUERY_TYPE"] in("UNLOAD","GET_FILES"): q["QUERY_TEXT"]="EXECUTE IMMEDIATE $cmd"
run("SELECT * massif vers le client, sans stage", select_only)
run("stage nomme permanent ou externe, aucun GET", named_ext)
run("stage permanent, GET 48 h plus tard", late)
run("commande masquee par EXECUTE IMMEDIATE (hypothese journal)", dyn)
