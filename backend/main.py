import os, time, secrets, threading, io, csv, hashlib, json, re
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request, UploadFile, File, Depends
from fastapi.responses import FileResponse, Response, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from . import core
from .fixtures import FIXTURES
from verify_evidence import verify

SESSIONS={}
HOSTED = os.getenv("NOVALSIS_HOSTED") == "1"
USER_ROLES={"investigator":("novalsis-demo","Investigator"),"reviewer":("novalsis-review","Reviewer")}
if HOSTED:
    USER_ROLES = {name: (os.environ["NOVALSIS_"+name.upper()+"_PASSWORD"], role)
                  for name, (_,role) in USER_ROLES.items()}
    passwords = {record[0] for record in USER_ROLES.values()}
    if len(passwords)!=2 or any(len(p)<16 for p in passwords):
        raise RuntimeError("Set distinct hosted passwords of at least 16 characters")
def identity(request:Request):
    s=SESSIONS.get(request.cookies.get("novalsis_session",""))
    if not s or s["expires"]<time.time():raise HTTPException(401,"Sign in to the local training workspace")
    return s
def investigator(user=Depends(identity)):
    if user["role"]!="Investigator":raise HTTPException(403,"Investigator role required")
    return user
def scheduler(stop):
    while not stop.wait(8):
        for d in core.domains():
            if d["monitor"] and d["next_at"]<=time.time():
                try:core.investigate(d["domain"],actor="scheduler")
                except Exception as e:core.audit("Monitor failed",str(e));core.write("UPDATE domains SET next_at=? WHERE domain=?",(time.time()+60,d["domain"]))
@asynccontextmanager
async def lifespan(app):
    core.init();stop=threading.Event();threading.Thread(target=scheduler,args=(stop,),daemon=True).start()
    yield
    stop.set()
app=FastAPI(title="NOVALSIS local training MVP",lifespan=lifespan)
WEB=Path(__file__).resolve().parents[1]/"web"
app.mount("/assets",StaticFiles(directory=WEB),name="assets")
@app.middleware("http")
async def security(request,call_next):
    if request.method not in ("GET","HEAD","OPTIONS"):
        origin=request.headers.get("origin")
        if origin and origin.split("://",1)[-1]!=request.headers.get("host"):return JSONResponse({"detail":"Cross-origin request rejected"},status_code=403)
    response=await call_next(request)
    response.headers["X-Content-Type-Options"]="nosniff"
    response.headers["Referrer-Policy"]="no-referrer"
    response.headers["X-Frame-Options"]="DENY"
    response.headers["Cache-Control"]="no-store"
    return response
@app.get("/")
def home():return FileResponse(WEB/"index.html")
@app.get("/api/health")
def health():return {"status":"ok","mode":"local synthetic workspace"}
class Login(BaseModel):
    username:str=Field(max_length=64);password:str=Field(max_length=512)
@app.post("/api/login")
def login(body:Login):
    record=USER_ROLES.get(body.username)
    if not record or not secrets.compare_digest(record[0].encode(),body.password.encode()):raise HTTPException(401,"Incorrect demo credentials")
    token=secrets.token_urlsafe(32);user={"name":body.username,"role":record[1],"expires":time.time()+8*3600};SESSIONS[token]=user
    res=JSONResponse({"name":user["name"],"role":user["role"]});res.set_cookie("novalsis_session",token,httponly=True,secure=HOSTED,samesite="strict",max_age=8*3600)
    core.audit("Signed in",user["role"],user["name"]);return res
@app.post("/api/logout")
def logout(request:Request):
    SESSIONS.pop(request.cookies.get("novalsis_session",""),None);res=JSONResponse({"ok":True});res.delete_cookie("novalsis_session");return res
@app.get("/api/workspace")
def workspace(user=Depends(identity)):
    cs=core.complaints();ss=core.scans()
    sealed={r["id"] for r in core.get_rows("SELECT id FROM seals")}
    for scan in ss:scan["sealed"]=scan["id"] in sealed
    return {"user":user,"complaints":cs,"scans":ss,"domains":core.domains(),"links":core.links(),"alerts":core.alerts(),"audit":core.get_rows("SELECT * FROM audit ORDER BY rowid DESC LIMIT 100"),"weights":core.config(),"key_fingerprint":hashlib.sha256(core.public_key()).hexdigest()}
@app.post("/api/import")
def import_complaints(file:UploadFile=File(...),user=Depends(investigator)):
    try:r=core.parse_import(file.filename or "",file.file.read(5_000_001))
    except (ValueError,UnicodeError) as e:raise HTTPException(400,str(e)[:160])
    except Exception:raise HTTPException(400,"Malformed complaint file")
    core.audit("Imported",str(r),user["name"]);return r
class PublicPage(BaseModel):
    domain: str

@app.post("/api/public-page")
def public_page(body: PublicPage, user=Depends(investigator)):
    from .public_page import read_page
    try:
        result = read_page(body.domain)
    except ValueError:
        raise HTTPException(400, "Page is outside the public allowlist")
    except OSError as exc:
        raise HTTPException(502, "HTTPS check failed: " + type(exc).__name__)
    result["observed"] = core.now()
    core.audit("Public HTTPS page", core.dump(result), user["name"])
    return result

class ScanRequest(BaseModel):
    budget:int=Field(default=7,ge=1,le=7)
    domain:str;model:str=Field(default="",max_length=80)
@app.post("/api/investigate")
def investigate(body:ScanRequest,user=Depends(investigator)):
    try:return core.investigate(body.domain,body.model,user["name"],body.budget)
    except ValueError as e:raise HTTPException(400,str(e))
class DomainRequest(BaseModel):
    domain:str
@app.post("/api/rotate")
def rotate(body:DomainRequest,user=Depends(investigator)):
    if body.domain not in FIXTURES or len(set(FIXTURES[body.domain]["payment"]))<2:raise HTTPException(400,"This fixture has no changing identity")
    core.write("UPDATE domains SET version=1-version WHERE domain=?",(body.domain,));core.audit("Changed synthetic fixture",body.domain,user["name"]);return {"ok":True}
class MonitorRequest(BaseModel):
    domain:str;enabled:bool;interval:int=Field(default=60,ge=15,le=3600)
@app.post("/api/monitor")
def monitor(body:MonitorRequest,user=Depends(investigator)):
    if body.domain not in FIXTURES:raise HTTPException(400,"Unknown fixture")
    core.write("UPDATE domains SET monitor=?,interval=?,next_at=? WHERE domain=?",(int(body.enabled),body.interval,time.time()+body.interval,body.domain))
    core.audit("Monitoring updated",body.domain,user["name"]);return {"ok":True}
class ReviewRequest(BaseModel):
    domain:str;status:str
@app.post("/api/review")
def review(body:ReviewRequest,user=Depends(identity)):
    if user["role"]!="Reviewer":raise HTTPException(403,"Reviewer role required")
    if body.domain not in FIXTURES or body.status not in ["Pending review","Reviewed lead","Dismissed","Draft requested"]:raise HTTPException(400,"Invalid review")
    core.write("UPDATE domains SET review=? WHERE domain=?",(body.status,body.domain));core.audit("Review decision",body.domain+" "+body.status,user["name"]);return {"ok":True}
@app.post("/api/alerts/{id}/ack")
def ack(id:int,user=Depends(identity)):
    with core.connect() as c:
        if not c.execute("UPDATE alerts SET ack=1 WHERE id=? AND ack=0",(id,)).rowcount:
            raise HTTPException(409,"Alert is missing or already reviewed")
        c.execute("INSERT INTO audit VALUES(?,?,?)",(core.now(),user["name"],f"Reviewed alert {id}"))
    return {"ok":True}

class LinkReview(BaseModel):
    a:str=Field(max_length=128)
    b:str=Field(max_length=128)
    status:str=Field(pattern="^(Confirmed|Rejected)$")

@app.post("/api/links/review")
def review_link(body:LinkReview,user=Depends(investigator)):
    a,b=sorted((body.a,body.b))
    if not any({l["a"],l["b"]}=={a,b} for l in core.links()):
        raise HTTPException(404,"Candidate link not found")
    with core.connect() as c:
        stamp=core.now()
        c.execute("INSERT OR REPLACE INTO decisions VALUES(?,?,?,?,?)",(a,b,body.status,user["name"],stamp))
        c.execute("INSERT INTO audit VALUES(?,?,?)",(stamp,user["name"],"Link "+body.status+" "+core.dump([a,b])))
    return {"ok":True}

@app.post("/api/weights")
def weights(body:dict,user=Depends(investigator)):
    if set(body)!=set(core.config()) or any(type(v)!=int or not 0<=v<=100 for v in body.values()):raise HTTPException(400,"Each weight must be an integer from 0 to 100")
    core.write("UPDATE config SET value=? WHERE key='weights'",(core.dump(body),));core.audit("Risk weights changed",str(body),user["name"]);return {"ok":True}
@app.get("/api/capture/{id}/{name}")
def capture(id:str,name:str,user=Depends(identity)):
    if not re.fullmatch(r"[a-f0-9]{12}",id) or name not in ("screenshot.png","fixture-preview.png","payment-qr.png","observation.json"):raise HTTPException(404)
    f=core.ROOT/"captures"/id/name
    if not f.is_file():raise HTTPException(404)
    return FileResponse(f)
@app.get("/api/bundle/{id}")
def bundle(id:str,user=Depends(identity)):
    try:b=core.evidence_bundle(id)
    except ValueError as e:
        core.audit("Export refused",id[:12],user["name"])
        raise HTTPException(409,str(e))
    core.audit("Exported evidence",id,user["name"])
    return Response(b,media_type="application/zip",headers={"Content-Disposition":f'attachment; filename="evidence-{id}.zip"'})
@app.get("/api/public-key")
def pub(user=Depends(identity)):
    return Response(core.public_key(),media_type="application/x-pem-file",headers={"Content-Disposition":'attachment; filename="trusted-public-key.pem"'})
@app.post("/api/verify")
def verify_bundle(bundle:UploadFile=File(...),key:UploadFile=File(...),user=Depends(identity)):
    b=bundle.file.read(15_000_001);k=key.file.read(10001)
    if len(b)>15_000_000 or len(k)>10000:raise HTTPException(400,"Upload too large")
    ok,errors=verify(b,k)
    if k!=core.public_key():
        ok=False
        errors.append("Key differs from this workspace. For another installation use the offline verifier with its original trusted key.")
    core.audit("Evidence verification",("PASS " if ok else "FAIL ")+hashlib.sha256(b).hexdigest(),user["name"])
    return {"ok":ok,"errors":errors,"key_fingerprint":hashlib.sha256(k).hexdigest()}
def safe_cell(v):
    return "'"+str(v) if str(v).lstrip(" ").startswith(("=","+","-","@","\t","\r")) else v
@app.get("/api/export/{fmt}")
def export(fmt:str,user=Depends(identity)):
    rows=[["Complaint ID","Date","Location","Language","Crime Additional Information","Suspect Details","Extracted entities"]]
    rows += [[c["id"],c["date"],c["location"],c["language"],c["text"],c["suspect"],"; ".join(e["type"]+":"+e["value"] for e in c["entities"])] for c in core.complaints()]
    rows=[[safe_cell(v) for v in r] for r in rows]
    if fmt=="csv":
        s=io.StringIO();csv.writer(s).writerows(rows);data=s.getvalue().encode("utf-8-sig");media="text/csv"
    elif fmt=="xlsx":
        from openpyxl import Workbook
        wb=Workbook();ws=wb.active;ws.title="Complaints"
        for r in rows:ws.append(r)
        ws=wb.create_sheet("Observations");ws.append(["Domain","Time","Status","Risk","Payment risk","Payments","Category","Capture ID","Mode"])
        for s in core.scans():ws.append([safe_cell(v) for v in [s["domain"],s["created"],s["status"],s["risk"],s["payment_risk"],", ".join(p["value"] for p in s["payments"]),s["category"],s["id"],s["mode"]]])
        ws=wb.create_sheet("Candidate links");ws.append(["A","B","Score","Grade","Review","Explanation"])
        for l in core.links():ws.append([safe_cell(v) for v in [l["a"],l["b"],l["score"],l["grade"],(l["decision"] or {}).get("status","Pending"),json.dumps(l["evidence"],ensure_ascii=False)]])
        b=io.BytesIO();wb.save(b);data=b.getvalue();media="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    else:raise HTTPException(400,"Choose CSV or XLSX")
    return Response(data,media_type=media,headers={"Content-Disposition":f'attachment; filename="novalsis-report.{fmt}"'})
@app.get("/api/notice/{domain}")
def notice(domain:str,user=Depends(identity)):
    if domain not in FIXTURES:raise HTTPException(404)
    obs=core.scans(domain)
    if not obs:raise HTTPException(400,"Capture the fixture first")
    s=obs[0];text=f"""NOVALSIS — TRAINING DRAFT / NOT FOR ISSUANCE
Section 79(3)(b) review worksheet — not a legal notice
Domain: {domain}
Observation: {s['id']} ({s['created']})
Source: synthetic training fixture only
Suggested category: {s['category']}
Website risk indicator: {s['risk']}/100 (heuristic, not proof)
Observed payment identifiers: {', '.join(p['value'] for p in s['payments']) or 'None observed'}
Evidence and reasons: {core.dump(s['risk_reasons'])}

[Authorised officer / competent authority to review applicable law, jurisdiction and evidence]
[Record reasons and relevant legal basis before any real action]
No takedown, notice dispatch or enforcement has occurred. Do not send this training worksheet.
"""
    return Response(text,media_type="text/plain",headers={"Content-Disposition":'attachment; filename="training-notice-draft.txt"'})
