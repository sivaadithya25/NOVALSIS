import csv, io, json, re, sqlite3, os, time, uuid, hashlib, threading, shutil, zipfile
from datetime import datetime, timezone
from pathlib import Path
from contextlib import closing, contextmanager
from urllib.parse import urlsplit, parse_qs
from urllib.request import Request, build_opener, ProxyHandler
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from .fixtures import SAMPLES,FIXTURES,SHARED,page,decode_qr

ROOT=Path(os.getenv("NOVALSIS_DATA",str(Path(__file__).resolve().parents[1]/"data")))
ROOT.mkdir(parents=True,exist_ok=True); (ROOT/"captures").mkdir(exist_ok=True)
DB=ROOT/"novalsis.sqlite3"
LOCK=threading.RLock()
def now():return datetime.now(timezone.utc).isoformat(timespec="seconds")
def dump(obj):return json.dumps(obj,ensure_ascii=False,sort_keys=True)
@contextmanager
def connect():
    with closing(sqlite3.connect(DB, timeout=30)) as c:
        c.row_factory = sqlite3.Row
        with c:
            yield c
def get_rows(sql,args=()):
    with connect() as c:return [dict(x) for x in c.execute(sql,args)]
def write(sql,args=()):
    with connect() as c:c.execute(sql,args)
def audit(action,detail,actor="system"):
    write("INSERT INTO audit VALUES(?,?,?)",(now(),actor,action+": "+detail))
def extract(text,suspect=""):
    # Retain source span, type and context. Regex works across surrounding languages.
    patterns=[("URL",r"https?://[^\s<>\u3000]+"),("UPI",r"(?<![\w.])[\w.\-]+@(?:demo|upi|okaxis|okhdfcbank|okicici|oksbi|ybl|paytm|ibl|axl)(?![\w.])"),("Email",r"[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}"),("Phone",r"(?<!\d)(?:\+91[ -]?)?\d{10}(?!\d)"),("Social",r"(?<![\w@])@[A-Za-z0-9_]{3,32}"),("Bank account",r"(?i)(?:account|a/c|acct)\s*(?:no\.?|number)?\s*[:=-]?\s*(\d{9,18})")]
    out=[];seen=set();occupied=[]
    for field,s in [("Crime Additional Information",text),("Suspect Details",suspect)]:
        for kind,pat in patterns:
            for m in re.finditer(pat,s,re.I):
                if any(f==field and m.start()<e and m.end()>b for f,b,e in occupied):continue
                value=(m.group(1) if m.lastindex else m.group()).rstrip(".,;!?)").lower()
                if not value:continue
                occupied.append((field,m.start(),m.end()))
                if (kind,value,field) in seen:continue
                seen.add((kind,value,field))
                ctx=s[max(0,m.start()-28):min(len(s),m.end()+28)]
                role="shared / ambiguous" if value in SHARED or re.search(r"helpline|gateway|victim.?s own",ctx,re.I) and kind=="Phone" else ("suspect-reported" if field=="Suspect Details" else "reported")
                out.append(dict(type=kind,value=value,field=field,span=[m.start(),m.end()],excerpt=ctx,role=role,provenance="Reported"))
    return out
def init():
    with connect() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS complaints(id TEXT PRIMARY KEY,date TEXT,location TEXT,language TEXT,text TEXT,suspect TEXT,entities TEXT);
        CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY,domain TEXT,created TEXT,data TEXT);
        CREATE TABLE IF NOT EXISTS domains(domain TEXT PRIMARY KEY,version INTEGER DEFAULT 0,monitor INTEGER DEFAULT 0,interval INTEGER DEFAULT 60,next_at REAL DEFAULT 0,review TEXT DEFAULT 'Pending review');
        CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT,created TEXT,domain TEXT,message TEXT,ack INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS audit(created TEXT,actor TEXT,event TEXT);
        CREATE TABLE IF NOT EXISTS config(key TEXT PRIMARY KEY,value TEXT);
        """)
        for d in FIXTURES:c.execute("INSERT OR IGNORE INTO domains(domain) VALUES(?)",(d,))
        if not c.execute("SELECT 1 FROM config WHERE key='seeded'").fetchone():
            for row in SAMPLES:insert_complaint(row,c)
            c.execute("INSERT INTO config VALUES('seeded','true')")
        c.execute("INSERT OR IGNORE INTO config VALUES('weights',?)",(dump({"blocked":30,"lookalike":20,"young":20,"payment":20,"repeat":10,"rotation":25}),))
    with LOCK:
        p=ROOT/"signing-key.pem"
        if not p.exists():
            p.write_bytes(Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
            try:p.chmod(0o600)
            except OSError:pass
def insert_complaint(row,c):
    ent=extract(row["text"],row.get("suspect",""))
    c.execute("INSERT OR IGNORE INTO complaints VALUES(?,?,?,?,?,?,?)",(row["id"],row.get("date",now()[:10]),row.get("location","Unknown"),row.get("language","Unspecified"),row["text"],row.get("suspect",""),dump(ent)))
    return c.execute("SELECT changes()").fetchone()[0]
def complaints():
    a=get_rows("SELECT * FROM complaints ORDER BY date,id")
    for r in a:r["entities"]=json.loads(r["entities"])
    return a
def scans(domain=None):
    a=get_rows("SELECT data FROM scans "+("WHERE domain=? " if domain else "")+"ORDER BY created DESC,rowid DESC",(domain,) if domain else ())
    return [json.loads(r["data"]) for r in a]
def domains():return get_rows("SELECT * FROM domains ORDER BY domain")
def config():return json.loads(get_rows("SELECT value FROM config WHERE key='weights'")[0]["value"])
def parse_import(filename,data):
    if len(data)>5_000_000:raise ValueError("File exceeds 5 MB demo limit")
    if filename.lower().endswith(".xlsx"):
        from openpyxl import load_workbook
        wb=load_workbook(io.BytesIO(data),read_only=True,data_only=True)
        it=wb.active.values;headers=next(it,None)
        if not headers:raise ValueError("Empty workbook")
        rows=(dict(zip(headers,r)) for r in it)
    elif filename.lower().endswith(".csv"):rows=csv.DictReader(io.StringIO(data.decode("utf-8-sig")))
    else:raise ValueError("Choose CSV or XLSX")
    aliases={"id":["id","complaint id","acknowledgement number","acknowledgment number","ack no"],"text":["text","complaint","crime additional information","additional information","description"],"suspect":["suspect","suspect details","suspect information"],"date":["date","complaint date"],"location":["location","district"],"language":["language"]}
    count=0;skipped=0
    with connect() as c:
        for i,row in enumerate(rows):
            if i>=2000:raise ValueError("Maximum 2,000 rows per demo import")
            norm={str(k).strip().lower():str(v or "").strip() for k,v in row.items() if k is not None}
            r={key:next((norm[a] for a in keys if norm.get(a)),"") for key,keys in aliases.items()}
            if not r["text"] and not r["suspect"]:skipped+=1;continue
            if not r["id"]:r["id"]="IM-"+hashlib.sha256((r["text"]+r["suspect"]).encode()).hexdigest()[:10]
            r["text"]=r["text"][:20000];r["suspect"]=r["suspect"][:10000]
            r["date"]=r["date"] or now()[:10];r["location"]=r["location"] or "Unknown";r["language"]=r["language"] or "Unspecified"
            inserted=insert_complaint(r,c);count+=inserted;skipped+=1-inserted
    if count==0 and skipped==0:raise ValueError("No complaint rows found")
    return {"imported":count,"skipped":skipped}
def links():
    cs=complaints(); ss=scans(); observed={}
    for s in ss:
        for p in s["payments"]:
            if p.get("value"):observed.setdefault(s["domain"],{}).setdefault(p["value"],s["id"])
    idx={}
    for c in cs:
        vals={}
        for e in c["entities"]:
            v=e["value"];k=e["type"]
            if k=="URL":v=urlsplit(v).hostname or v;k="Domain"
            vals[(k,v)]=e
        # Observed website UPI is NOT a direct complaint assertion. Separate kind.
        for (k,v),e in list(vals.items()):
            if k=="Domain":
                for p,capture_id in observed.get(v,{}).items():
                    if ("UPI",p) not in vals:vals.setdefault(("Observed payment",p),{"role":"inferred via site","field":"Capture "+capture_id,"excerpt":v+" → "+p})
        idx[c["id"]]=vals
    out=[]
    for i,a in enumerate(cs):
        for b in cs[i+1:]:
            shared=idx[a["id"]].keys() & idx[b["id"]].keys()
            evidence=[];score=0
            for k,v in sorted(shared):
                ea=idx[a["id"]][(k,v)];eb=idx[b["id"]][(k,v)]
                common=v in SHARED or "ambiguous" in ea["role"] or "ambiguous" in eb["role"]
                w=0 if common else {"UPI":65,"Domain":35,"Phone":25,"Email":30,"Observed payment":15,"Bank account":65,"Social":10}.get(k,0)
                score+=w;evidence.append({"type":k,"value":v,"weight":w,"why":"Shared/public or ambiguous identifier; no link weight" if common else ("Historical site observation; not a direct identity match" if k=="Observed payment" else "Exact shared identifier; corroboration required"),"sources":[{"complaint":a["id"],"field":ea["field"],"excerpt":ea.get("excerpt",v)},{"complaint":b["id"],"field":eb["field"],"excerpt":eb.get("excerpt",v)}]})
            if evidence:out.append({"a":a["id"],"b":b["id"],"score":min(score,100),"grade":"Strong lead" if score>=65 else "Review lead" if score>=30 else "Weak / excluded","evidence":evidence})
    return sorted(out,key=lambda x:-x["score"])
def prioritize(actions, status, model):
    # A single local decision after inspection. Never accept model-supplied tool arguments.
    if model not in ("llama3.2:latest","qwen2.5:1.5b"):
        return None, "Unsupported model"
    schema={"type":"object","properties":{"action":{"type":"string","enum":actions}},
            "required":["action"],"additionalProperties":False}
    body={"model":model,"stream":False,"format":schema,
          "options":{"temperature":0,"num_predict":32,"num_ctx":1024,"num_gpu":0},
          "prompt":f"HTTP {status}. Prioritize one next check to preserve payment evidence before correlation. Choose an action from {actions}. Return JSON with key action."}
    try:
        req=Request("http://127.0.0.1:11434/api/generate",data=dump(body).encode(),headers={"Content-Type":"application/json"})
        with build_opener(ProxyHandler({})).open(req,timeout=90) as response:
            action=json.loads(json.load(response)["response"])["action"]
        if action in actions:
            return action, ""
        return None, "Unapproved action"
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return None, type(exc).__name__

def plan_next(available):
    action=available[0]
    return action,{"inspect":"Inspect approved fixture first","follow_redirect":"Fixture declares a redirect; inspect destination context","decode_qr":"Visible QR image detected; extract from pixels","extract_payment":"Payment text appears on the page","inspect_history":"Page unavailable; retain previous observations","domain_intel":"Compare with bundled domain intelligence","correlate":"Compare source identifiers with complaint records"}.get(action,"Approved next check"),"Rules fallback"
def render_capture(markup,folder):
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            executable=os.getenv("NOVALSIS_CHROMIUM")
            if not executable and not Path(p.chromium.executable_path).exists():executable=shutil.which("chromium") or shutil.which("google-chrome")
            opts={"headless":True}
            if os.name=="nt" and not executable and not Path(p.chromium.executable_path).exists():
                opts["channel"]="chrome"
            if executable:opts["executable_path"]=executable
            if os.name!="nt":opts["args"]=["--no-sandbox"]
            browser=p.chromium.launch(**opts)
            try:
                ctx=browser.new_context(viewport={"width":900,"height":650},java_script_enabled=False,service_workers="block")
                ctx.route("**/*",lambda route:route.abort())
                pg=ctx.new_page();pg.set_content(markup,wait_until="load",timeout=10000);pg.screenshot(path=str(folder/"screenshot.png"),full_page=True,timeout=10000)
                return True,None
            finally:browser.close()
    except Exception as e:return False,str(e)[:250]
def investigate(domain,model="",actor="system"):
    if domain not in FIXTURES:raise ValueError("Only bundled .test training domains are permitted")
    with LOCK:
        f=FIXTURES[domain];d=get_rows("SELECT * FROM domains WHERE domain=?",(domain,))[0];version=d["version"]
        ident=uuid.uuid4().hex[:12];folder=ROOT/"captures"/ident;folder.mkdir()
        markup,qr,_=page(domain,version);(folder/"page.html").write_text(markup,encoding="utf-8")
        if qr:(folder/"payment-qr.png").write_bytes(qr)
        captured,error=render_capture(markup,folder)
        if not captured:
            from PIL import Image, ImageDraw, ImageFont
            img=Image.new("RGB",(900,650),"#edf1f6");draw=ImageDraw.Draw(img)
            draw.rectangle((0,0,900,100),fill="#18304b");draw.text((30,30),f["name"],fill="white",font=ImageFont.load_default(size=32));draw.text((30,72),"GENERATED FIXTURE PREVIEW — NOT A BROWSER SCREENSHOT",fill="#d6ecec",font=ImageFont.load_default(size=15))
            draw.rounded_rectangle((130,140,770,590),radius=16,fill="white");draw.text((160,168),"Fictional training page",fill="#18304b",font=ImageFont.load_default(size=26));draw.text((160,212),"Simulation only • No payment enabled",fill="#5a6878",font=ImageFont.load_default(size=18))
            if qr:img.paste(Image.open(io.BytesIO(qr)).resize((240,240)),(330,270))
            else:draw.text((160,290),"Payment: "+(f["payment"][min(version,1)] or "None observed"),fill="#18304b",font=ImageFont.load_default(size=22))
            img.save(folder/"fixture-preview.png")
        previous=scans(domain);actions=[];payments=[];done=set();available=["inspect"]
        while available and len(actions)<7:
            selected, failure = None, ""
            if model and len(actions)==1:
                selected, failure = prioritize(available, f["status"], model)
                if selected:
                    available.remove(selected)
                    available.insert(0, selected)
            action,why,mode=plan_next(available)
            if selected:
                mode="Local Ollama"
            elif failure:
                why += f" (Ollama fallback: {failure})"
            elif model:
                mode="Required check"
            done.add(action);available.remove(action);result=""
            if action=="inspect":
                result=f"Fixture HTTP status {f['status']}; "+("browser screenshot captured" if captured else "HTML retained; screenshot unavailable")
                if f["status"]!=200:available+=["inspect_history"]
                else:
                    if f["redirect"]:available+=["follow_redirect"]
                    if qr:available+=["decode_qr"]
                    elif f["payment"][min(version,1)]:available+=["extract_payment"]
                available+=["domain_intel","correlate"]
            elif action=="follow_redirect":result="Fixture redirect: / → /registration (simulated routing)"
            elif action=="decode_qr":
                payload,method=decode_qr(qr)
                if payload and payload.startswith("upi://pay?"):
                    value=parse_qs(urlsplit(payload).query).get("pa",[""])[0]
                    payments.append({"value":value,"method":"UPI QR","source":"payment-qr.png","decoder":method,"provenance":"Observed in fixture"})
                    result="Decoded "+value+" from QR pixels"
                else:result=method
            elif action=="extract_payment":
                found=re.search(r"Payment identifier: <b>([^<]+)</b>",markup)
                if found:payments.append({"value":found.group(1),"method":"UPI text","source":"page.html","decoder":"HTML text","provenance":"Observed in fixture"})
                result="Read payment text from captured HTML; record other displayed methods without treating them as account identities"
            elif action=="inspect_history":result=f"{len(previous)} earlier captured observation(s); current payment unknown"
            elif action=="domain_intel":result="Loaded local synthetic DNS, hosting, TLS and status reference"
            elif action=="correlate":result=f"{sum(any(domain in e['value'] for e in c['entities'] if e['type']=='URL') for c in complaints())} complaint(s) mention this domain"
            actions.append({"action":action,"reason":why,"mode":mode,"result":result})
        old={p["value"] for p in previous[0]["payments"]} if previous else set();new={p["value"] for p in payments}
        changed=bool(previous and old and new and old!=new)
        weights=config();reasons=[]
        def score_item(cond,k,label):
            if cond:reasons.append({"reason":label,"points":weights[k]})
        repeat=sum(any(urlsplit(e["value"]).hostname==domain for e in c["entities"] if e["type"]=="URL") for c in complaints())
        score_item(f["blocked"],"blocked","Listed in synthetic blocked-domain register")
        score_item(f["lookalike"],"lookalike","Synthetic look-alike flag")
        score_item(f["days"]<30,"young","Synthetic domain age under 30 days")
        score_item(bool(payments),"payment","Visible payment identifier")
        score_item(repeat>=2,"repeat","Multiple complaint mentions")
        score_item(changed,"rotation","Payment identifier changed")
        risk=min(100,sum(x["points"] for x in reasons))
        pay_reasons=[]
        if payments:pay_reasons.append({"reason":"Visible payment identity on training page","points":weights["payment"]})
        if changed:pay_reasons.append({"reason":"Payment identity differs from previous capture","points":weights["rotation"]})
        if payments and repeat>=2:pay_reasons.append({"reason":"Multiple complaint mentions of website","points":weights["repeat"]})
        result={"id":ident,"domain":domain,"created":now(),"version":version,"status":f["status"],"screenshot":captured,"capture_error":error,"payments":payments,"payment_methods":sorted(set([p["method"] for p in payments]+[x for x in ["Bank transfer","Wallet","Card","Payment gateway"] if x in markup])),"preview":not captured,"changed":changed,"previous_payments":sorted(old),"risk":risk,"risk_reasons":reasons,"payment_risk":min(100,sum(r["points"] for r in pay_reasons)),"payment_reasons":pay_reasons,"category":f["category"],"category_reason":"Training fixture category; investigator confirmation required","actions":actions,"mode":"Local Ollama + approved tools" if any(x["mode"]=="Local Ollama" for x in actions) else "Rules fallback","intelligence":{"source":"Bundled synthetic intelligence; not live DNS/WHOIS/TLS","ip":f["ip"],"registrar":"Demo Registrar","hosting":"Demo hosting / shared" if f["shared"] else "Demo hosting","nameservers":["ns1.example.test","ns2.example.test"],"tls":"Synthetic certificate metadata","age_days":f["days"],"blocked":f["blocked"],"lookalike":f["lookalike"],"redirects":["/","/registration"] if f["redirect"] else ["/"]},"review":d["review"]}
        (folder/"observation.json").write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding="utf-8")
        with connect() as c:
            c.execute("INSERT INTO scans VALUES(?,?,?,?)",(ident,domain,result["created"],dump(result)))
            if changed:c.execute("INSERT INTO alerts(created,domain,message) VALUES(?,?,?)",(now(),domain,"Payment identity changed: "+", ".join(old)+" → "+", ".join(new)))
            c.execute("UPDATE domains SET next_at=? WHERE domain=?",(time.time()+d["interval"],domain))
        audit("Investigated",domain+" / "+ident,actor)
        return result
def public_key():
    key=serialization.load_pem_private_key((ROOT/"signing-key.pem").read_bytes(),password=None)
    return key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
def evidence_bundle(scan_id):
    folder=ROOT/"captures"/scan_id
    if not re.fullmatch(r"[a-f0-9]{12}",scan_id) or not folder.is_dir():raise ValueError("Unknown capture")
    files={p.name:p.read_bytes() for p in folder.iterdir() if p.is_file()}
    manifest=dump({"capture_id":scan_id,"exported":now(),"files":{n:hashlib.sha256(b).hexdigest() for n,b in sorted(files.items())}}).encode()
    key=serialization.load_pem_private_key((ROOT/"signing-key.pem").read_bytes(),password=None)
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,"w",zipfile.ZIP_DEFLATED) as z:
        for n,b in files.items():z.writestr(n,b)
        z.writestr("manifest.json",manifest);z.writestr("manifest.sig",key.sign(manifest));z.writestr("public-key.pem",public_key())
    return stream.getvalue()
