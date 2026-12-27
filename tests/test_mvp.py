import os,tempfile,unittest,io,zipfile,json,hashlib,time
from pathlib import Path
TEMP=tempfile.TemporaryDirectory()
os.environ["NOVALSIS_DATA"]=TEMP.name
from fastapi.testclient import TestClient
from backend.main import app,scheduler
from backend import core
from verify_evidence import verify
from openpyxl import Workbook
from unittest.mock import patch

class MVP(unittest.TestCase):
    def setUp(self):
        # Separate databases and signing keys make tests independent of execution order.
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root=Path(temp.name)
        (root/"captures").mkdir()
        paths=patch.multiple(core,ROOT=root,DB=root/"novalsis.sqlite3")
        paths.start()
        self.addCleanup(paths.stop)

    def test_intake_review(self):
        with TestClient(app) as c:
            c.post("/api/login",json={"username":"investigator","password":"novalsis-demo"})
            rows="""id,text
A,"  பெயர்: குமார், ₹5,000 அனுப்பினேன் abc@upi demo.test  "
B,peyar: Kumar; 5000 rubai anupinen abc@upi demo.test
C,Email a@example.org phone +91 9876543210 account 1122334455
D,helpline 9876543210
E,
"""
            upload=lambda:c.post("/api/import",files={"file":("input.csv",rows.encode())}).json()
            self.assertEqual(upload(),dict(imported=4,skipped=0,failed=1,failed_rows=[6]))
            self.assertEqual(upload()["skipped"],4)
            w=c.get("/api/workspace").json()
            reports={x["id"]:x for x in w["complaints"]}
            self.assertTrue(reports["A"]["text"].startswith("  பெயர்"))
            for name in ("A","B"):
                entities=reports[name]["entities"]
                self.assertTrue(all(x["complaint"]==name and x["confidence"] for x in entities))
                self.assertIn("5000",[x["value"] for x in entities if x["type"]=="Amount"])
                self.assertTrue({"Domain","Name","UPI"}<={x["type"] for x in entities})
            self.assertEqual({x["type"] for x in reports["C"]["entities"]},{"Email","Phone","Bank account"})
            pair=lambda a,b:next(l for l in core.links() if {l["a"],l["b"]}=={a,b})
            self.assertEqual(pair("C","D")["score"],0)
            self.assertEqual(pair("A","B")["score"],100)
            for status in ("Confirmed","Rejected"):
                payload=dict(a="B",b="A",status=status)
                self.assertEqual(c.post("/api/links/review",json=payload).status_code,200)
                self.assertEqual(pair("A","B")["decision"]["status"],status)
            c.post("/api/login",json={"username":"reviewer","password":"novalsis-review"})
            self.assertEqual(c.post("/api/links/review",json=payload).status_code,403)
            self.assertEqual(len(core.get_rows("SELECT * FROM audit WHERE event LIKE 'Link %'")),2)

    @patch.object(core,"render_capture",return_value=(False,"test preview"))
    def test_observations(self,_):
        with TestClient(app) as c:
            c.post("/api/login",json={"username":"investigator","password":"novalsis-demo"})
            domain="bright-careers.test"
            def scan(**kw):
                return c.post("/api/investigate",json=dict(domain=domain,**kw)).raise_for_status().json()
            with patch.object(core,"prioritize",return_value=(None,"timeout")):
                first=scan(model="llama3.2:latest")
                self.assertEqual(first["mode"],"Rules fallback")
                self.assertIn("timeout",first["actions"][1]["reason"])
            c.post("/api/rotate",json={"domain":domain})
            with patch.object(core,"prioritize",side_effect=lambda options,*args:(options[0],"")) as choose:
                second=scan(model="llama3.2:latest")
                self.assertEqual(choose.call_count,2)
            steps=second["actions"]
            self.assertEqual(len(steps),len({a["action"] for a in steps}))
            self.assertTrue(all(a["evidence"] and a["next"] and a["reason"] for a in steps))
            self.assertEqual(second["baseline"],first["id"])
            self.assertTrue(second["related"])
            self.assertGreater(second["payment_risk"],first["payment_risk"])
            scan()
            self.assertEqual(len(core.alerts()),1)
            alert=core.alerts()[0]
            self.assertEqual(alert["previous"],["careerdesk@demo"])
            self.assertEqual(alert["current"],["careerverify@demo"])
            url=f"/api/alerts/{alert['id']}/ack"
            self.assertEqual(c.post(url).status_code,200)
            self.assertEqual(c.post(url).status_code,409)
            self.assertTrue(core.alerts()[0]["ack"])
            with patch.dict(core.FIXTURES[domain],name="Changed training site",redirect=False):
                scan();scan()
            self.assertEqual({a["kind"] for a in core.alerts()},{"Page text","Redirect path","Payment identity"})
            self.assertEqual(len(core.alerts()),3)
            self.assertEqual(scan(budget=1)["stop"],"Action budget exhausted")
            self.assertEqual(c.post("/api/investigate",json=dict(domain=domain,budget=0)).status_code,422)

    @patch.object(core,"render_capture",return_value=(False,"test preview"))
    def test_public_indicators_limits_and_history(self,_):
        with TestClient(app) as c:
            c.post("/api/login",json={"username":"investigator","password":"novalsis-demo"})
            self.assertEqual(c.post("/api/import",files={"file":("bad.xlsx",b"bad")}).status_code,400)
            rows=b"id,text\nP,https://social.example/team gateway help@demo\nQ,https://social.example/team gateway help@demo\n"
            self.assertEqual(core.parse_import("input.csv",rows)["imported"],2)
            pair=next(l for l in core.links() if {l["a"],l["b"]}=={"P","Q"})
            self.assertLess(pair["score"],30)
            self.assertTrue(any(e["type"]=="URL" for e in pair["evidence"]))
            domain="bright-careers.test"
            first=core.investigate(domain)
            self.assertEqual(first["stop"],"Evidence sufficient for fixture review")
            with patch.object(core,"decode_qr",return_value=(None,"decoder unavailable")):
                self.assertFalse(core.investigate(domain)["changed"])
            c.post("/api/rotate",json=dict(domain=domain))
            last=core.investigate(domain)
            self.assertEqual(last["baseline"],first["id"])
            self.assertTrue(last["changed"])
            with patch.dict(core.FIXTURES[domain],status=404,qr=False):
                dead=core.investigate(domain)
                self.assertEqual(dead["stop"],"No useful checks remain")
                self.assertTrue(any(a["kind"]=="HTTP status" for a in core.alerts()))
            with patch.dict(core.FIXTURES["rapid-returns.test"],payment=["sharedgateway@demo"]*2):
                shared=core.investigate("rapid-returns.test")
                self.assertEqual(shared["payment_risk"],0)
                self.assertTrue(any(x["points"]<0 for x in shared["payment_reasons"]))

    @patch.object(core,"render_capture",return_value=(False,"test preview"))
    def test_due_revisit(self,_):
        from unittest.mock import Mock
        core.init()
        domain="bright-careers.test"
        core.investigate(domain)
        core.write("UPDATE domains SET monitor=1,version=1,next_at=0 WHERE domain=?",(domain,))
        stop=Mock()
        stop.wait.side_effect=[False,False,True]
        scheduler(stop)
        self.assertEqual(len(core.scans(domain)),2)
        self.assertEqual(len(core.alerts()),1)
        self.assertTrue(core.get_rows("SELECT * FROM audit WHERE actor='scheduler'"))

    @patch.object(core,"render_capture",return_value=(False,"test preview"))
    def test_seal(self,_):
        with TestClient(app) as c:
            c.post("/api/login",json={"username":"investigator","password":"novalsis-demo"})
            s=core.investigate("bright-careers.test")
            key=core.public_key()
            raw=core.evidence_bundle(s["id"])
            missing=io.BytesIO()
            with zipfile.ZipFile(io.BytesIO(raw)) as src,zipfile.ZipFile(missing,"w") as dst:
                for name in src.namelist():
                    if name!="page.html":dst.writestr(name,src.read(name))
            self.assertIn("Missing file: page.html",verify(missing.getvalue(),key)[1])
            self.assertFalse(verify(raw[:50],key)[0])
            self.assertFalse(c.post("/api/verify",files={"bundle":("b.zip",raw),"key":("k.pem",b"bad")}).json()["ok"])
            self.assertTrue(core.get_rows("SELECT * FROM audit WHERE event LIKE 'Evidence verification: FAIL%'"))
            path=core.ROOT/"captures"/s["id"]/"page.html"
            path.write_text("modified")
            self.assertEqual(c.get("/api/bundle/"+s["id"]).status_code,409)
            path.unlink()
            self.assertEqual(c.get("/api/bundle/"+s["id"]).status_code,409)

    def test_end_to_end(self):
        with TestClient(app) as c:
            self.assertEqual(c.get("/api/workspace").status_code,401)
            self.assertEqual(c.post("/api/login",json={"username":"investigator","password":"bad"}).status_code,401)
            self.assertEqual(c.post("/api/login",json={"username":"investigator","password":"novalsis-demo"}).status_code,200)
            initial=c.get("/api/workspace").json()
            self.assertEqual(len(initial["complaints"]),6)
            self.assertTrue(any(l["score"]>=65 for l in initial["links"]))
            self.assertTrue(any(l["score"]==0 for l in initial["links"]))
            data="Complaint ID,Crime Additional Information,Suspect Details\nUPLOAD-1,https://bright-careers.test payment,careerdesk@demo\n".encode()
            self.assertEqual(c.post("/api/import",files={"file":("sample.csv",data)}).json()["imported"],1)
            wb=Workbook();wb.active.append(["Complaint ID","Crime Additional Information","Suspect Details"]);wb.active.append(["XLS-DEMO","Tamil வேலை https://career-verify.test","careerdesk@demo"]);b=io.BytesIO();wb.save(b)
            self.assertEqual(c.post("/api/import",files={"file":("sample.xlsx",b.getvalue())}).json()["imported"],1)
            self.assertEqual(c.post("/api/investigate",json={"domain":"example.com"}).status_code,400)
            s=c.post("/api/investigate",json={"domain":"bright-careers.test"}).json()
            self.assertEqual(s["payments"][0]["value"],"careerdesk@demo")
            self.assertTrue(any(a["action"]=="decode_qr" for a in s["actions"]))
            self.assertTrue(s["screenshot"] or s["preview"])
            k=c.get("/api/public-key").content
            bundle=c.get("/api/bundle/"+s["id"]).content
            self.assertTrue(verify(bundle,k)[0])
            # Independently change an actual captured file, then try rehashing.
            def tamper(rehash=False):
                src=zipfile.ZipFile(io.BytesIO(bundle));out=io.BytesIO()
                with zipfile.ZipFile(out,"w") as z:
                    for n in src.namelist():
                        v=src.read(n)
                        if n=="page.html":v+=b"tampering"
                        if n=="manifest.json" and rehash:
                            m=json.loads(v);m["files"]["page.html"]=hashlib.sha256(src.read("page.html")+b"tampering").hexdigest();v=json.dumps(m).encode()
                        z.writestr(n,v)
                return out.getvalue()
            self.assertIn("Changed file: page.html",verify(tamper(),k)[1])
            self.assertFalse(verify(tamper(True),k)[0])
            self.assertTrue(c.post("/api/verify",files={"bundle":("evidence.zip",bundle),"key":("key.pem",k)}).json()["ok"])
            self.assertEqual(c.post("/api/rotate",json={"domain":"bright-careers.test"}).status_code,200)
            s2=c.post("/api/investigate",json={"domain":"bright-careers.test"}).json()
            self.assertTrue(s2["changed"]);self.assertEqual(s2["payments"][0]["value"],"careerverify@demo")
            dead=c.post("/api/investigate",json={"domain":"old-offer.test"}).json()
            self.assertTrue(any(a["action"]=="inspect_history" for a in dead["actions"]));self.assertFalse(any(a["action"]=="decode_qr" for a in dead["actions"]))
            other=c.post("/api/investigate",json={"domain":"rapid-returns.test"}).json()
            self.assertIn("Bank transfer",other["payment_methods"])
            self.assertTrue(c.get("/api/workspace").json()["alerts"])
            self.assertEqual(c.get("/api/export/csv").status_code,200)
            self.assertEqual(c.get("/api/export/xlsx").status_code,200)
            self.assertIn(b"NOT FOR ISSUANCE",c.get("/api/notice/bright-careers.test").content)
            self.assertEqual(c.post("/api/monitor",json={"domain":"bright-careers.test","enabled":True,"interval":15}).status_code,200)
            self.assertEqual(c.post("/api/review",json={"domain":"bright-careers.test","status":"Reviewed lead"}).status_code,403)
            c.post("/api/logout")
            c.post("/api/login",json={"username":"reviewer","password":"novalsis-review"})
            self.assertEqual(c.post("/api/investigate",json={"domain":"bright-careers.test"}).status_code,403)
            self.assertEqual(c.post("/api/review",json={"domain":"bright-careers.test","status":"Reviewed lead"}).status_code,200)
            print("PASS: auth, RBAC, CSV/XLSX import, source extraction, graded links, allowlist, actual QR decode, adaptive branches, change detection, evidence signature, tamper and rehash rejection, exports, monitoring config and review.")
            print("Capture mode: "+("Chromium screenshot" if s["screenshot"] else "HTML + explicitly labelled generated preview (Chromium unavailable)"))
if __name__=="__main__":unittest.main()
