"""Fictional, non-resolving training fixtures. No external website access."""
import base64, io, html
from PIL import Image, ImageDraw
from reportlab.graphics.barcode.qr import QrCodeWidget
from urllib.parse import urlencode

SAMPLES = [
 {"id":"TN-DEMO-001","date":"2026-12-24","location":"Chennai","language":"Tamil + English","text":"வேலை offer என்று https://bright-careers.test அனுப்பினார்கள். Suspect UPI careerdesk@demo, ₹4500 registration fee. Helpline 0000000000.","suspect":"careerdesk@demo"},
 {"id":"TN-DEMO-002","date":"2026-12-25","location":"Madurai","language":"Tanglish","text":"Job offer ku https://bright-careers.test link anupanga. Payment careerdesk@demo. Complaint support number 0000000000.","suspect":"careerdesk@demo"},
 {"id":"TN-DEMO-003","date":"2026-12-25","location":"Coimbatore","language":"English","text":"Investment promotion https://rapid-returns.test asked me to pay investdesk@demo. Common gateway sharedgateway@demo. Helpline 0000000000.","suspect":"investdesk@demo"},
 {"id":"TN-DEMO-004","date":"2026-12-26","location":"Salem","language":"Tamil + English","text":"https://career-verify.test job verification fee கேட்டார்கள். UPI careerdesk@demo. Instagram https://social.example/jobdemo.","suspect":"careerdesk@demo"},
 {"id":"TN-DEMO-005","date":"2026-12-26","location":"Trichy","language":"English","text":"Reported https://old-offer.test, site now unavailable. Shared helpline 0000000000. Gateway sharedgateway@demo.","suspect":""},
 {"id":"TN-DEMO-006","date":"2026-12-26","location":"Tirunelveli","language":"English","text":"Support complaint about https://service-help.test; helpline 0000000000 used by a public service. No payment requested.","suspect":""},
]
FIXTURES = {
 "bright-careers.test":{"name":"Bright Careers","category":"Job / recruitment fraud","status":200,"payment":["careerdesk@demo","careerverify@demo"],"qr":True,"redirect":True,"blocked":False,"lookalike":True,"days":8,"ip":"192.0.2.14","shared":False},
 "career-verify.test":{"name":"Career Verify","category":"Job / recruitment fraud","status":200,"payment":["careerdesk@demo","careerverify@demo"],"qr":True,"redirect":False,"blocked":True,"lookalike":True,"days":12,"ip":"192.0.2.14","shared":False},
 "rapid-returns.test":{"name":"Rapid Returns","category":"Investment fraud","status":200,"payment":["investdesk@demo","investdesk@demo"],"qr":False,"redirect":False,"blocked":False,"lookalike":False,"days":24,"ip":"198.51.100.20","shared":True},
 "old-offer.test":{"name":"Old Offer","category":"Unclassified","status":404,"payment":["",""],"qr":False,"redirect":False,"blocked":True,"lookalike":False,"days":180,"ip":"198.51.100.20","shared":True},
 "service-help.test":{"name":"Service Help","category":"Unclassified","status":200,"payment":["",""],"qr":False,"redirect":False,"blocked":False,"lookalike":False,"days":800,"ip":"203.0.113.9","shared":False},
}
SHARED={"0000000000","sharedgateway@demo"}
def qr_png(payload):
    q=QrCodeWidget(payload);q.qr.make()
    matrix=q.qr.modules
    n=len(matrix); scale=8; border=4
    img=Image.new("RGB",((n+2*border)*scale,)*2,"white"); d=ImageDraw.Draw(img)
    for y,row in enumerate(matrix):
        for x,v in enumerate(row):
            if v:d.rectangle(((x+border)*scale,(y+border)*scale,(x+border+1)*scale-1,(y+border+1)*scale-1),fill="black")
    b=io.BytesIO();img.save(b,format="PNG");return b.getvalue()

def page(domain,version):
    f=FIXTURES[domain];pay=f["payment"][min(version,1)];name=html.escape(f["name"])
    payload="upi://pay?"+urlencode({"pa":pay,"pn":"Fictional "+f["name"]}) if pay else ""
    qr=qr_png(payload) if f["qr"] and pay else None
    if f["status"]!=200: body="<h2>404 — Training page unavailable</h2><p>No payment information visible.</p>"
    else:
        payment=('<img alt="Synthetic payment QR" width="178" src="data:image/png;base64,'+base64.b64encode(qr).decode()+'">' if qr else ('<p>Payment identifier: <b>'+html.escape(pay)+'</b></p>' if pay else '<p>No payment information visible.</p>'))
        extras = '<p>Bank transfer · Wallet · Card · Payment gateway (methods displayed; no account details)</p>' if domain == 'rapid-returns.test' else ''
        body=f"<h2>{'Registration' if 'Care' in f['name'] else 'Service'} information</h2><p>Fictional example for investigator training.</p><div class='payment'><h3>Payment details (simulation only)</h3>{payment}{extras}</div>"
    markup=f"""<!doctype html><html><meta charset="utf-8"><title>{name} — training fixture</title><style>body{{margin:0;font:18px Arial;background:#edf1f6;color:#18304b}}header{{background:#18304b;color:white;padding:22px 42px}}main{{margin:38px auto;width:620px;background:white;padding:30px;border-radius:12px}}.payment{{background:#f1f5f9;padding:18px}}small{{color:#b9d2d8}}img{{display:block}}</style><header><b>{name}</b><br><small>FICTIONAL TRAINING WEBSITE · NO REAL PAYMENTS</small></header><main>{body}<p style="color:#63748a">Reserved .test domain. No network or payment actions enabled.</p></main></html>"""
    return markup,qr,payload

def decode_qr(raw):
    """Decode pixels, not the fixture's declared value. OpenCV on Windows; zbar fallback on Linux."""
    try:
        import cv2, numpy as np
        img=cv2.imdecode(np.frombuffer(raw,np.uint8),cv2.IMREAD_GRAYSCALE)
        out,_,_=cv2.QRCodeDetector().detectAndDecode(img)
        if out:return out,"OpenCV pixel decoder"
    except Exception:pass
    try:
        import ctypes as C, ctypes.util
        lib=C.CDLL(ctypes.util.find_library("zbar") or "libzbar.so.0")
        for name,args,restype in [
            ("zbar_image_scanner_create",[],C.c_void_p),("zbar_image_create",[],C.c_void_p),
            ("zbar_image_set_format",[C.c_void_p,C.c_ulong],None),("zbar_image_set_size",[C.c_void_p,C.c_uint,C.c_uint],None),
            ("zbar_image_set_data",[C.c_void_p,C.c_void_p,C.c_ulong,C.c_void_p],None),
            ("zbar_scan_image",[C.c_void_p,C.c_void_p],C.c_int),
            ("zbar_image_first_symbol",[C.c_void_p],C.c_void_p),("zbar_symbol_get_data",[C.c_void_p],C.c_char_p),
            ("zbar_image_destroy",[C.c_void_p],None),("zbar_image_scanner_destroy",[C.c_void_p],None)]:
            fun=getattr(lib,name);fun.argtypes=args;fun.restype=restype
        img=Image.open(io.BytesIO(raw)).convert("L");buf=C.create_string_buffer(img.tobytes())
        sc=lib.zbar_image_scanner_create();im=lib.zbar_image_create()
        try:
            lib.zbar_image_set_format(im,int.from_bytes(b"Y800","little"));lib.zbar_image_set_size(im,*img.size)
            lib.zbar_image_set_data(im,C.cast(buf,C.c_void_p),len(img.tobytes()),None)
            if lib.zbar_scan_image(sc,im)>0:
                sym=lib.zbar_image_first_symbol(im)
                if sym:return lib.zbar_symbol_get_data(sym).decode(),"ZBar pixel decoder"
        finally:lib.zbar_image_destroy(im);lib.zbar_image_scanner_destroy(sc)
    except Exception:pass
    return None,"Decoder unavailable or no readable QR"
