"""Offline verification. Trust the separately acquired public key, not the bundle's key."""
import argparse, hashlib, json, zipfile, io
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def verify(bundle, trusted_key):
    failures=[]
    try:
        key=serialization.load_pem_public_key(trusted_key)
        if not isinstance(key,Ed25519PublicKey):return False,["Trusted key must be Ed25519"]
        with zipfile.ZipFile(io.BytesIO(bundle)) as z:
            names=z.namelist()
            if len(names)!=len(set(names)):return False,["Duplicate archive entries"]
            if len(names)>25 or sum(x.file_size for x in z.infolist())>25_000_000:return False,["Archive exceeds verification limits"]
            if any("/" in n or "\\" in n or n in (".","..") for n in names):return False,["Unexpected archive path"]
            m=z.read("manifest.json");sig=z.read("manifest.sig")
            try:key.verify(sig,m)
            except Exception:failures.append("Manifest signature does not match the trusted public key")
            if z.read("public-key.pem")!=trusted_key:failures.append("Bundle key differs from separately trusted key")
            expected=json.loads(m)["files"]
            if not isinstance(expected,dict) or not {"observation.json","page.html"}<=expected.keys():
                return False,["Invalid manifest or missing required artifacts"]
            actual=set(names)-{"manifest.json","manifest.sig","public-key.pem"}
            for n in sorted(set(expected)-actual):failures.append("Missing file: "+n)
            for n in sorted(actual-set(expected)):failures.append("Unexpected file: "+n)
            for n in sorted(actual&set(expected)):
                if hashlib.sha256(z.read(n)).hexdigest()!=expected[n]:failures.append("Changed file: "+n)
    except Exception as e:failures.append("Invalid bundle: "+str(e))
    return not failures,failures
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("bundle");p.add_argument("trusted_key");a=p.parse_args()
    ok,failures=verify(open(a.bundle,"rb").read(),open(a.trusted_key,"rb").read())
    print("PASS: signed manifest and file hashes match" if ok else "FAIL: "+"; ".join(failures))
    raise SystemExit(0 if ok else 1)
