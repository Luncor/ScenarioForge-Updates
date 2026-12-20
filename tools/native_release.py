#!/usr/bin/env python3
"""Native release signing/publication. No source or executable from artifact is run."""
import base64, hashlib, json, os, pathlib, re, subprocess, sys, tempfile, time, urllib.parse, zipfile
REPO = "Luncor/ScenarioForge-Updates"
PUBLIC_KEY = base64.b64decode("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfAQy+GLT34UWkH9Ypxjwg6u3d3twcTF48fqH9XkO/PbpFcFdcFAIU0N7w73d86aZxCXB5Nk3Zndy8g4ipXKFrA==")
DOMAIN = b"ScenarioForge.Native.Release.v1\0"
MANIFEST = "native-latest.signed.json"
MAX_ZIP = 3 * 1024**3
MAX_EXPANDED = 12 * 1024**3

def require(condition, message):
    if not condition:
        raise ValueError(message)

def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "Duplicate JSON field")
    return obj

def parse(data):
    require(0 < len(data) <= 262144, "Invalid JSON size")
    return json.loads(data, object_pairs_hook=unique)

def fields(obj, names):
    require(isinstance(obj, dict) and set(obj) == set(names.split()), "Unexpected manifest fields")

def version(s):
    require(isinstance(s, str) and re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", s) is not None, "Invalid version")
    v = tuple(map(int,s.split(".")))
    require(v[0] > 0 or v[1] >= 8, "Not a native version")
    require(all(x <= 2147483647 for x in v), "Version range")
    return v

def sha(s):
    return isinstance(s, str) and re.fullmatch(r"[0-9a-fA-F]{64}", s) is not None

def revision(s):
    return isinstance(s, str) and re.fullmatch(r"[0-9a-f]{40}", s) is not None and int(s,16) != 0

def b64(data): return base64.b64encode(data).decode("ascii")
def unb64(value): return base64.b64decode(value, validate=True)
def hash_file(p):
    with p.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()

def openssl(args, data=None, env=None):
    result = subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    require(result.returncode == 0, "OpenSSL operation failed")
    return result.stdout

def der_to_raw(sig):
    require(len(sig) >= 8 and sig[0] == 0x30 and sig[1] == len(sig)-2, "Bad ECDSA DER")
    i=2; out=b""
    for _ in range(2):
        require(i+2 <= len(sig) and sig[i]==2, "Bad DER integer")
        n=sig[i+1]; i+=2
        require(0<n<=33 and i+n<=len(sig), "Bad DER length")
        x=int.from_bytes(sig[i:i+n],"big",signed=True); i+=n
        require(0<x<2**256,"Invalid ECDSA integer")
        out+=x.to_bytes(32,"big")
    require(i==len(sig),"Trailing signature data")
    return out

def raw_to_der(sig):
    require(len(sig)==64,"Bad signature length")
    parts=[]
    for i in (0,32):
        n=sig[i:i+32].lstrip(b"\0") or b"\0"
        if n[0]&128: n=b"\0"+n
        parts.append(bytes((2,len(n)))+n)
    body=b"".join(parts)
    return bytes((0x30,len(body)))+body

def sign(payload, key, pub=PUBLIC_KEY):
    require(openssl(["pkey","-pubout","-outform","DER"],key)==pub,"Signing key does not match pinned public key")
    with tempfile.TemporaryDirectory(prefix="sf-sign-") as d:
        path=pathlib.Path(d)/"key.pem"
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as f: f.write(key)
        sig=der_to_raw(openssl(["dgst","-sha256","-sign",str(path)],DOMAIN+payload))
    envelope=json.dumps({"payload":b64(payload),"signature":b64(sig)},separators=(",",":")).encode()
    require(verify(envelope,pub)==payload,"Signature self-check failed")
    return envelope

def verify(envelope, pub=PUBLIC_KEY):
    obj=parse(envelope); fields(obj,"payload signature")
    payload=unb64(obj["payload"]); sig=raw_to_der(unb64(obj["signature"]))
    require(0<len(payload)<=133120,"Bad payload length")
    with tempfile.TemporaryDirectory(prefix="sf-verify-") as d:
        p=pathlib.Path(d); (p/"pub.der").write_bytes(pub); (p/"sig.der").write_bytes(sig)
        openssl(["dgst","-sha256","-verify",str(p/"pub.der"),"-keyform","DER","-signature",str(p/"sig.der")],DOMAIN+payload)
    return payload

def package_meta(obj):
    require(type(obj["packageBytes"]) is int and 0<obj["packageBytes"]<=MAX_ZIP,"Bad package size")
    require(type(obj["expandedBytes"]) is int and 0<obj["expandedBytes"]<=MAX_EXPANDED,"Bad expanded size")
    require(sha(obj["sha256"]),"Bad package hash")

def validate_payload(payload, expected=None):
    p=parse(payload); fields(p,"schemaVersion release installer")
    require(type(p["schemaVersion"]) is int and p["schemaVersion"]==1,"Wrong payload schema")
    rel=p["release"]; fields(rel,"schemaVersion appId platform version minimumLauncherVersion packageUrl packageBytes expandedBytes sha256 releaseNotes components")
    require(type(rel["schemaVersion"]) is int and rel["schemaVersion"]==2 and rel["appId"]=="ScenarioForge-Native" and rel["platform"]=="win-x64","Wrong release")
    v=rel["version"]; version(v)
    c=rel["components"]; fields(c,"applicationSourceRevision editorVersion editorSourceRevision launcherVersion documentFormatVersion")
    require(revision(c["applicationSourceRevision"]) and revision(c["editorSourceRevision"]),"Invalid source pin")
    require(all(isinstance(v,str) and re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)",v) for v in (c["launcherVersion"],rel["minimumLauncherVersion"])) and tuple(map(int,rel["minimumLauncherVersion"].split(".")))<=tuple(map(int,c["launcherVersion"].split("."))),"Invalid launcher version")
    require(re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?",c["editorVersion"]),"Invalid editor version")
    require(re.fullmatch(r"[1-9]\d*\.(0|[1-9]\d*)",c["documentFormatVersion"]),"Invalid format version")
    require(isinstance(rel["releaseNotes"],str) and len(rel["releaseNotes"])<=32000,"Invalid release notes")
    require(rel["packageUrl"]==f"https://github.com/{REPO}/releases/download/native-v{v}/ScenarioForge-Native-{v}-win-x64.zip","Wrong package URL")
    package_meta(rel); fields(p["installer"],"packageBytes expandedBytes sha256"); package_meta(p["installer"])
    if expected:
        require((v,c["applicationSourceRevision"],c["editorSourceRevision"])==expected,"Release request and artifact pins differ")
    return p

def filenames(v):
    return f"ScenarioForge-Native-{v}-win-x64.zip",f"ScenarioForge-Installer-{v}-win-x64.zip"

def check_packages(folder, expected, checksum_channel=False):
    payload=(folder/"release-payload.json").read_bytes()
    p=validate_payload(payload,expected); v=p["release"]["version"]
    names=filenames(v)
    required=set((*names,"release-payload.json"))
    if not checksum_channel:
        require((folder/"release-public.der").read_bytes()==PUBLIC_KEY,"Artifact key does not match pinned publisher key")
        required.add("release-public.der")
    require(set(x.name for x in folder.iterdir())==required,"Unexpected production artifact inventory")
    for name,meta,entry in zip(names,(p["release"],p["installer"]),("ScenarioForge.exe","ScenarioForge.Launcher.exe")):
        f=folder/name
        require(f.is_file() and not f.is_symlink() and f.stat().st_size==meta["packageBytes"] and hash_file(f)==meta["sha256"].lower(),"Package hash or size mismatch")
        with zipfile.ZipFile(f) as z:
            files=[x for x in z.infolist() if not x.is_dir()]
            require(0<len(files)<=2048 and sum(x.file_size for x in files)==meta["expandedBytes"],"Invalid ZIP inventory")
            require(entry in z.namelist(),"Missing executable")
            seen=set()
            for x in z.infolist():
                n=x.filename.rstrip("/")
                require(n and not n.startswith("/") and "\\" not in n and all(k not in ("",".","..") and ":" not in k for k in n.split("/")),"Unsafe ZIP path")
                require(n.casefold() not in seen and (x.external_attr>>16)&0o170000!=0o120000,"Duplicate or linked ZIP entry")
                seen.add(n.casefold())
            require(z.testzip() is None,"ZIP CRC failed")
    return payload,p,names

def gh(*args, data=None):
    proc=subprocess.run(["gh",*args],input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    require(proc.returncode==0,"GitHub operation failed: "+args[0]+" "+args[1])
    return proc.stdout

def api(path,method="GET",obj=None):
    args=["api","--method",method,path]
    data=None
    if obj is not None: args+=["--input","-"];data=json.dumps(obj).encode()
    return json.loads(gh(*args,data=data))

def releases():
    pages=json.loads(gh("api","--paginate","--slurp",f"repos/{REPO}/releases?per_page=100"))
    return {r["tag_name"]:r for page in pages for r in page}

def assets(r):
    pages=json.loads(gh("api","--paginate","--slurp",f"repos/{REPO}/releases/{r['id']}/assets?per_page=100"))
    return {a["name"]:a for page in pages for a in page}

def get_release(release_id, tag):
    r=api(f"repos/{REPO}/releases/{release_id}")
    require(r["id"]==release_id and r["tag_name"]==tag,"Release identity mismatch")
    return r

def find_release(tag, known_id=None):
    if known_id is not None:
        return get_release(known_id,tag)
    return releases().get(tag)

def asset_ready(r,name):
    for attempt in range(6):
        a=assets(r).get(name)
        if a and a["state"]=="uploaded": return a
        if attempt<5: time.sleep(2**attempt)
    raise ValueError("Release asset did not become ready: "+name)

def download_asset(r,name,directory):
    a=asset_ready(r,name)
    target=directory/name
    with target.open("wb") as f:
        proc=subprocess.run(["gh","api","-H","Accept: application/octet-stream",f"repos/{REPO}/releases/assets/{a['id']}"],stdout=f,stderr=subprocess.PIPE)
    require(proc.returncode==0 and target.stat().st_size==a["size"],"Release asset download failed: "+name)
    return target

def check_remote(r,p):
    a=asset_ready(r,p.name)
    require(a["size"]==p.stat().st_size,"Remote asset size mismatch: "+p.name)
    digest=a.get("digest")
    if digest:
        require(digest=="sha256:"+hash_file(p),"Remote digest mismatch: "+p.name)
    else:
        with tempfile.TemporaryDirectory(prefix="sf-remote-") as d:
            remote=download_asset(r,p.name,pathlib.Path(d))
            require(hash_file(remote)==hash_file(p),"Downloaded remote asset differs: "+p.name)

def ensure_asset(r,p):
    a=assets(r).get(p.name)
    if a is None:
        # Use the release ID; an unpublished draft tag may not exist yet.
        url=f"https://uploads.github.com/repos/{REPO}/releases/{r['id']}/assets?name="+urllib.parse.quote(p.name,safe="")
        proc=subprocess.run(["curl","--silent","--show-error","--fail-with-body","--request","POST",
            "--header","Authorization: Bearer "+os.environ["GH_TOKEN"],
            "--header","Content-Type: application/octet-stream",
            "--header","Accept: application/vnd.github+json",
            "--data-binary","@"+str(p),url],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        require(proc.returncode==0,"GitHub asset upload failed: "+p.name)
        uploaded=json.loads(proc.stdout)
        require(uploaded["name"]==p.name and uploaded["size"]==p.stat().st_size,"Upload response mismatch")
    check_remote(r,p)
    print("PASS: verified release asset "+p.name,flush=True)

def create_draft(tag,title,notes):
    # POST returns the authoritative ID; do not rely on immediate list visibility.
    r=api(f"repos/{REPO}/releases","POST",{"tag_name":tag,"target_commitish":os.environ["GITHUB_SHA"],
        "name":title,"body":notes,"draft":True,"prerelease":False,"make_latest":"false"})
    require(r["draft"] and r["tag_name"]==tag and type(r["id"]) is int,"Draft creation response mismatch")
    print("PASS: created draft "+tag+" (id "+str(r["id"])+")",flush=True)
    return r

def publish_draft(r):
    if r["draft"]:
        updated=api(f"repos/{REPO}/releases/{r['id']}","PATCH",{"draft":False,"make_latest":"false"})
        require(updated["id"]==r["id"] and updated["tag_name"]==r["tag_name"] and not updated["draft"],"Release publication response mismatch")
    r=get_release(r["id"],r["tag_name"])
    require(not r["draft"],"Release not published")
    return r

def mark_checksum_version_latest(r, tag):
    # Only a fully verified, published versioned checksum release can be Latest.
    require(re.fullmatch(r"native-v\d+\.\d+\.\d+",tag) is not None,"Latest requires a versioned native release")
    r=get_release(r["id"],tag)
    require(not r["draft"] and not r["prerelease"],"Latest requires a published stable release")
    updated=api(f"repos/{REPO}/releases/{r['id']}","PATCH",{"make_latest":"true"})
    require(updated["id"]==r["id"] and updated["tag_name"]==tag,"Latest update identity mismatch")
    latest=api(f"repos/{REPO}/releases/latest")
    require(latest["id"]==r["id"] and latest["tag_name"]==tag,"Latest release verification failed")

def publish(folder,expected,envelope):
    payload,p,names=check_packages(folder,expected)
    require(verify(envelope.read_bytes())==payload,"Signed payload differs from build")
    v=p["release"]["version"]; tag="native-v"+v; stable=find_release("native-stable")
    # Historical signed channel is separate and must not change GitHub Latest.
    prior=None
    if stable and MANIFEST in assets(stable):
        with tempfile.TemporaryDirectory(prefix="sf-stable-") as d:
            prior=validate_payload(verify(download_asset(stable,MANIFEST,pathlib.Path(d)).read_bytes()))
        old=prior["release"]
        require(version(v)>=version(old["version"]),"Stable downgrade refused")
        if v==old["version"]: require(prior==p,"Same version has different signed content")
        if old["components"]["editorVersion"]==p["release"]["components"]["editorVersion"]:
            require(old["components"]["editorSourceRevision"]==p["release"]["components"]["editorSourceRevision"],"Editor revision changed without version bump")
    # Do not replace versioned binaries, even after a partial retry.
    r=find_release(tag,480852453 if v=="0.8.0" else None) or create_draft(tag,"Scenario Forge "+v+" — Native Edition",p["release"]["releaseNotes"])
    for name in names: ensure_asset(r,folder/name)
    # ECDSA may yield another valid signature over identical payload on retry.
    if MANIFEST in assets(r):
        with tempfile.TemporaryDirectory(prefix="sf-version-") as d:
            oldenv=download_asset(r,MANIFEST,pathlib.Path(d)).read_bytes()
            require(verify(oldenv)==payload,"Versioned manifest differs")
            envelope.write_bytes(oldenv)
    else: ensure_asset(r,envelope)
    check_remote(r,envelope)
    r=publish_draft(r)
    for name in names: check_remote(r,folder/name)
    check_remote(r,envelope)
    # Only after complete immutable version release is visible, advance native feed.
    stable=stable or find_release("native-stable") or create_draft("native-stable","Scenario Forge Native update channel","Signed native update manifest. Download the versioned Installer for first transition.")
    current=assets(stable).get(MANIFEST)
    if current and prior==p:
        print("PASS: identical stable release already active.")
    elif current:
        # Preserve old signed asset under a versioned name; restore if upload fails.
        require(prior is not None,"Unverified stable asset")
        backup="native-previous-"+prior["release"]["version"]+".signed.json"
        require(backup not in assets(stable),"Previous feed backup name already exists; inspect before retry")
        endpoint=f"repos/{REPO}/releases/assets/{current['id']}"
        api(endpoint,"PATCH",{"name":backup})
        try:
            ensure_asset(stable,envelope)
        except Exception:
            if MANIFEST not in assets(stable): api(endpoint,"PATCH",{"name":MANIFEST})
            raise
    else: ensure_asset(stable,envelope)
    stable=publish_draft(stable)
    with tempfile.TemporaryDirectory(prefix="sf-final-") as d:
        require(verify(download_asset(stable,MANIFEST,pathlib.Path(d)).read_bytes())==payload,"Published stable manifest differs")
    print("PASS: versioned native packages and signed stable feed verified; GitHub Latest unchanged.")

def prepare_deltas(prior, current, folder, work):
    """Only the immediately preceding stable version is used as a base."""
    if not prior or version(prior["release"]["version"]) >= version(current["release"]["version"]):
        return []
    from native_delta import generate
    old=prior["release"]["version"]
    new=current["release"]["version"]
    previous=find_release("native-v"+old)
    require(previous is not None,"Previous versioned release not found")
    patches=[]
    for component,key,src,dst in zip(("Native","Installer"),("release","installer"),filenames(old),filenames(new)):
        original=download_asset(previous,src,work)
        require(hash_file(original)==prior[key]["sha256"].lower(),"Previous archive differs from its stable manifest")
        delta=work/f"ScenarioForge-{component}-{old}-to-{new}.sfd"
        if generate(original,folder/dst,delta):
            patches.append(delta)
            print(f"PASS: {component} delta {delta.stat().st_size} bytes",flush=True)
    return patches

def publish_checksums(folder, expected):
    # Separate explicit channel; never touch the existing signed feed.
    payload,p,names=check_packages(folder,expected,checksum_channel=True)
    v=p["release"]["version"]
    require(version(v)>=version("0.8.2"),"Checksum channel starts at 0.8.2")
    tag="native-v"+v
    feed_tag="native-checksum-stable"
    manifest_name="native-latest.checksums.json"
    stable=find_release(feed_tag)
    prior=None
    if stable and manifest_name in assets(stable):
        with tempfile.TemporaryDirectory(prefix="sf-checksum-prior-") as d:
            prior=validate_payload(download_asset(stable,manifest_name,pathlib.Path(d)).read_bytes())
        require(version(v)>=version(prior["release"]["version"]),"Checksum feed downgrade refused")
        if v==prior["release"]["version"]: require(prior==p,"Same version differs")
        before=prior["release"]["components"];after=p["release"]["components"]
        if before["editorVersion"]==after["editorVersion"]:
            require(before["editorSourceRevision"]==after["editorSourceRevision"],"Editor revision changed without version bump")
    with tempfile.TemporaryDirectory(prefix="sf-checksum-publish-") as d:
        manifest=pathlib.Path(d)/manifest_name
        manifest.write_bytes(payload)
        r=find_release(tag) or create_draft(tag,"Scenario Forge "+v+" — Native Edition",p["release"]["releaseNotes"])
        require("native-latest.signed.json" not in assets(r),"Refuse to replace signed version")
        deltas=prepare_deltas(prior,p,folder,pathlib.Path(d))
        for delta in deltas: ensure_asset(r,delta)
        for name in names: ensure_asset(r,folder/name)
        ensure_asset(r,manifest)
        r=publish_draft(r)
        for delta in deltas: check_remote(r,delta)
        for name in names: check_remote(r,folder/name)
        check_remote(r,manifest)
        stable=stable or create_draft(feed_tag,"Scenario Forge Native automatic update channel","GitHub HTTPS release metadata and SHA-256 package verification. Independent signature not required on this channel.")
        current=assets(stable).get(manifest_name)
        if current and prior==p:
            check_remote(stable,manifest)
        elif current:
            require(prior is not None,"Unverified previous feed")
            backup="native-previous-"+prior["release"]["version"]+".checksums.json"
            require(backup not in assets(stable),"Previous feed backup name exists; inspect before retry")
            endpoint=f"repos/{REPO}/releases/assets/{current['id']}"
            api(endpoint,"PATCH",{"name":backup})
            try: ensure_asset(stable,manifest)
            except Exception:
                if manifest_name not in assets(stable): api(endpoint,"PATCH",{"name":manifest_name})
                raise
        else: ensure_asset(stable,manifest)
        stable=publish_draft(stable)
        check_remote(stable,manifest)
    # Update the human-facing label only after the version and stable feed are verified.
    mark_checksum_version_latest(r,tag)
    print("PASS: automatic native package publication, checksum feed and GitHub Latest verified; signed and WPF assets untouched.")

def selftest():
    key=openssl(["genpkey","-algorithm","EC","-pkeyopt","ec_paramgen_curve:prime256v1"])
    pub=openssl(["pkey","-pubout","-outform","DER"],key)
    data=b'{"test":true}'
    envelope=sign(data,key,pub)
    require(verify(envelope,pub)==data,"Roundtrip failed")
    obj=parse(envelope); obj["payload"]=b64(b'{"test":false}')
    try: verify(json.dumps(obj).encode(),pub)
    except ValueError: pass
    else: raise AssertionError("Tamper accepted")
    try: verify(envelope,PUBLIC_KEY)
    except ValueError: pass
    else: raise AssertionError("Wrong key accepted")
    require(version("0.8.1")>version("0.8.0"),"Version ordering")
    print("PASS: P-256 sign/verify, raw signature format, tamper/wrong-key rejection and version order.")

def main():
    action=sys.argv[1]
    if action=="selftest": selftest();return
    folder=pathlib.Path(sys.argv[2]); expected=tuple(sys.argv[3:6]); envelope=pathlib.Path(sys.argv[6])
    if action=="check":
        check_packages(folder,expected)
        print("PASS: actual unsigned package inventory, ZIP CRC, SHA-256 and source pins verified.")
    elif action=="local":
        payload,_,_=check_packages(folder,expected)
        approval=pathlib.Path("native-release-approval.json").read_bytes()
        require(verify(approval)==payload,"Local signature does not match exact build")
        envelope.parent.mkdir(parents=True,exist_ok=True)
        envelope.write_bytes(approval)
        print("PASS: owner-signed manifest verified against exact build.")
    elif action=="sign":
        payload,_,_=check_packages(folder,expected)
        pfx=os.environ.pop("SF_SIGN_PFX_B64","")
        password=os.environ.get("SF_PFX_PASSWORD")
        require(pfx and password is not None and password!="","Missing signing secrets")
        # Private key only in this step/runner; no stdout, no artifact, no source checkout.
        env=os.environ.copy()
        try:
            args=["pkcs12","-in","/dev/stdin","-nocerts","-nodes","-passin","env:SF_PFX_PASSWORD"]
            try: pem=openssl(args,unb64(pfx),env=env)
            except ValueError: pem=openssl([*args,"-legacy"],unb64(pfx),env=env)
        finally: os.environ.pop("SF_PFX_PASSWORD",None)
        key=openssl(["pkey"],pem)
        envelope.parent.mkdir(parents=True,exist_ok=True)
        envelope.write_bytes(sign(payload,key))
        print("PASS: exact package inventory and publisher signature verified.")
    elif action=="publish": publish(folder,expected,envelope)
    elif action=="publish-checksums": publish_checksums(folder,expected)
    else: raise ValueError("Unknown action")

if __name__=="__main__":
    try: main()
    except Exception as e:
        print("FAILED: "+(str(e) if isinstance(e,ValueError) else type(e).__name__),file=sys.stderr)
        sys.exit(1)
