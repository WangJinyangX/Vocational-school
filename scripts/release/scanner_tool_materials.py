"""Actual Go tool distribution material, including one exact public test fixture.
Never disclose key material or automatically dispose of any tool vendor finding.
"""
import base64
import hashlib
import json
import re

import scanner_identity as ident
import scanner_module_audit as audit

GO_SHA = "174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"
GO_TAG = "f5502b774a978526436e7e00b1ddcdd37467d183"
FIXTURE = "/opt/go/src/crypto/x509/platform_root_key.pem"
TEST = "/opt/go/src/crypto/x509/platform_test.go"
FIXTURE_SHA = "2fea2ebe77388df61566fcd43eb0070dbff2842c8786a0e7906a13e5f10c3e65"
TEST_SHA = "3f9464d43c4897e66cc528d33cf56495eafc0958bae58771ae4e2707fb2d6d22"
VENDORS = {
    "stdlib": ("/opt/go/src/vendor/modules.txt", 986, "94e8a66588033bd30b6547250898f776102314a08b2f6adbc05dc9caa0d0e65e"),
    "cmd": ("/opt/go/src/cmd/vendor/modules.txt", 5927, "24e177a9f6bd5a310e19d09fe1d5cee5f8fee24779f93e97d8db33bfbf72b228"),
}
TOOLS = {"cmd/go": "/opt/go/bin/go", "cmd/gofmt": "/opt/go/bin/gofmt"}
TOOLS.update({"cmd/"+n: "/opt/go/pkg/tool/linux_amd64/"+n for n in ("asm","cgo","compile","cover","fix","link","preprofile","vet")})
ABSENT = {"api", "db", "web", ident.RUNTIME}
HEX = re.compile(r"[a-f0-9]{64}\Z")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
IMPORT = re.compile(r"[A-Za-z0-9._~+/-]{1,500}\Z")


def need(ok, text):
    if not ok: raise ValueError(text)


def digest(raw): return hashlib.sha256(raw).hexdigest()


def encode(data): return json.dumps(data,sort_keys=True,separators=(",",":")).encode()


def vendor_rows(manifests):
    need(set(manifests)==set(VENDORS), "actual Go vendor manifests missing")
    groups={}
    for kind, (_,size,sha) in VENDORS.items():
        raw=base64.b64decode(manifests[kind],validate=True)
        need(len(raw)==size and digest(raw)==sha,"actual official vendor manifest differs")
        rows=[]
        for line in raw.decode("ascii").splitlines():
            if not line.startswith("# "):continue
            xs=line.split();need(len(xs)==3 and IMPORT.fullmatch(xs[1]) and re.fullmatch(r"v[A-Za-z0-9.+-]+",xs[2]),"invalid tool coordinate")
            rows.append(tuple(xs[1:]))
        need(len(rows)==len(set(rows)) and bool(rows),"duplicate or empty vendor input")
        groups[kind]=sorted(rows)
    rows=sorted(set(groups["stdlib"])|set(groups["cmd"]))
    need(len(groups["stdlib"])==4 and len(groups["cmd"])==12 and len(rows)==14,"official Go vendor inventory changed")
    return rows,groups


def roles(manifests, graphs, raw):
    rows,groups=vendor_rows(manifests)
    need(set(graphs)==set(TOOLS),"actual Go tool source graphs missing")
    for paths in graphs.values():
        need(isinstance(paths,list) and len(paths)>10 and paths==sorted(set(paths)) and all(IMPORT.fullmatch(p) for p in paths),"invalid actual Go tool source dependency graph")
    def own(paths):
        found=set()
        for package in paths:
            kind="cmd" if package.startswith("cmd/vendor/") else "stdlib" if package.startswith("vendor/") else None
            if kind is None:continue
            name=package.removeprefix("cmd/vendor/" if kind=="cmd" else "vendor/")
            candidates=[row for row in groups[kind] if name==row[0] or name.startswith(row[0]+"/")]
            need(bool(candidates),"vendor package missing exact physical module")
            found.add(max(candidates,key=lambda row:len(row[0])))
        return found
    compiled=own(raw["compiled-packages.txt"].decode().splitlines())
    tested=own([p["ImportPath"].split(" ",1)[0] for p in ident.json_stream(raw["test-packages.json"])])
    tools={name:own(paths) for name,paths in graphs.items()}
    return [{"module":p,"version":v,"physicalVendorManifests":[k for k,r in groups.items() if (p,v) in r],"actualToolSourceGraph":[k for k,r in sorted(tools.items()) if (p,v) in r],"scannerCompilePackages":(p,v) in compiled,"scannerTestPackages":(p,v) in tested} for p,v in rows]


def validate_materials(m,graph,raw):
    need(set(m)=={"source","definitionSHA256","metadataSHA256","builderImageID","officialDistributionSHA256","officialGoTag","goVersion","fixture","testSource","absentIn","vendorManifests","toolGraphs","toolBinarySHA256","roles"},"material scope differs")
    need((m["source"],m["definitionSHA256"],m["metadataSHA256"],m["builderImageID"])==(graph["sourceCommit"],graph["definitionSHA256"],graph["metadataSHA256"],graph["targets"][ident.BUILD]["imageID"]),"same actual stage binding differs")
    need(m["officialDistributionSHA256"]==GO_SHA and m["officialGoTag"]==GO_TAG and m["goVersion"]=="go version go1.27.5 linux/amd64","official tool identity differs")
    need(m["fixture"]=={"path":FIXTURE,"bytes":227,"sha256":FIXTURE_SHA} and m["testSource"]=={"path":TEST,"bytes":7405,"sha256":TEST_SHA},"actual public test fixture bytes differ")
    need(m["absentIn"]=={n:{"imageID":graph["targets"][n]["imageID"],"absent":True} for n in ABSENT},"actual runtime nonexistence not proven")
    need(set(m["toolBinarySHA256"])==set(TOOLS) and all(HEX.fullmatch(h) for h in m["toolBinarySHA256"].values()),"actual Go tool executables unbound")
    need(m["roles"]==roles(m["vendorManifests"],m["toolGraphs"],raw),"actual vendor roles differ")
    return vendor_rows(m["vendorManifests"])[0]


def vendor_advisory(rows,payload):
    report,findings=audit._validated_coordinates(rows,"Go",payload)
    report.update(rawFindingCoordinates=[list(x) for x in sorted(findings)],unresolvedFindings=len(findings))
    return report


def fixture_disposition(report,m):
    need(report.get("Metadata",{}).get("ImageID")==m["builderImageID"],"same tool stage report image differs")
    hits=[(r,f) for r in report.get("Results",[]) for f in r.get("Secrets") or []]
    if not hits:return None
    need(len(hits)==1,"additional actual secret finding")
    row,finding=hits[0]
    # Only the stable rule, category, severity, exact public source path; never access Match or Code.
    need(row.get("Target")==FIXTURE and row.get("Class")=="secret" and (finding.get("RuleID"),finding.get("Category"),finding.get("Severity"))==("private-key","AsymmetricPrivateKey","HIGH"),"finding is not this exact public test fixture")
    need(m["fixture"]=={"path":FIXTURE,"bytes":227,"sha256":FIXTURE_SHA} and m["testSource"]=={"path":TEST,"bytes":7405,"sha256":TEST_SHA} and m["officialDistributionSHA256"]==GO_SHA,"public upstream physical identity missing")
    need(set(m["absentIn"])==ABSENT and all(x.get("absent") is True and DIGEST.fullmatch(x.get("imageID","")) for x in m["absentIn"].values()),"runtime absence not proven")
    return fixture_summary(m["builderImageID"],digest(encode(m)))


def fixture_summary(image_id,material_sha):
    return {"classification":"exact public upstream Go test fixture, not a repository/service credential","rawSecretFindings":1,"unresolvedSecrets":0,"path":FIXTURE,"rule":"private-key","severity":"HIGH","fixtureSHA256":FIXTURE_SHA,"testSourceSHA256":TEST_SHA,"builderImageID":image_id,"materialSHA256":material_sha}


def verify_tool_binary_scan(report):
    for path in TOOLS.values():
        rows=[r for r in report.get("Results",[]) if r.get("Class")=="lang-pkgs" and r.get("Type")=="gobinary" and r.get("Target","").lstrip("/")==path.lstrip("/")]
        need(len(rows)==1 and any(p.get("Name")=="stdlib" and p.get("Version")=="v1.27.5" for p in rows[0].get("Packages",[])),"actual Go tool executable inventory incomplete")


def clean_summary(name,value):
    if value.get("vulnerabilities")!=0 or value.get("failedMisconfigurations")!=0:return False
    extra=("publicTestFixtureDisposition","goToolVendorAdvisories","goToolMaterialSHA256")
    if name!=ident.BUILD:return value.get("secrets")==0 and not any(k in value for k in extra)
    v=value.get("goToolVendorAdvisories",{});h=value.get("goToolMaterialSHA256","");secret=value.get("secrets");proof=value.get("publicTestFixtureDisposition")
    if not (isinstance(h,str) and HEX.fullmatch(h) and v.get("coordinates")==14 and v.get("knownFindings")==0 and v.get("unresolvedFindings")==0 and v.get("rawFindingCoordinates")==[] and HEX.fullmatch(v.get("rawSHA256",""))):return False
    if secret==0:return proof is None
    image=value.get("imageID","")
    return secret==1 and bool(DIGEST.fullmatch(image)) and proof==fixture_summary(image,h)
