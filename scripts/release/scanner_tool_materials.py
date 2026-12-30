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
TREE_COMMITMENTS = {'bin': {'bytes': 20449018,
         'entries': 3,
         'files': 2,
         'treeSHA256': '7ed6e6fa2f7699a20973fc48b98fd7719c86f3dc388ea07697cea4f21d0918bf'},
 'pkg/tool/linux_amd64': {'bytes': 72464398,
                          'entries': 9,
                          'files': 8,
                          'treeSHA256': '626c94d275fb0952cfa393f567fdd4d89f17d9594f5f91cd14ee1b58494b067b'},
 'src/cmd/vendor': {'bytes': 16797895,
                    'entries': 1023,
                    'files': 854,
                    'treeSHA256': 'cdf076bd4f6e554ad81e9ef18b091e6c89587126e7404d3f12fd5bb60ee84135'},
 'src/vendor': {'bytes': 2906572,
                'entries': 270,
                'files': 231,
                'treeSHA256': '930dc49118e53474c011e53fe23fa7b1d868930c60e1e8151786fc3a7eea2d06'}}
OFFICIAL_BINARY_PATHS = {'/opt/go/bin/go': '309fc42328fbde1e2e57f9f464c0114f7c2a87cd9096c054ea7fb258894168c9',
 '/opt/go/bin/gofmt': 'f7aa8d469e56387fe3d19ade36082525ddef397d8063da6fd6c4fd97e86728e1',
 '/opt/go/pkg/tool/linux_amd64/asm': '537c9a6a0b5a58ca8acbdcd4d7a1616ddd2b634177d2309ca5629e49efcaae28',
 '/opt/go/pkg/tool/linux_amd64/cgo': '9f55b73a8089bda2c94dce6396854ec261e58af2fe6549e72e6900775fed77eb',
 '/opt/go/pkg/tool/linux_amd64/compile': '328e7d5a1f90e7d90b553255c1e45ba4196254b2b5fccab2f07bfb5f981faf1f',
 '/opt/go/pkg/tool/linux_amd64/cover': 'd64e6b327156f9de51171a86fc485e5870a1ad1ff528027235e38e8bbcdb75a5',
 '/opt/go/pkg/tool/linux_amd64/fix': '09d9caeb902e6e0ee1d77a930816c28d39e3c68272006da1f239a11a8510361d',
 '/opt/go/pkg/tool/linux_amd64/link': 'b35d073f663d2f22df27e689cebffde722b8df191865efd4e5df0afa3ac9ed6d',
 '/opt/go/pkg/tool/linux_amd64/preprofile': 'ce86cb3e397e8182c87bd0c0c31bf2abf6791c6f48704803a5b5334880506c97',
 '/opt/go/pkg/tool/linux_amd64/vet': 'c17d9b33e05521e349d39997b6c17bd58a76e79fbc03caf26dd5bdc88a758c22'}
OFFICIAL_BINARIES = {name: OFFICIAL_BINARY_PATHS[path] for name,path in TOOLS.items()}
ABSENCE_METHOD = "immutable-stopped-container-export-metadata"
ABSENT = {"api", "db", "web", ident.RUNTIME}
FORMAL = ABSENT - {ident.RUNTIME}
FORMAL_TOOL_PATHS = ("opt/go", "opt/scanner", "usr/local/go", "usr/local/bin/trivy", "usr/bin/go", "usr/bin/trivy")
HEX = re.compile(r"[a-f0-9]{64}\Z")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
IMPORT = re.compile(r"[A-Za-z0-9._~+/-]{1,500}\Z")


def need(ok, text):
    if not ok: raise ValueError(text)


def digest(raw): return hashlib.sha256(raw).hexdigest()


def encode(data): return json.dumps(data,sort_keys=True,separators=(",",":")).encode()


def canonical_tree(raw):
    """Canonical commitment to actual file/dir tree, without exporting file contents."""
    parts=raw.decode("ascii").split("\0")
    need(parts[-1:]==[""] and (len(parts)-1)%5==0,"incomplete actual tree records")
    records={}
    for i in range(0,len(parts)-1,5):
        path,kind,mode,size,sha=parts[i:i+5]
        need((path=="." or IMPORT.fullmatch(path) and all(x not in {"",".",".."} for x in path.split("/"))) and path not in records,"invalid or duplicate actual tree path")
        need(kind in {"dir","file"} and re.fullmatch(r"(?:0|[1-7][0-7]{0,3})",mode) and re.fullmatch(r"(?:0|[1-9][0-9]*)",size),"invalid actual tree metadata")
        n=int(size)
        need((kind=="dir" and n==0 and sha=="") or (kind=="file" and HEX.fullmatch(sha)),"invalid actual tree file identity")
        records[path]={"path":path,"type":kind,"mode":mode,"bytes":n,"sha256":sha}
    need("." in records and records["."]["type"]=="dir","actual tree root missing")
    for path in records:
        if path==".":continue
        parent=path.rpartition("/")[0] or "."
        need(records.get(parent,{}).get("type")=="dir","actual tree directory ancestry missing")
    rows=[records[k] for k in sorted(records)]
    files=[r for r in rows if r["type"]=="file"]
    return {"entries":len(rows),"files":len(files),"bytes":sum(r["bytes"] for r in files),"treeSHA256":digest(encode(rows))},{r["path"]:r["sha256"] for r in files}


def validate_tree_identity(trees,binaries):
    need(trees==TREE_COMMITMENTS,"actual Go tool/vendor tree differs from verified official archive")
    need(binaries==OFFICIAL_BINARIES,"actual Go tool executables differ from verified official archive")


def rootfs_absence(archive, *, formal=False):
    """Examine tar headers only, never extract or return file payloads."""
    headers={}
    for member in archive:
        name=member.name
        if name.startswith("./"):name=name[2:]
        if name in {"","."}:
            need(member.isdir() and "." not in headers,"unexpected tar root")
            name="."
        else:
            need(not name.startswith("/") and all(x not in {"",".",".."} for x in name.split("/")) and not any(ord(c)<32 for c in name),"noncanonical rootfs header")
        need(name not in headers,"duplicate rootfs header")
        headers[name]={"path":name,"kind":member.type.hex(),"dir":member.isdir(),"mode":member.mode&0o7777,"bytes":member.size}
    need(any(k!="." for k in headers),"empty exported rootfs")
    targets=(FIXTURE.lstrip("/"),TEST.lstrip("/"))+(FORMAL_TOOL_PATHS if formal else ())
    for target in targets:
        need(target not in headers,"public test source exists in runtime image")
        components=target.split("/")
        missing=False
        for i in range(1,len(components)):
            parent="/".join(components[:i])
            entry=headers.get(parent)
            if entry is None:
                need(not any(k.startswith(parent+"/") for k in headers),"runtime missing directory has descendants")
                missing=True
            else:need(not missing and entry["dir"],"runtime target ancestry is not an actual directory")
        need(not any(k.startswith(target+"/") for k in headers),"runtime target has descendant headers")
    proof={"method":ABSENCE_METHOD,"rootfsEntries":len(headers),"rootfsMetadataSHA256":digest(encode([headers[k] for k in sorted(headers)]))}
    if formal:proof["formalToolPathsAbsent"]=True
    return proof


def validate_absence(absent,graph=None):
    need(set(absent)==ABSENT,"actual runtime absence scope differs")
    for name,entry in absent.items():
        keys={"imageID","absent","method","rootfsEntries","rootfsMetadataSHA256"}
        # Older failure originals may be inspected, but only the new reviewed
        # scope accepts a current formalToolPathsAbsent proof for every formal image.
        need((set(entry)==keys or (name in FORMAL and set(entry)==keys|{"formalToolPathsAbsent"} and entry["formalToolPathsAbsent"] is True)) and entry["absent"] is True and entry["method"]==ABSENCE_METHOD and type(entry["rootfsEntries"]) is int and entry["rootfsEntries"]>0 and HEX.fullmatch(entry["rootfsMetadataSHA256"]) and DIGEST.fullmatch(entry["imageID"]),"actual runtime nonexistence not proven")
        if graph is not None:need(entry["imageID"]==graph["targets"][name]["imageID"],"runtime absence image differs")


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


def tool_role_paths(name, paths):
    # Go 1.27.5 cmd/go/internal/load/pkg.go Package.Desc (ForMain), and
    # cmd/go/internal/list/list.go rewrite the import path for PGO-specific
    # main-package variants. The actual compiler graph contains the exact
    # " [cmd/compile]" suffix. Keep that raw graph in the receipt; strip
    # only this supported variant when attributing the physical module.
    need(name in TOOLS and isinstance(paths,list) and len(paths)>10 and all(isinstance(p,str) for p in paths) and paths==sorted(set(paths)),"invalid actual Go tool source dependency graph")
    normalized=[]
    for path in paths:
        if IMPORT.fullmatch(path):
            normalized.append(path)
            continue
        suffix=" [cmd/compile]"
        need(name=="cmd/compile" and path.endswith(suffix),"unexpected actual Go tool dependency variant")
        base=path.removesuffix(suffix)
        need(bool(IMPORT.fullmatch(base)),"unexpected actual compiler dependency base path")
        normalized.append(base)
    need(len(normalized)==len(set(normalized)),"ambiguous repeated actual Go tool dependency identity")
    return normalized


def roles(manifests, graphs, raw):
    rows,groups=vendor_rows(manifests)
    need(set(graphs)==set(TOOLS),"actual Go tool source graphs missing")
    normalized={name:tool_role_paths(name,paths) for name,paths in graphs.items()}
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
    tools={name:own(paths) for name,paths in normalized.items()}
    return [{"module":p,"version":v,"physicalVendorManifests":[k for k,r in groups.items() if (p,v) in r],"actualToolSourceGraph":[k for k,r in sorted(tools.items()) if (p,v) in r],"scannerCompilePackages":(p,v) in compiled,"scannerTestPackages":(p,v) in tested} for p,v in rows]


def validate_materials(m,graph,raw):
    need(set(m)=={"source","definitionSHA256","metadataSHA256","builderImageID","officialDistributionSHA256","officialGoTag","goVersion","fixture","testSource","absentIn","vendorManifests","toolGraphs","toolBinarySHA256","toolTreeCommitments","roles"},"material scope differs")
    need((m["source"],m["definitionSHA256"],m["metadataSHA256"],m["builderImageID"])==(graph["sourceCommit"],graph["definitionSHA256"],graph["metadataSHA256"],graph["targets"][ident.BUILD]["imageID"]),"same actual stage binding differs")
    need(m["officialDistributionSHA256"]==GO_SHA and m["officialGoTag"]==GO_TAG and m["goVersion"]=="go version go1.27.5 linux/amd64","official tool identity differs")
    need(m["fixture"]=={"path":FIXTURE,"bytes":227,"sha256":FIXTURE_SHA} and m["testSource"]=={"path":TEST,"bytes":7405,"sha256":TEST_SHA},"actual public test fixture bytes differ")
    validate_absence(m["absentIn"],graph)
    validate_tree_identity(m["toolTreeCommitments"],m["toolBinarySHA256"])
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
    validate_absence(m["absentIn"])
    validate_tree_identity(m["toolTreeCommitments"],m["toolBinarySHA256"])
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
    # No count-only or blanket zero shortcut for this known Go distribution.
    from scanner_tool_vendor_scope import validate_summary
    try:validate_summary(v,h,value.get("imageID",""))
    except (KeyError,TypeError,ValueError,AttributeError):return False
    if secret==0:return proof is None
    image=value.get("imageID","")
    return secret==1 and bool(DIGEST.fullmatch(image)) and proof==fixture_summary(image,h)
