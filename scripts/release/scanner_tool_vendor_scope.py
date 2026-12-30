"""Exact, reviewed Go tool scope; a single internal verification risk remains unfixed.

The public OSV query is retained unchanged. This is not a generic advisory
exception and does not waive a product, tool, source, or other scan finding.
"""
import base64
import datetime
import json
from pathlib import Path

import scanner_identity as ident
import scanner_module_audit as audit
import scanner_tool_materials as tm

POLICY_SHA = "9f98c41e9b8167aaf6f2a9dacc7c7c1f2a4c7da6befbb4b55ad92af64e9bab58"
FORMAL = {"api", "db", "web"}
RISK_ID = "GO-2026-5970"


def policy():
    raw = Path(__file__).with_name("go_vendor_scope.json").read_bytes()
    tm.need(tm.digest(raw) == POLICY_SHA, "reviewed public tool scope data changed")
    p = json.loads(raw)
    rows = p["entries"]
    tm.need(p["schema"] == 1 and len(rows) == len({r["id"] for r in rows}) == 19,
            "exact public tool scope must contain nineteen distinct records")
    counts = {decision: sum(r["decision"] == decision for r in rows) for decision in {r["decision"] for r in rows}}
    tm.need(counts == {"not-materialized-old-vendor-package":7, "official-go-backport":4,
                      "official-stdlib-backport-no-old-http2-root":6,
                      "official-go-unicode17-actual-selection":1, "accepted-risk-not-fixed":1}
            and next(r for r in rows if r["decision"] == "accepted-risk-not-fixed")["id"] == RISK_ID,
            "reviewed scope classes differ")
    return p


def records(p):
    keys = ("id", "module", "version", "modified", "officialDetailSHA256", "decision")
    return [{k:r[k] for k in keys} for r in p["entries"]]


def original_coordinates(p):
    return sorted([[r["module"],r["version"],r["id"]] for r in p["entries"]])


def exact_current_query(rows, payload, p):
    raw = tm.vendor_advisory(rows,payload)
    tm.need(raw["coordinates"] == 14 and raw["coordinateSHA256"]==p["vendorCoordinateSHA256"] and raw["knownFindings"] == 19 and
            raw["rawFindingCoordinates"] == original_coordinates(p), "new or changed actual Go tool advisory")
    # All 14 queries are one complete, authenticated response. Pin current
    # provider querybatch timestamps, NOT the differing detail-endpoint wire format.
    data = json.loads(payload)
    tm.need(len(data["pages"]) == 1, "changed Go tool advisory response scope")
    page = data["pages"][0]
    result = json.loads(base64.b64decode(page["responseBase64"],validate=True))["results"]
    expected = {(r["module"],r["version"],r["id"]):r["modified"] for r in p["entries"]}
    actual = {}
    for (module,version), row in zip(rows,result,strict=True):
        for value in row.get("vulns",[]):
            key=(module,version,value["id"])
            tm.need(key not in actual, "repeated Go tool advisory")
            actual[key]=value["modified"]
    tm.need(actual == expected, "Go tool advisory version or official modified identity differs")
    return raw


def graph_scope(graph,p):
    targets=graph["targets"]
    tm.need(set(targets)==set(p["graph"]),"candidate graph scope differs")
    tm.need({n:{k:v[k] for k in ("recipeSHA256","dependsOn")} for n,v in targets.items()}==p["graph"],
            "reviewed formal/auxiliary dependency graph or recipe changed")
    tm.need(all(tm.DIGEST.fullmatch(v["imageID"]) for v in targets.values()),"actual graph image identity missing")


def formal_scope(material,graph,formal_raw,p):
    tm.need(set(formal_raw)==FORMAL,"formal runtime scan scope incomplete")
    bindings={}
    for name in sorted(FORMAL):
        body,event_raw=formal_raw[name]
        report,event=json.loads(body),json.loads(event_raw)
        absence=material["absentIn"][name]
        identity=graph["targets"][name]["imageID"]
        tm.need(absence.get("formalToolPathsAbsent") is True and
                {k:absence[k] for k in ("rootfsEntries","rootfsMetadataSHA256")}==p["formalRootfs"][name],
                "current formal rootfs identity or Go-tool absence differs")
        tm.need(event.get("target")==name and type(event.get("status")) is int and event["status"]==0 and event.get("imageID")==identity==absence["imageID"]
                ==report.get("Metadata",{}).get("ImageID") and event.get("reportSHA256")==tm.digest(body)
                and tm.HEX.fullmatch(event.get("archiveSHA256","")),"actual formal image scan identity differs")
        tm.need(report.get("SchemaVersion")==2 and report.get("ArtifactType")=="container_image" and
                report.get("Trivy",{}).get("Version")=="0.77.0","actual formal scan schema differs")
        results=report["Results"]
        tm.need(bool(results) and any(v.get("Class")=="os-pkgs" for v in results) and
                all(isinstance(v.get("Target"),str) and v["Target"] and v.get("Class") in {"os-pkgs","lang-pkgs","config","secret"} and not v.get("Vulnerabilities") and not v.get("Secrets") and not any(a.get("Status")=="FAIL" for a in v.get("Misconfigurations") or [])
                    and v.get("Type")!="gobinary" for v in results),"formal runtime has unhandled finding or Go binary")
        bindings[name]={"imageID":identity,"reportSHA256":tm.digest(body),"archiveSHA256":event["archiveSHA256"],
                        "formalToolPathsAbsent":True,"goBinaryRecords":0,**p["formalRootfs"][name]}
    return bindings


def actual_roles(material,graph,provenance,scanner,p):
    rows=tm.validate_materials(material,graph,provenance)
    graph_scope(graph,p)
    tm.need((material["officialDistributionSHA256"],material["officialGoTag"],tm.digest(tm.encode(material["toolGraphs"])),
             tm.digest(tm.encode(material["roles"])))==(p["archiveSHA256"],p["officialGoTag"],p["toolGraphSHA256"],p["toolRolesSHA256"]),
             "exact official vendor tree or actual role baseline changed")
    tm.need(scanner["binarySHA256"]==p["scannerBinarySHA256"] and scanner["moduleAdvisories"]["unresolvedFindings"]==0 and
            all(tm.digest(provenance[n])==h==scanner["files"][n] for n,h in p["provenanceSHA256"].items()),
            "actual rebuilt scanner binary, module scope or compiled/test material differs")
    compiled=set(provenance["compiled-packages.txt"].decode().splitlines())
    records=ident.json_stream(provenance["test-packages.json"])
    tested={r["ImportPath"].split(" ",1)[0] for r in records}
    tool={k:set(tm.tool_role_paths(k,v)) for k,v in material["toolGraphs"].items()}
    deps={}
    for line in provenance["build-info.txt"].decode().splitlines():
        parts=line.split("\t")
        if len(parts)>=4 and parts[1]=="dep" and parts[2] in p["externalVersions"]:
            tm.need(parts[2] not in deps,"duplicate linked external module")
            deps[parts[2]]=parts[3]
    tm.need(deps==p["externalVersions"],"external linked modules changed; do not confuse vendored and external copies")
    vendor_graphs=list(tool.values())+[compiled,tested]
    for entry in p["entries"]:
        if entry["decision"]=="not-materialized-old-vendor-package":
            name=entry["missingPackage"]
            tm.need(p["officialVendorPackageFileCounts"][name]==[0,0] and not any(
                    path==prefix+name or path.startswith(prefix+name+"/") for graph_paths in vendor_graphs
                    for path in graph_paths for prefix in ("vendor/","cmd/vendor/")),"previously absent vendor package now materialized/used")
    tm.need(p["officialExternalHttp2Files"]==["hpack/encode.go","hpack/hpack.go","hpack/huffman.go","hpack/static_table.go","hpack/tables.go"] and
            all("vendor/golang.org/x/net/http2" not in paths and "cmd/vendor/golang.org/x/net/http2" not in paths for paths in vendor_graphs),
            "old standalone vendor HTTP2 root changed")
    # These are actual public package roles, not whole-module absence assertions.
    tm.need({"cmd/vendor/golang.org/x/mod/sumdb","cmd/vendor/golang.org/x/mod/sumdb/tlog"}<=tool["cmd/go"],"Go sumdb role changed")
    for paths in (tool["cmd/go"],compiled,tested):
        tm.need({"vendor/golang.org/x/net/dns/dnsmessage","vendor/golang.org/x/net/idna","net/http","net/http/internal/http2",
                 "vendor/golang.org/x/text/unicode/norm"}<=paths,"actual Go network or unresolved normalization role changed")
    idna=[r for r in records if r["ImportPath"]=="vendor/golang.org/x/net/idna"]
    tm.need(len(idna)==1 and "tables17.0.0.go" in idna[0].get("GoFiles",[]) and "tables15.0.0.go" not in idna[0].get("GoFiles",[])
            and "tables15.0.0.go" in idna[0].get("IgnoredGoFiles",[]),"actual Unicode17 vendor selection missing")
    return rows


def review(material,graph,provenance,scanner,payload,formal_raw):
    p=policy()
    rows=actual_roles(material,graph,provenance,scanner,p)
    raw=exact_current_query(rows,payload,p)
    bindings=formal_scope(material,graph,formal_raw,p)
    all_records=records(p)
    # The exception is the owner's explicit, exact, unfixed internal Go risk.
    # No unresolved other item and no scope change can become an acceptance.
    return raw | {"policySHA256":POLICY_SHA,"materialSHA256":tm.digest(tm.encode(material)),
                  "scannerBuilderImageID":material["builderImageID"],"scannerRuntimeImageID":graph["targets"][ident.RUNTIME]["imageID"],
                  "scannerBinarySHA256":p["scannerBinarySHA256"],"formalBindings":bindings,
                  "resolvedOrNotApplicableFindings":18,"unremediatedFindings":1,"acceptedRiskFindings":1,"unresolvedFindings":0,
                  "scopeDispositions":[r for r in all_records if r["id"]!=RISK_ID],
                  "acceptedRisks":[r | {"actualRemediation":"not-fixed","scope":"internal-build-and-release-verification-only","ownerApproved":True} for r in all_records if r["id"]==RISK_ID]}


def validate_summary(v,material_sha,builder_image):
    p=policy(); all_records=records(p)
    keys={"endpoint","coordinates","coordinateSHA256","responsePages","knownFindings","checkedAt","rawSHA256","rawFindingCoordinates","unresolvedFindings","policySHA256","materialSHA256","scannerBuilderImageID","scannerRuntimeImageID","scannerBinarySHA256","formalBindings","resolvedOrNotApplicableFindings","unremediatedFindings","acceptedRiskFindings","scopeDispositions","acceptedRisks"}
    tm.need(set(v)==keys and v["endpoint"]==audit.ENDPOINT and v["coordinateSHA256"]==p["vendorCoordinateSHA256"] and v["responsePages"]==1 and all(type(v[k]) is int for k in ("coordinates","responsePages","knownFindings","resolvedOrNotApplicableFindings","unremediatedFindings","acceptedRiskFindings","unresolvedFindings")),"reviewed summary coverage differs")
    tm.need(datetime.datetime.fromisoformat(v["checkedAt"]).utcoffset()==datetime.timedelta(0),"current advisory UTC timestamp missing")
    tm.need(v["coordinates"]==14 and v["knownFindings"]==19 and v["rawFindingCoordinates"]==original_coordinates(p) and
            (v["resolvedOrNotApplicableFindings"],v["unremediatedFindings"],v["acceptedRiskFindings"],v["unresolvedFindings"])==(18,1,1,0),
            "raw/treated/accepted/unresolved Go tool counts differ")
    tm.need(v["policySHA256"]==POLICY_SHA and v["materialSHA256"]==material_sha and tm.HEX.fullmatch(material_sha) and
            v["scannerBuilderImageID"]==builder_image and tm.DIGEST.fullmatch(builder_image) and
            tm.DIGEST.fullmatch(v["scannerRuntimeImageID"]) and v["scannerBinarySHA256"]==p["scannerBinarySHA256"] and
            tm.HEX.fullmatch(v["rawSHA256"]),"reviewed exact scanner material identity differs")
    tm.need(v["scopeDispositions"]==[r for r in all_records if r["id"]!=RISK_ID] and v["acceptedRisks"]==
            [r | {"actualRemediation":"not-fixed","scope":"internal-build-and-release-verification-only","ownerApproved":True} for r in all_records if r["id"]==RISK_ID],
            "current reviewed risk scope or official advisory identities differ")
    tm.need(set(v["formalBindings"])==FORMAL,"formal runtime bindings incomplete")
    for name,proof in v["formalBindings"].items():
        tm.need(set(proof)=={"imageID","reportSHA256","archiveSHA256","formalToolPathsAbsent","goBinaryRecords","rootfsEntries","rootfsMetadataSHA256"} and
                proof["formalToolPathsAbsent"] is True and type(proof["goBinaryRecords"]) is int and proof["goBinaryRecords"]==0 and
                {k:proof[k] for k in ("rootfsEntries","rootfsMetadataSHA256")}==p["formalRootfs"][name] and
                tm.DIGEST.fullmatch(proof["imageID"]) and all(tm.HEX.fullmatch(proof[k]) for k in ("reportSHA256","archiveSHA256")),"formal scoped proof differs")


def validate_delivery(v,graph,scans,tools):
    graph_scope(graph,policy())
    validate_summary(v,tools[ident.BUILD]["goToolMaterialSHA256"],tools[ident.BUILD]["imageID"])
    tm.need(v["scannerRuntimeImageID"]==tools[ident.RUNTIME]["imageID"]==graph["targets"][ident.RUNTIME]["imageID"],"auxiliary scanner runtime identity differs")
    for name in (ident.BUILD,ident.RUNTIME):
        inventory=tools[name]["binaryInventory"]
        tm.need({k:inventory[k] for k in ("packages","packageCoordinatesSHA256")}==policy()["scannerBinaryInventory"],"actual linked scanner binary scan coverage changed")
    for name,proof in v["formalBindings"].items():
        tm.need(all(proof[k]==scans[name][k] for k in ("imageID","reportSHA256","archiveSHA256")) and
                proof["imageID"]==graph["targets"][name]["imageID"],"formal scan substituted after exact risk review")
