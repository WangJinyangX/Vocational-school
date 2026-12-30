"""Synthetic contract tests only: no key values, Docker or network use."""
import base64
import hashlib
import json
import io
import tarfile
import unittest
from unittest.mock import patch

import scanner_tool_materials as tm
import scanner_identity as ident
import scanner_module_audit as audit
import scanner_tool_vendor_scope as scope


def absence_fixture(image):
    return {"imageID":image,"absent":True,"method":tm.ABSENCE_METHOD,"rootfsEntries":2,"rootfsMetadataSHA256":"b"*64}


def material_fixture(graph,raw):
    names=["golang.org/x/f"+str(i) for i in range(14)]
    lists={"stdlib":names[:4],"cmd":names[:2]+names[4:]}
    payloads={k:("\n".join("# "+name+" v1.0.0" for name in v)+"\n").encode() for k,v in lists.items()}
    pins={k:(tm.VENDORS[k][0],len(raw),tm.digest(raw)) for k,raw in payloads.items()}
    m={"source":graph["sourceCommit"],"definitionSHA256":graph["definitionSHA256"],"metadataSHA256":graph["metadataSHA256"],"builderImageID":graph["targets"][ident.BUILD]["imageID"],"officialDistributionSHA256":tm.GO_SHA,"officialGoTag":tm.GO_TAG,"goVersion":"go version go1.27.5 linux/amd64","fixture":{"path":tm.FIXTURE,"bytes":227,"sha256":tm.FIXTURE_SHA},"testSource":{"path":tm.TEST,"bytes":7405,"sha256":tm.TEST_SHA},"absentIn":{k:absence_fixture(graph["targets"][k]["imageID"]) for k in tm.ABSENT},"vendorManifests":{k:base64.b64encode(v).decode() for k,v in payloads.items()},"toolGraphs":{k:sorted(["internal/fixture"+str(i) for i in range(18)]+["cmd/vendor/"+names[0]+"/sub"]) for k in tm.TOOLS},"toolBinarySHA256":dict(tm.OFFICIAL_BINARIES),"toolTreeCommitments":tm.TREE_COMMITMENTS.copy()}
    with patch.dict(tm.VENDORS,pins,clear=True):m["roles"]=tm.roles(m["vendorManifests"],m["toolGraphs"],raw);rows=tm.validate_materials(m,graph,raw)
    return m,pins,rows


def vendor_response(rows, finding=False):
    queries=audit.queries(rows,"Go");results=[{} for _ in rows]
    if finding:results[0]={"vulns":[{"id":"SYNTHETIC-TOOL-ALERT","modified":"2026-01-01T00:00:00Z"}]}
    return tm.encode({"endpoint":audit.ENDPOINT,"batchSize":audit.BATCH,"coordinateSHA256":ident.coordinate_digest(rows),"checkedAt":"2026-01-01T00:00:00+00:00","pages":[{"queries":queries,"responseBase64":base64.b64encode(tm.encode({"results":results})).decode()}]})


def scope_summary_fixture(material_sha,image,scans=None,runtime_image=None):
    # Hypothetical correctly shaped receipt; never treat these test values as
    # actual physical reports or as authorization to skip current verification.
    p=scope.policy(); records=scope.records(p)
    if scans is None:scans={n:{"imageID":image,"reportSHA256":"a"*64,"archiveSHA256":"b"*64} for n in scope.FORMAL}
    return {"endpoint":audit.ENDPOINT,"coordinates":14,"coordinateSHA256":p["vendorCoordinateSHA256"],"responsePages":1,
            "knownFindings":19,"checkedAt":"2026-01-01T00:00:00+00:00","rawSHA256":"c"*64,"rawFindingCoordinates":scope.original_coordinates(p),
            "unresolvedFindings":0,"policySHA256":scope.POLICY_SHA,"materialSHA256":material_sha,"scannerBuilderImageID":image,
            "scannerRuntimeImageID":runtime_image or image,"scannerBinarySHA256":p["scannerBinarySHA256"],"resolvedOrNotApplicableFindings":18,
            "unremediatedFindings":1,"acceptedRiskFindings":1,"scopeDispositions":[x for x in records if x["id"]!=scope.RISK_ID],
            "acceptedRisks":[x | {"actualRemediation":"not-fixed","scope":"internal-build-and-release-verification-only","ownerApproved":True} for x in records if x["id"]==scope.RISK_ID],
            "formalBindings":{n:{**{k:scans[n][k] for k in ("imageID","reportSHA256","archiveSHA256")},"formalToolPathsAbsent":True,"goBinaryRecords":0,**p["formalRootfs"][n]} for n in scope.FORMAL}}


class Materials(unittest.TestCase):
    def setUp(self):
        self.image="sha256:"+"a"*64
        self.graph={"sourceCommit":"a"*40,"definitionSHA256":"a"*64,"metadataSHA256":"b"*64,"targets":{k:{"imageID":self.image} for k in tm.ABSENT|{ident.BUILD}}}
        self.raw={"compiled-packages.txt":b"internal/fixture\n","test-packages.json":b'{"ImportPath":"internal/fixture"}'}
        self.m,self.pins,self.rows=material_fixture(self.graph,self.raw)
        self.report={"Metadata":{"ImageID":self.image},"Results":[{"Target":tm.FIXTURE,"Class":"secret","Secrets":[{"RuleID":"private-key","Category":"AsymmetricPrivateKey","Severity":"HIGH"}]}]}
    def test_exact_public_fixture_only(self):
        disp=tm.fixture_disposition(self.report,self.m)
        self.assertEqual((disp["rawSecretFindings"],disp["unresolvedSecrets"]),(1,0))
        for key,value in (("Target","/not-this-public-test.pem"),("Class","other")):
            bad={**self.report,"Results":[{**self.report["Results"][0],key:value}]}
            with self.assertRaises(ValueError):tm.fixture_disposition(bad,self.m)
        for bad in ({**self.report,"Results":[*self.report["Results"],*self.report["Results"]]}, {**self.report,"Metadata":{"ImageID":"sha256:"+"b"*64}}):
            with self.assertRaises(ValueError):tm.fixture_disposition(bad,self.m)
        for bad in ({**self.m,"fixture":{**self.m["fixture"],"sha256":"f"*64}}, {**self.m,"absentIn":{}}, {**self.m,"testSource":{**self.m["testSource"],"sha256":"f"*64}}):
            with self.assertRaises(ValueError):tm.fixture_disposition(self.report,bad)
        self.assertIsNone(tm.fixture_disposition({**self.report,"Results":[]},self.m))
    def test_actual_vendor_identity_and_all_original_findings_retained(self):
        with patch.dict(tm.VENDORS,self.pins,clear=True):
            self.assertEqual(tm.validate_materials(self.m,self.graph,self.raw),self.rows)
            for bad in ({**self.m,"vendorManifests":{}},{**self.m,"roles":[]},{**self.m,"toolBinarySHA256":{}},{**self.m,"builderImageID":"sha256:"+"b"*64}):
                with self.assertRaises(ValueError):tm.validate_materials(bad,self.graph,self.raw)
        self.assertEqual(len(self.rows),14)
        self.assertEqual(tm.vendor_advisory(self.rows,vendor_response(self.rows))["unresolvedFindings"],0)
        v=tm.vendor_advisory(self.rows,vendor_response(self.rows,True));self.assertEqual((v["knownFindings"],v["unresolvedFindings"]),(1,1));self.assertEqual(len(v["rawFindingCoordinates"]),1)
    def test_actual_complete_tree_not_just_manifest_or_binary_digest_shape(self):
        def packet(rows):return ("\0".join(v for row in rows for v in row)+"\0").encode()
        original=[(".","dir","755","0",""),("modules.txt","file","644","10","a"*64),("impl.go","file","644","20","b"*64)]
        expected,files=tm.canonical_tree(packet(original))
        self.assertEqual(files["modules.txt"],"a"*64)
        for changed in (
            original+[("extra.go","file","644","1","c"*64)],
            original[:-1],
            original[:-1]+[("impl.go","file","644","20","f"*64)],
            original[:-1]+[("impl.go","file","755","20","b"*64)],
        ):
            actual,_=tm.canonical_tree(packet(changed))
            self.assertNotEqual(actual,expected)
            with patch.dict(tm.TREE_COMMITMENTS,{"src/vendor":expected},clear=True),self.assertRaises(ValueError):
                tm.validate_tree_identity({"src/vendor":actual},tm.OFFICIAL_BINARIES)
        for invalid in (
            original+[original[1]],
            original+[("../outside","file","644","1","a"*64)],
            original+[("missing/child","file","644","1","a"*64)],
            original+[("link","symlink","777","0","")],
        ):
            with self.assertRaises(ValueError):tm.canonical_tree(packet(invalid))
        with self.assertRaises(ValueError):tm.validate_tree_identity(tm.TREE_COMMITMENTS,{**tm.OFFICIAL_BINARIES,"cmd/go":"f"*64})
        wrong=dict(self.m);wrong["absentIn"]={**self.m["absentIn"],"api":{"imageID":self.image,"absent":True}}
        with self.assertRaises(ValueError):tm.fixture_disposition(self.report,wrong)

    def test_exact_compiler_for_main_variant_preserves_raw_graph_and_roles(self):
        # Actual official cross-target observation: cmd/compile reports 230
        # specialized imports with the ForMain display suffix. This fixture
        # models that shape, not the official graph or a Linux candidate.
        suffix=" [cmd/compile]"
        target="cmd/vendor/golang.org/x/f0/sub"
        plain=sorted([target]+["internal/public_fixture"+str(i).zfill(3) for i in range(229)])
        variants=[path+suffix for path in plain]
        self.assertEqual(tm.tool_role_paths("cmd/compile",variants),plain)
        graphs={**self.m["toolGraphs"],"cmd/compile":variants}
        with patch.dict(tm.VENDORS,self.pins,clear=True):
            before=tm.encode(graphs)
            role=tm.roles(self.m["vendorManifests"],graphs,self.raw)
            self.assertEqual(tm.encode(graphs),before)
            self.assertIn("cmd/compile",next(x for x in role if x["module"]=="golang.org/x/f0")["actualToolSourceGraph"])
            self.assertEqual(len(role),14)
        for name,paths in (
            ("cmd/asm",variants),
            ("cmd/compile",sorted(variants[:-1]+[plain[-1]+" [cmd/go]"])),
            ("cmd/compile",sorted(variants[:-1]+[plain[-1]+" [cmd/compile.test]"])),
            ("cmd/compile",sorted(variants[:-1]+[" [cmd/compile]"])),
            ("cmd/compile",sorted(variants[:-1]+[plain[-1]+"  [cmd/compile]"])),
            ("cmd/compile",sorted(variants+[plain[0]])),
            ("cmd/compile",sorted(variants+[variants[0]])),
            ("cmd/compile",list(reversed(variants))),
        ):
            with self.subTest(tool=name),self.assertRaises(ValueError):tm.tool_role_paths(name,paths)

    def test_runtime_header_only_proof_rejects_present_alias_duplicate_and_orphans(self):
        def archive(rows):
            buf=io.BytesIO()
            with tarfile.open(fileobj=buf,mode="w") as t:
                for name,kind in rows:
                    item=tarfile.TarInfo(name);item.type=kind
                    if kind==tarfile.SYMTYPE:item.linkname="/synthetic"
                    t.addfile(item)
            buf.seek(0)
            with tarfile.open(fileobj=buf,mode="r|") as t:return tm.rootfs_absence(t)
        d=tarfile.DIRTYPE;f=tarfile.REGTYPE;l=tarfile.SYMTYPE
        self.assertEqual(archive([("opt",d),("etc",d),("etc/other",f)])["rootfsEntries"],3)
        self.assertEqual(archive([("opt",d),("opt/go",d),("opt/go/src",d)])["method"],tm.ABSENCE_METHOD)
        for rows in (
            [], [("opt",l)], [("opt",f)], [("opt",d),("./opt",d)],
            [("opt",d),("opt/go/src",d)], [("opt",d),("opt/go/other",f)],
            [("opt",d),(tm.FIXTURE.lstrip("/"),f)],
            [("opt",d),(tm.TEST.lstrip("/"),l)],
            [("opt",d),(tm.TEST.lstrip("/")+"/child",f)],
            [("../outside",f)], [("/opt",d)],
        ):
            with self.subTest(rows=rows),self.assertRaises(ValueError):archive(rows)

    def test_strict_final_gate_and_actual_go_binary_targets(self):
        r={"Results":[{"Target":p.lstrip("/"),"Class":"lang-pkgs","Type":"gobinary","Packages":[{"Name":"stdlib","Version":"v1.27.5"}]} for p in tm.TOOLS.values()]}
        tm.verify_tool_binary_scan(r)
        with self.assertRaises(ValueError):tm.verify_tool_binary_scan({"Results":r["Results"][:-1]})
        proof=tm.fixture_disposition(self.report,self.m);out={"imageID":self.image,"vulnerabilities":0,"secrets":1,"failedMisconfigurations":0,"publicTestFixtureDisposition":proof,"goToolMaterialSHA256":proof["materialSHA256"],"goToolVendorAdvisories":scope_summary_fixture(proof["materialSHA256"],self.image)}
        self.assertTrue(tm.clean_summary(ident.BUILD,out));self.assertFalse(tm.clean_summary("api",out))
        for bad in ({**out,"goToolVendorAdvisories":tm.vendor_advisory(self.rows,vendor_response(self.rows))},{**out,"goToolVendorAdvisories":tm.vendor_advisory(self.rows,vendor_response(self.rows,True))},{**out,"publicTestFixtureDisposition":None},{**out,"secrets":2},{**out,"goToolMaterialSHA256":"f"*64}):self.assertFalse(tm.clean_summary(ident.BUILD,bad))


    def test_public_vendor_query_exact_current_modified_and_all_raw_retained(self):
        rows=[('github.com/google/pprof','v0.0.0-20260507013755-92041b743c96'),('github.com/ianlancetaylor/demangle','v0.0.0-20250417193237-f615e6bd150b'),('golang.org/x/arch','v0.27.1-0.20260521044007-9c1a596a2c97'),('golang.org/x/build','v0.0.0-20260522210304-d55d0041b921'),('golang.org/x/crypto','v0.52.1-0.20260526024921-9beb694f9766'),('golang.org/x/mod','v0.36.1-0.20261204171627-32bf2f0c693c'),('golang.org/x/net','v0.55.1-0.20261201025511-4a8894ccf416'),('golang.org/x/sync','v0.20.0'),('golang.org/x/sys','v0.45.0'),('golang.org/x/telemetry','v0.0.0-20260519152614-eab6ae52b5e2'),('golang.org/x/term','v0.43.0'),('golang.org/x/text','v0.37.0'),('golang.org/x/tools','v0.45.1-0.20260917185718-3dd9077b8066'),('rsc.io/markdown','v0.0.0-20240306144322-0bf8f97ee8ef')]
        p=scope.policy(); table=p["entries"]
        original=[{"vulns":[{"id":r["id"],"modified":r["modified"]} for r in table if (r["module"],r["version"])==row]} for row in rows]
        def payload(results):
            return tm.encode({"endpoint":audit.ENDPOINT,"batchSize":audit.BATCH,"coordinateSHA256":ident.coordinate_digest(rows),"checkedAt":"2026-01-01T00:00:00+00:00","pages":[{"queries":audit.queries(rows,"Go"),"responseBase64":base64.b64encode(tm.encode({"results":results})).decode()}]})
        good=scope.exact_current_query(rows,payload(original),p)
        self.assertEqual((good["knownFindings"],good["unresolvedFindings"]),(19,19))
        self.assertEqual(good["rawFindingCoordinates"],scope.original_coordinates(p))
        j=next(i for i,x in enumerate(original) if x["vulns"])
        for mutation in ('new-id','missing-id','changed-modified','duplicate-id','zero'):
            bad=json.loads(json.dumps(original)); data=bad[j]["vulns"]
            if mutation=='new-id':data[0]["id"]='GO-2026-99999'
            elif mutation=='missing-id':data.pop()
            elif mutation=='changed-modified':data[0]["modified"]='2026-01-02T00:00:00Z'
            elif mutation=='duplicate-id':data.append(dict(data[0]))
            else:bad=[{} for _ in rows]
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):scope.exact_current_query(rows,payload(bad),p)

    def test_exact_internal_risk_summary_does_not_allow_arbitrary_zero_or_scope_change(self):
        h='a'*64; image='sha256:'+h; good=scope_summary_fixture(h,image)
        scope.validate_summary(good,h,image)
        for key,value in (("knownFindings",0),("unremediatedFindings",0),("acceptedRiskFindings",True),("resolvedOrNotApplicableFindings",19),("rawFindingCoordinates",[]),("policySHA256","0"*64),("scannerBinarySHA256","0"*64),("coordinateSHA256","0"*64)):
            with self.subTest(key=key),self.assertRaises(ValueError):scope.validate_summary({**good,key:value},h,image)
        for path,key,value in (("acceptedRisks","id","GO-2026-99999"),("acceptedRisks","actualRemediation","fixed"),("acceptedRisks","version","v0.44.0"),("scopeDispositions","officialDetailSHA256","0"*64),("scopeDispositions","modified","2026-01-01T00:00:00Z")):
            bad=json.loads(json.dumps(good));bad[path][0][key]=value
            with self.subTest(path=path,key=key),self.assertRaises(ValueError):scope.validate_summary(bad,h,image)
        bad=json.loads(json.dumps(good));bad["formalBindings"]["api"]["formalToolPathsAbsent"]=False
        with self.assertRaises(ValueError):scope.validate_summary(bad,h,image)
        bad=json.loads(json.dumps(good));bad["formalBindings"]["web"]["goBinaryRecords"]=1
        with self.assertRaises(ValueError):scope.validate_summary(bad,h,image)

    def test_formal_tool_paths_and_actual_formal_report_enforced(self):
        def prove(path):
            buf=io.BytesIO()
            with tarfile.open(fileobj=buf,mode="w") as t:
                for directory in ('opt','usr','usr/local','usr/local/bin','usr/bin'):
                    x=tarfile.TarInfo(directory);x.type=tarfile.DIRTYPE;t.addfile(x)
                if path:
                    x=tarfile.TarInfo(path);x.type=tarfile.DIRTYPE;t.addfile(x)
            buf.seek(0)
            with tarfile.open(fileobj=buf,mode="r|") as t:return tm.rootfs_absence(t,formal=True)
        self.assertIs(prove(None)["formalToolPathsAbsent"],True)
        for path in tm.FORMAL_TOOL_PATHS:
            with self.subTest(path=path),self.assertRaises(ValueError):prove(path)
        p=scope.policy();image='sha256:'+'a'*64
        graph={"targets":{n:dict(v,imageID=image) for n,v in p["graph"].items()}}
        scope.graph_scope(graph,p)
        changed=json.loads(json.dumps(graph));changed["targets"]["api"]["dependsOn"].append("scanner-tools")
        with self.assertRaises(ValueError):scope.graph_scope(changed,p)
        material={"absentIn":{n:{"imageID":image,"formalToolPathsAbsent":True,**p["formalRootfs"][n]} for n in scope.FORMAL}}
        def report(n,extra=None):
            body=tm.encode({"SchemaVersion":2,"Trivy":{"Version":"0.77.0"},"ArtifactType":"container_image","Metadata":{"ImageID":image},"Results":[{"Target":"synthetic","Class":"os-pkgs"}]+([] if extra is None else [{"Target":"synthetic","Class":"os-pkgs",**extra}])})
            return body,tm.encode({"target":n,"status":0,"imageID":image,"reportSHA256":tm.digest(body),"archiveSHA256":"b"*64})
        raw={n:report(n) for n in scope.FORMAL}; self.assertEqual(set(scope.formal_scope(material,graph,raw,p)),scope.FORMAL)
        for extra in ({"Class":"lang-pkgs","Type":"gobinary"},{"Class":"os-pkgs","Vulnerabilities":[{"VulnerabilityID":"synthetic"}]},{"Secrets":[{}]},{"Misconfigurations":[{"Status":"FAIL"}]}):
            with self.subTest(extra=extra),self.assertRaises(ValueError):scope.formal_scope(material,graph,{**raw,"api":report("api",extra)},p)
        material["absentIn"]["api"].pop("formalToolPathsAbsent")
        with self.assertRaises(ValueError):scope.formal_scope(material,graph,raw,p)

if __name__=="__main__":unittest.main()
