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
        proof=tm.fixture_disposition(self.report,self.m);out={"imageID":self.image,"vulnerabilities":0,"secrets":1,"failedMisconfigurations":0,"publicTestFixtureDisposition":proof,"goToolMaterialSHA256":proof["materialSHA256"],"goToolVendorAdvisories":tm.vendor_advisory(self.rows,vendor_response(self.rows))}
        self.assertTrue(tm.clean_summary(ident.BUILD,out));self.assertFalse(tm.clean_summary("api",out))
        for bad in ({**out,"goToolVendorAdvisories":tm.vendor_advisory(self.rows,vendor_response(self.rows,True))},{**out,"publicTestFixtureDisposition":None},{**out,"secrets":2},{**out,"goToolMaterialSHA256":"f"*64}):self.assertFalse(tm.clean_summary(ident.BUILD,bad))


if __name__=="__main__":unittest.main()
