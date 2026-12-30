"""Synthetic contract tests only: no key values, Docker or network use."""
import base64
import hashlib
import json
import unittest
from unittest.mock import patch

import scanner_tool_materials as tm
import scanner_identity as ident
import scanner_module_audit as audit


def material_fixture(graph,raw):
    names=["golang.org/x/f"+str(i) for i in range(14)]
    lists={"stdlib":names[:4],"cmd":names[:2]+names[4:]}
    payloads={k:("\n".join("# "+name+" v1.0.0" for name in v)+"\n").encode() for k,v in lists.items()}
    pins={k:(tm.VENDORS[k][0],len(raw),tm.digest(raw)) for k,raw in payloads.items()}
    m={"source":graph["sourceCommit"],"definitionSHA256":graph["definitionSHA256"],"metadataSHA256":graph["metadataSHA256"],"builderImageID":graph["targets"][ident.BUILD]["imageID"],"officialDistributionSHA256":tm.GO_SHA,"officialGoTag":tm.GO_TAG,"goVersion":"go version go1.27.5 linux/amd64","fixture":{"path":tm.FIXTURE,"bytes":227,"sha256":tm.FIXTURE_SHA},"testSource":{"path":tm.TEST,"bytes":7405,"sha256":tm.TEST_SHA},"absentIn":{k:{"imageID":graph["targets"][k]["imageID"],"absent":True} for k in tm.ABSENT},"vendorManifests":{k:base64.b64encode(v).decode() for k,v in payloads.items()},"toolGraphs":{k:sorted(["internal/fixture"+str(i) for i in range(18)]+["cmd/vendor/"+names[0]+"/sub"]) for k in tm.TOOLS},"toolBinarySHA256":{k:"a"*64 for k in tm.TOOLS}}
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
    def test_strict_final_gate_and_actual_go_binary_targets(self):
        r={"Results":[{"Target":p.lstrip("/"),"Class":"lang-pkgs","Type":"gobinary","Packages":[{"Name":"stdlib","Version":"v1.27.5"}]} for p in tm.TOOLS.values()]}
        tm.verify_tool_binary_scan(r)
        with self.assertRaises(ValueError):tm.verify_tool_binary_scan({"Results":r["Results"][:-1]})
        proof=tm.fixture_disposition(self.report,self.m);out={"imageID":self.image,"vulnerabilities":0,"secrets":1,"failedMisconfigurations":0,"publicTestFixtureDisposition":proof,"goToolMaterialSHA256":proof["materialSHA256"],"goToolVendorAdvisories":tm.vendor_advisory(self.rows,vendor_response(self.rows))}
        self.assertTrue(tm.clean_summary(ident.BUILD,out));self.assertFalse(tm.clean_summary("api",out))
        for bad in ({**out,"goToolVendorAdvisories":tm.vendor_advisory(self.rows,vendor_response(self.rows,True))},{**out,"publicTestFixtureDisposition":None},{**out,"secrets":2},{**out,"goToolMaterialSHA256":"f"*64}):self.assertFalse(tm.clean_summary(ident.BUILD,bad))


if __name__=="__main__":unittest.main()
