from copy import deepcopy
import unittest
from input_dispositions import review, validate, validate_raw
import scanner_identity as ident
import scanner_tool_materials as tm
import test_scanner_tool_materials as synthetic

PKG = "synthetic-package"
FINDING = {"VulnerabilityID":"SYNTHETIC-LOW","PkgName":PKG,"InstalledVersion":"1.0-r0","Severity":"LOW","FixedVersion":"1.0-r1"}


def report(version, finding=None, package=True):
    return {"Results":[{"Target":"Alpine","Class":"os-pkgs","Type":"alpine",
                        "Packages":[{"Name":PKG,"Version":version}] if package else [],
                        "Vulnerabilities":[finding] if finding else []}]}


class InputTreatmentTests(unittest.TestCase):
    def case(self):
        origins={"base":["api","java-tools"]}
        bases={"base":{"findings":[{k:v for k,v in FINDING.items() if k!="FixedVersion"}],"reportSHA256":"base-sha"}}
        reports={"base-0":report("1.0-r0",FINDING),"api":report("1.0-r2"),"java-tools":report("1.0-r1")}
        records={n:{"imageID":n,"reportSHA256":n+"-sha","vulnerabilities":0,"secrets":0,"failedMisconfigurations":0}
                 for n in origins["base"]}
        compare=lambda target,left,right: "<" if left<right else ">" if left>right else "="
        return origins,bases,reports,records,compare

    def test_actual_each_consumer_patch_and_raw_identity(self):
        origins,bases,reports,records,compare=self.case()
        decision=review(origins,bases,{},reports,records,compare)
        self.assertEqual(decision["unresolved"],[])
        self.assertEqual(len(decision["resolved"][0]["proofs"]),2)
        validate(origins,bases,{},records,decision)
        validate_raw(origins,decision,reports,bases,{})
        tampered = dict(reports,api=report("1.0-r0"))
        with self.assertRaises(ValueError):validate_raw(origins,decision,tampered,bases,{})
        decision["resolved"][0]["proofs"].pop()
        with self.assertRaises(ValueError):validate(origins,bases,{},records,decision)

    def test_unchanged_missing_package_or_unfixed_version_remains_blocked(self):
        for bad in [report("1.0-r0"),report("1.0-r2",package=False),report("1.0-r0",FINDING)]:
            origins,bases,reports,records,compare=self.case()
            reports["java-tools"]=bad
            decision=review(origins,bases,{},reports,records,compare)
            self.assertTrue(decision["unresolved"])
            with self.assertRaises(ValueError):validate(origins,bases,{},records,decision)
        origins,bases,reports,records,compare=self.case()
        reports["base-0"]=report("1.0-r0",dict(FINDING,FixedVersion=""))
        decision=review(origins,bases,{},reports,records,compare)
        self.assertTrue(decision["unresolved"])

    def scanner_fixture_case(self):
        # Synthetic counterpart of the same already reviewed exact public Go fixture;
        # no copied private key content, Docker, or network operation.
        origins,bases,reports,records,compare=self.case()
        origins["base"]=["api",ident.BUILD]
        del reports["java-tools"];del records["java-tools"]
        image="sha256:"+"a"*64
        graph={"sourceCommit":"a"*40,"definitionSHA256":"a"*64,"metadataSHA256":"b"*64,
               "targets":{n:{"imageID":image} for n in tm.ABSENT|{ident.BUILD}}}
        public={"compiled-packages.txt":b"internal/fixture\n","test-packages.json":b'{"ImportPath":"internal/fixture"}'}
        material,_,_=synthetic.material_fixture(graph,public)
        raw=report("1.0-r2");raw["Metadata"]={"ImageID":image}
        raw["Results"].append({"Target":tm.FIXTURE,"Class":"secret","Secrets":[
            {"RuleID":"private-key","Category":"AsymmetricPrivateKey","Severity":"HIGH"}]})
        reports[ident.BUILD]=raw
        material_sha=tm.digest(tm.encode(material));wire=tm.encode(raw)
        records[ident.BUILD]={"imageID":image,"reportSHA256":tm.digest(wire),"vulnerabilities":0,"secrets":1,
                              "failedMisconfigurations":0,"publicTestFixtureDisposition":tm.fixture_disposition(raw,material),
                              "goToolMaterialSHA256":material_sha,"goToolVendorAdvisories":synthetic.scope_summary_fixture(material_sha,image)}
        return origins,bases,reports,records,compare,material,wire

    def test_exact_scanner_fixture_does_not_skip_package_comparator(self):
        origins,bases,reports,records,compare,material,wire=self.scanner_fixture_case()
        observed=[]
        def compare_with_receipt(target,left,right):
            observed.append((target,left,right));return compare(target,left,right)
        decision=review(origins,bases,{},reports,records,compare_with_receipt,
                        scanner_material=material,scanner_report_bytes=wire)
        self.assertEqual(len(decision["resolved"]),1);self.assertEqual(decision["unresolved"],[])
        self.assertIn((ident.BUILD,"1.0-r0","1.0-r1"),observed)
        self.assertIn((ident.BUILD,"1.0-r2","1.0-r1"),observed)
        self.assertEqual(records[ident.BUILD]["secrets"],1)
        self.assertEqual(len(reports[ident.BUILD]["Results"][1]["Secrets"]),1)
        validate(origins,bases,{},records,decision)
        validate_raw(origins,decision,reports,bases,{},records=records,
                     scanner_material=material,scanner_report_bytes=wire)
        for bad_compare in (lambda target,left,right: "unknown" if target==ident.BUILD else compare(target,left,right),
                            lambda target,left,right: "<" if target==ident.BUILD else compare(target,left,right)):
            self.assertEqual(len(review(origins,bases,{},reports,records,bad_compare,
                scanner_material=material,scanner_report_bytes=wire)["unresolved"]),1)

    def test_scanner_raw_or_identity_changes_rejected_online_and_offline(self):
        origins,bases,reports,records,compare,material,wire=self.scanner_fixture_case()
        decision=review(origins,bases,{},reports,records,compare,scanner_material=material,scanner_report_bytes=wire)
        self.assertFalse(decision["unresolved"])
        cases=[]
        for mode in ("wrong-image","extra-secret","wrong-fixture","new-vulnerability","failed-config","old-package"):
            changed=deepcopy(reports);raw=changed[ident.BUILD]
            if mode=="wrong-image":raw["Metadata"]["ImageID"]="sha256:"+"b"*64
            if mode=="extra-secret":raw["Results"][1]["Secrets"].append(dict(raw["Results"][1]["Secrets"][0]))
            if mode=="wrong-fixture":raw["Results"][1]["Target"]="/not-the-upstream-test-fixture"
            if mode=="new-vulnerability":raw["Results"][0]["Vulnerabilities"].append(FINDING)
            if mode=="failed-config":raw["Results"][0]["Misconfigurations"]=[{"Status":"FAIL"}]
            if mode=="old-package":raw["Results"][0]["Packages"][0]["Version"]="1.0-r0"
            changed_wire=tm.encode(raw);changed_records=deepcopy(records)
            changed_records[ident.BUILD]["reportSHA256"]=tm.digest(changed_wire)
            cases.append((mode,changed,changed_records,material,changed_wire))
        changed_mat=deepcopy(material);changed_mat["fixture"]["sha256"]="f"*64
        cases.extend((("wrong-material",reports,records,changed_mat,wire),
                      ("missing-material",reports,records,None,wire),
                      ("wrong-wire",reports,records,material,wire+b" "),
                      ("missing-wire",reports,records,material,None)))
        for mode,r,rec,m,w in cases:
            with self.subTest(mode=mode):
                self.assertTrue(review(origins,bases,{},r,rec,compare,scanner_material=m,scanner_report_bytes=w)["unresolved"])
                with self.assertRaises(ValueError):validate_raw(origins,decision,r,bases,{},records=rec,scanner_material=m,scanner_report_bytes=w)
        with self.assertRaises(ValueError):validate_raw(origins,decision,reports,bases,{})
        # A byte-identical fixture in any other image is still an unresolved secret.
        bad_ordinary=deepcopy(reports);bad_ordinary["api"]=deepcopy(reports[ident.BUILD])
        self.assertTrue(review(origins,bases,{},bad_ordinary,records,compare,
                              scanner_material=material,scanner_report_bytes=wire)["unresolved"])

    def test_candidate_apk_comparator_uses_exact_local_scan_image(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        import candidate
        with TemporaryDirectory() as directory:
            work=Path(directory)
            name=ident.BUILD
            (work/(name+"-scan.json")).write_bytes(b"{}")
            (work/"base-0-scan.json").write_bytes(b"{}")
            (work/"scanner-tool-materials.json").write_bytes(b"{}")
            real_image="sha256:"+"a"*64
            for image,expected in ((real_image,"<"),("mutable:latest","unknown")):
                with self.subTest(image=image):
                    def fake_review(mapping,bases,auxiliary,reports,records,compare,**evidence):
                        self.assertEqual(records[name]["imageID"],image)
                        self.assertEqual(evidence,{"scanner_material":{},"scanner_report_bytes":b"{}"})
                        self.assertEqual(compare(name,"1.0-r0","1.0-r1"),expected)
                        self.assertEqual(compare(name,"1.0-r0","1.0-r1"),expected)
                        return {"resolved":[],"unresolved":[]}
                    with patch.object(candidate.input_dispositions,"consumers",return_value={"base":[name]}), \
                         patch.object(candidate.input_dispositions,"review",side_effect=fake_review), \
                         patch.object(candidate,"run",return_value=b"<\n") as run:
                        candidate.review_inputs(work,work,{},{},{},{name:{"imageID":image}})
                        if image==real_image:
                            run.assert_called_once_with(["docker","run","--rm","--pull=never","--network","none",
                                "--read-only","--cap-drop","ALL","--security-opt","no-new-privileges:true",
                                "--entrypoint","/sbin/apk",real_image,"version","-t","1.0-r0","1.0-r1"])
                        else:
                            run.assert_not_called()

    def test_auxiliary_low_open_cannot_borrow_final_patch(self):
        origins,bases,reports,records,compare=self.case()
        aux={"test-db":{"findings":[{k:v for k,v in FINDING.items() if k!="FixedVersion"}]}}
        decision=review(origins,bases,aux,reports,records,compare)
        self.assertEqual(decision["unresolved"][0]["kind"],"auxiliary")
        with self.assertRaises(ValueError):validate(origins,bases,aux,records,decision)
        # Even a claimed empty unresolved list cannot silently authorize the auxiliary.
        decision["unresolved"]=[]
        with self.assertRaises(ValueError):validate(origins,bases,aux,records,decision)

if __name__=="__main__":
    unittest.main()
