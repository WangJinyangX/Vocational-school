import unittest
from input_dispositions import review, validate, validate_raw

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
