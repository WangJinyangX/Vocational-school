import base64
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import scanner_tool_materials as tm
from test_scanner_tool_materials import material_fixture, vendor_response, scope_summary_fixture
import scanner_tool_vendor_scope as scope

import sealed_scan_reports as evidence
from test_scanner_identity import test_fixture, synthetic_hashes, clean_advisory_fixture, scanner_report_fixture


class SealedReportTest(unittest.TestCase):
    def test_exact_round_trip_and_candidate_gate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cert, key = root/"cert.pem", root/"key.pem"
            config = root/"req.conf"
            config.write_text("[req]\nprompt=no\ndistinguished_name=dn\n[dn]\nCN=Synthetic test recipient\n", encoding="ascii")
            result = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes",
                            "-days", "2", "-config", str(config), "-keyout", str(key),
                            "-out", str(cert)], capture_output=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace")[-700:])
            der = root/"cert.der"
            subprocess.run(["openssl", "x509", "-in", str(cert), "-outform", "DER", "-out", str(der)], check=True)
            prepared = root/"recipient.pem"
            evidence.recipient(base64.b64encode(der.read_bytes()).decode("ascii"), prepared)
            work = root/"work"
            work.mkdir()
            all_names = ["source", "api", "web", "db", "java-tools", "media-tools", "postgres-tools", "web-tools", "scanner-tools", "scanner-runtime", "base-0", "aux-0"]
            scans = {};raw=test_fixture();image="sha256:"+"b"*64
            for name in all_names:
                is_scanner=name in (evidence.scanner_identity.BUILD,evidence.scanner_identity.RUNTIME)
                contents=scanner_report_fixture(raw,name) if is_scanner else {"target":name,"Results":[{"synthetic":"private raw evidence"}]}
                if name==evidence.scanner_identity.BUILD:
                    contents["Metadata"]={"ImageID":image}
                    contents["Results"].extend({"Target":path.lstrip("/"),"Class":"lang-pkgs","Type":"gobinary","Packages":[{"Name":"stdlib","Version":"v1.27.5"}]} for path in tm.TOOLS.values())
                    # A synthetic record of the exact public fixture identity, no value/body.
                    contents["Results"].append({"Target":tm.FIXTURE,"Class":"secret","Secrets":[{"RuleID":"private-key","Category":"AsymmetricPrivateKey","Severity":"HIGH"}]})
                    scanner_report=contents
                report=json.dumps(contents).encode()
                meta = {"target": name, "reportSHA256": evidence.digest(report), "checkedAt": "synthetic"}
                if name != "source":
                    meta |= {"imageID": image, "archiveSHA256": "a"*64}
                (work/(name+"-scan.json")).write_bytes(report)
                (work/(name+"-scan-receipt.json")).write_text(json.dumps(meta))
                scans[name] = meta
                if is_scanner:scans[name]["binaryInventory"]=evidence.scanner_identity.validate_binary_inventory(contents,name,raw)
                if name.startswith(("base-","aux-")):scans[name]["findings"]=[]
                else:scans[name].update(vulnerabilities=0,secrets=1 if name==evidence.scanner_identity.BUILD else 0,failedMisconfigurations=0)
            definition = b'{"synthetic": "build definition"}'
            image='sha256:'+'b'*64;target_names=all_names[1:10]
            metadata=json.dumps({n:{'containerimage.config.digest':image} for n in target_names}).encode()
            graph={"sourceCommit":"a"*40,"definitionSHA256":evidence.digest(definition),"metadataSHA256":evidence.digest(metadata),"targets":{n:{"imageID":image,"exportBinding":{"kind":"direct-config","config":image,"engineID":image}, **scope.policy()["graph"][n]} for n in target_names}}
            mapping, decision = {"base":["api"]}, {"resolved":[], "unresolved":[]}
            (work/"input-review.json").write_text(json.dumps({"consumerMap":mapping,"decision":decision}))
            (work/"build-definition.json").write_bytes(definition)
            (work/"build-metadata.json").write_bytes(metadata)
            (work/"build-graph.json").write_text(json.dumps(graph))
            (work/"unrelated-private-file").write_text("not to be exported")
            with synthetic_hashes(raw):
                scanner=evidence.scanner_identity.validate_raw(raw,scope.policy()["scannerBinarySHA256"],scope.policy()["scannerBinarySHA256"])
            audit=clean_advisory_fixture(raw);scanner['moduleAdvisories']=evidence.scanner_module_audit.validate(raw,audit)
            (work/"scanner-module-advisories.json").write_bytes(audit)
            (work/"scanner-module-roles.json").write_bytes(evidence.scanner_identity.module_roles_bytes(raw))
            for n,data in raw.items(): (work/("scanner-provenance-"+n)).write_bytes(data)
            (work/"scanner-identity.json").write_text(json.dumps(scanner))
            material,pins,rows=material_fixture(graph,raw)
            vendor=vendor_response(rows)
            (work/"scanner-tool-materials.json").write_bytes(tm.encode(material))
            (work/"scanner-tool-vendor-advisories.json").write_bytes(vendor)
            scans[evidence.scanner_identity.BUILD].update(goToolMaterialSHA256=tm.digest(tm.encode(material)),goToolVendorAdvisories=scope_summary_fixture(tm.digest(tm.encode(material)),image,scans),publicTestFixtureDisposition=tm.fixture_disposition(scanner_report,material))
            from test_maven_stage_identity import maven_fixture
            maven,maven_raw=maven_fixture("a"*64,"a"*64,image)
            for n,data in zip(evidence.maven_stage_identity.RAW_FILES,maven_raw,strict=True):(work/n).write_bytes(data)
            (work/"maven-stage-identity.json").write_text(json.dumps(maven))
            sealed = root/"out"/"reports.cms"
            evidence.seal(work, prepared, sealed, "a"*40, "987")
            self.assertNotIn(b"private raw evidence", sealed.read_bytes())
            receipt = {"sourceCommit": "a"*40, "runId": "987", "fullScans": {n: scans[n] for n in all_names[:4]},
                       "toolchains": {n: scans[n] for n in all_names[4:10]}, "baseImages": {"base": scans["base-0"]},
                       "auxiliaryImages": {"aux": scans["aux-0"]}, "buildGraph": graph,
                       "inputConsumerMap":mapping,"inputReview":decision,"scannerAuxiliary":scanner,"mavenBuild":maven}
            # This older encryption/round-trip fixture is deliberately synthetic.
            # Its unrelated toy module coordinates are not a real Go scope proof.
            # The actual exact classification/negative tests run in Materials.
            synthetic_policy=scope.policy(); inv=scans[evidence.scanner_identity.BUILD]["binaryInventory"]
            synthetic_policy["scannerBinaryInventory"]={k:inv[k] for k in ("packages","packageCoordinatesSHA256")}
            expected_scope=scans[evidence.scanner_identity.BUILD]["goToolVendorAdvisories"]
            def synthetic_review(m,g,pr,sc,payload,formal):
                self.assertEqual(m,material);self.assertEqual(g,graph);self.assertEqual(pr,raw);self.assertEqual(sc,scanner);self.assertEqual(payload,vendor);self.assertEqual(set(formal),scope.FORMAL)
                return expected_scope
            destination = root/"verified"
            with synthetic_hashes(raw),patch.dict(tm.VENDORS,pins,clear=True),patch.object(scope,"policy",return_value=synthetic_policy),patch.object(scope,"review",side_effect=synthetic_review):
                result = evidence.unseal(sealed, cert, key, destination, "a"*40, "987", receipt)
            self.assertTrue(result["candidateCoverageVerified"])
            self.assertEqual(result["files"], 39+len(raw))
            self.assertEqual((destination/"maven-archive-inventory.json").read_bytes(),maven_raw[4])
            self.assertFalse((destination/"unrelated-private-file").exists())
            wrong = json.loads(json.dumps(receipt))
            wrong["fullScans"]["source"]["reportSHA256"] = "f"*64
            with synthetic_hashes(raw),patch.dict(tm.VENDORS,pins,clear=True),patch.object(scope,"policy",return_value=synthetic_policy),patch.object(scope,"review",side_effect=synthetic_review), self.assertRaises(ValueError):
                evidence.unseal(sealed, cert, key, root/"wrong", "a"*40, "987", wrong)
            self.assertFalse((root/"wrong").exists())
            wrong=json.loads(json.dumps(receipt));wrong["toolchains"][evidence.scanner_identity.BUILD]["secrets"]=0
            with synthetic_hashes(raw),patch.dict(tm.VENDORS,pins,clear=True),patch.object(scope,"policy",return_value=synthetic_policy),patch.object(scope,"review",side_effect=synthetic_review),self.assertRaises(ValueError):
                evidence.unseal(sealed,cert,key,root/"wrong-raw-count","a"*40,"987",wrong)
            self.assertFalse((root/"wrong-raw-count").exists())
            damaged = root/"damaged.cms"
            data = bytearray(sealed.read_bytes())
            data[-20] ^= 1
            damaged.write_bytes(data)
            with self.assertRaises(ValueError):
                evidence.unseal(damaged, cert, key, root/"damaged", "a"*40, "987", receipt)
            self.assertFalse((root/"damaged").exists())


if __name__ == "__main__":
    unittest.main()
