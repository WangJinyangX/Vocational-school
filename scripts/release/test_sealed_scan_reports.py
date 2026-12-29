import base64
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import sealed_scan_reports as evidence
from test_scanner_identity import test_fixture, synthetic_hashes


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
            scans = {}
            for name in all_names:
                report = json.dumps({"target": name, "Results": [{"synthetic": "private raw evidence"}]}).encode()
                meta = {"target": name, "reportSHA256": evidence.digest(report), "checkedAt": "synthetic"}
                if name != "source":
                    meta |= {"imageID": name+"-image", "archiveSHA256": name+"-archive"}
                (work/(name+"-scan.json")).write_bytes(report)
                (work/(name+"-scan-receipt.json")).write_text(json.dumps(meta))
                scans[name] = meta
                if name.startswith(("base-","aux-")):scans[name]["findings"]=[]
            definition = b'{"synthetic": "build definition"}'
            metadata = b'{"synthetic": "build metadata"}'
            graph = {"definitionSHA256": evidence.digest(definition), "metadataSHA256": evidence.digest(metadata)}
            mapping, decision = {"base":["api"]}, {"resolved":[], "unresolved":[]}
            (work/"input-review.json").write_text(json.dumps({"consumerMap":mapping,"decision":decision}))
            (work/"build-definition.json").write_bytes(definition)
            (work/"build-metadata.json").write_bytes(metadata)
            (work/"build-graph.json").write_text(json.dumps(graph))
            (work/"unrelated-private-file").write_text("not to be exported")
            raw=test_fixture()
            with synthetic_hashes(raw):
                scanner=evidence.scanner_identity.validate_raw(raw,"a"*64,"a"*64)
            for n,data in raw.items(): (work/("scanner-provenance-"+n)).write_bytes(data)
            (work/"scanner-identity.json").write_text(json.dumps(scanner))
            sealed = root/"out"/"reports.cms"
            evidence.seal(work, prepared, sealed, "a"*40, "987")
            self.assertNotIn(b"private raw evidence", sealed.read_bytes())
            receipt = {"sourceCommit": "a"*40, "runId": "987", "fullScans": {n: scans[n] for n in all_names[:4]},
                       "toolchains": {n: scans[n] for n in all_names[4:10]}, "baseImages": {"base": scans["base-0"]},
                       "auxiliaryImages": {"aux": scans["aux-0"]}, "buildGraph": graph,
                       "inputConsumerMap":mapping,"inputReview":decision,"scannerAuxiliary":scanner}
            destination = root/"verified"
            with synthetic_hashes(raw):
                result = evidence.unseal(sealed, cert, key, destination, "a"*40, "987", receipt)
            self.assertTrue(result["candidateCoverageVerified"])
            self.assertEqual(result["files"], 28+len(raw)+1)
            self.assertFalse((destination/"unrelated-private-file").exists())
            wrong = json.loads(json.dumps(receipt))
            wrong["fullScans"]["source"]["reportSHA256"] = "f"*64
            with synthetic_hashes(raw), self.assertRaises(ValueError):
                evidence.unseal(sealed, cert, key, root/"wrong", "a"*40, "987", wrong)
            self.assertFalse((root/"wrong").exists())
            damaged = root/"damaged.cms"
            data = bytearray(sealed.read_bytes())
            data[-20] ^= 1
            damaged.write_bytes(data)
            with self.assertRaises(ValueError):
                evidence.unseal(damaged, cert, key, root/"damaged", "a"*40, "987", receipt)
            self.assertFalse((root/"damaged").exists())


if __name__ == "__main__":
    unittest.main()
