"""Synthetic encryption, failure-retention and whitelist regression; no source data or network."""
import base64
import json
from pathlib import Path
import tempfile
import unittest
import zipfile
import seal_go_codeql as go
import sealed_scan_reports as crypto


class GoSealTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.root=Path(self.temp.name)
        self.key=self.root/'test-key.pem'; self.cert=self.root/'test-cert.pem'
        config=self.root/'request.conf';config.write_text('[req]\nprompt=no\ndistinguished_name=dn\n[dn]\nCN=Synthetic test recipient\n',encoding='ascii')
        crypto.openssl(['req','-x509','-newkey','rsa:3072','-nodes','-days','2','-config',config,'-keyout',self.key,'-out',self.cert])
        cert=crypto.openssl(['x509','-in',self.cert,'-outform','DER'])
        self.encoded=base64.b64encode(cert).decode('ascii')
        self.private=self.root/'private';self.public=self.root/'public'
        self.source='a'*40;self.head='b'*40;self.run='123';self.attempt='1'
    def tearDown(self): self.temp.cleanup()
    def decrypted(self):
        archive=self.root/'opened.zip'
        crypto.openssl(['cms','-decrypt','-binary','-inform','DER','-in',self.public/'go-codeql-reports.cms','-recip',self.cert,'-inkey',self.key,'-out',archive])
        with zipfile.ZipFile(archive) as z:
            self.assertIsNone(z.testzip());payload={n:z.read(n) for n in z.namelist()}
        manifest=json.loads(payload.pop('manifest.json'));self.assertEqual((manifest['source'],manifest['prHead'],manifest['run'],manifest['attempt']),(self.source,self.head,self.run,self.attempt))
        self.assertEqual({r['name']:(r['bytes'],r['sha256']) for r in manifest['entries']},{k:(len(v),go.sha(v)) for k,v in payload.items()})
        return payload
    def test_actual_sarif_with_finding_is_sealed_never_plaintext(self):
        go.prepare(self.private,self.encoded)
        raw=b'{"runs":[{"results":[{"message":{"text":"SYNTHETIC-PRIVATE-FINDING"}}]}]}'
        (self.private/'go-codeql.sarif').write_bytes(raw)
        (self.private/'receipt.json').write_text(json.dumps({'source':self.source,'prHead':self.head,'run':self.run,'attempt':self.attempt,'uploadedToDefaultSetup':False,'sourceSHA256':'f'*64,'sarifSHA256':go.sha(raw),'goVersion':'go1.27.5','suite':'go-code-scanning.qls','results':1}))
        (self.private/'codeql-version.json').write_text('{"version":"2.27.7"}')
        (self.private/'codeql-executable.sha256').write_text('c'*64+'\n')
        (self.private/'database-analyze.log').write_bytes(b'SYNTHETIC-PRIVATE-FINDING')
        (self.private/'unapproved-path.txt').write_bytes(b'NEVER INCLUDE')
        result=go.seal(self.private,self.public,self.source,self.head,self.run,self.attempt)
        self.assertEqual(result['actualAnalysis']['results'],1);self.assertTrue(result['rawReportPresent'])
        self.assertEqual({p.name for p in self.public.iterdir()},{'go-codeql-reports.cms','receipt-public.json'})
        for p in self.public.iterdir():self.assertNotIn(b'SYNTHETIC-PRIVATE-FINDING',p.read_bytes())
        opened=self.decrypted();self.assertEqual(opened['go-codeql.sarif'],raw);self.assertNotIn('unapproved-path.txt',opened)
    def test_failed_analysis_retains_diagnostic_without_false_zero(self):
        go.prepare(self.private,self.encoded);(self.private/'database-create.log').write_bytes(b'SYNTHETIC-FAILED-DETAIL')
        result=go.seal(self.private,self.public,self.source,self.head,self.run,self.attempt)
        self.assertIsNone(result['actualAnalysis']);self.assertFalse(result['rawReportPresent'])
        self.assertEqual(self.decrypted(),{'database-create.log':b'SYNTHETIC-FAILED-DETAIL'})
    def test_missing_recipient_cannot_emit_public_result(self):
        with self.assertRaises(ValueError):go.seal(self.private,self.public,self.source,self.head,self.run,self.attempt)
        self.assertFalse(self.public.exists())


if __name__=='__main__':unittest.main()
