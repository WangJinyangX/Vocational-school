"""Synthetic provenance contract regressions only; no external source, scanner or network is run."""
import base64
import copy
import json
import unittest
from unittest.mock import patch
import scanner_identity as s
import scanner_module_audit as audit


def test_fixture():
    checksum='h1:'+'A'*43+'='
    root={'Path':'github.com/aquasecurity/trivy','Main':True}
    net={'Path':'golang.org/x/net','Version':'v0.64.0','Sum':s.ORIGINAL['x_net_sum'],'GoModSum':checksum}
    others=[{'Path':f'example.invalid/synthetic-{i}','Version':'v1.0.0','Sum':checksum,'GoModSum':checksum} for i in range(101)]
    test_only={"Path":"example.invalid/test-only","Version":"v3.0.0","Sum":checksum,"GoModSum":checksum}
    compiled=[net,*others]
    fixed=[{"Path":n,"Version":v,"Sum":h,"GoModSum":checksum} for n,(v,h) in s.PATCHED.items()]
    resolved=[*compiled,test_only,*fixed]
    raw={
        'source-identity.txt':('\n'.join(k+'='+v for k,v in s.ORIGINAL.items())+'\n').encode(),
        'source-archive.json':json.dumps({'moduleH1':s.ORIGINAL['module_sum'],'zipSHA256':'a'*64,'zipBytes':500,'files':101}).encode(),
        'original-go.mod':b'module example.invalid/synthetic-only\n',
        'original-go.sum':b'synthetic-original-sum',
        'go.mod':b'module example.invalid/synthetic-only\nrequire (\n golang.org/x/net v0.64.0\n)\n',
        'go.sum':('golang.org/x/net v0.64.0 '+s.ORIGINAL['x_net_sum']+'\n').encode(),
        'module-downloads.json':('\n'.join(json.dumps(a) for a in resolved)).encode(),
        'selected-modules.json':('\n'.join(json.dumps(a) for a in (root,*resolved))).encode(),
        'module-graph.txt':('\n'.join('github.com/aquasecurity/trivy '+a['Path']+'@'+a['Version'] for a in resolved)+'\n').encode(),
        'actual-module-zips.txt':('\n'.join(sorted(['./github.com/aquasecurity/trivy/@v/v0.77.0.zip']+['./'+a['Path']+'/@v/'+a['Version']+'.zip' for a in (*compiled,test_only)]))+'\n').encode(),
        'compiled-packages.txt':('github.com/aquasecurity/trivy/cmd/trivy\n'+'\n'.join(a['Path'] for a in others)).encode(),
        'test-packages.json':('\n'.join(json.dumps(a) for a in [{'ImportPath':'testing','Standard':True},{'ImportPath':'example.invalid/actual-test','ForTest':'github.com/aquasecurity/trivy/pkg/version','Module':test_only},{'ImportPath':'github.com/aquasecurity/trivy/pkg/version.test','Module':root}])).encode(),
        'build-info.txt':('synthetic-path: go1.27.5\n'+'\n'.join('\tdep\t'+a['Path']+'\t'+a['Version']+'\t'+a['Sum'] for a in compiled)).encode(),
        'LICENSE':b'Synthetic placeholder; never an actual upstream source/license receipt',
    }
    raw['actual-module-zips-after-audit.txt']=raw['actual-module-zips.txt']
    actual_paths=raw['actual-module-zips.txt'].decode().splitlines()
    metadata=['./'+a['Path']+'/@v/'+a['Version']+'.'+ext for a in resolved for ext in ('mod','info')]
    raw['actual-module-materials.txt']=('\n'.join('b'*64+'  '+p for p in sorted(actual_paths+metadata))+'\n').encode()
    raw['actual-module-materials-after-audit.txt']=raw['actual-module-materials.txt']
    raw['openpgp-alternate-modfile-trial.txt']=b'Synthetic trial metadata; not actual upstream result.'
    return raw


def synthetic_hashes(raw):
    return patch.multiple(s, ORIGINAL_MOD_SHA=s.digest(raw['original-go.mod']),LICENSE_SHA=s.digest(raw['LICENSE']))


def clean_advisory_fixture(raw):
    rows,_=s.module_coordinates(raw)
    pages=[]
    for first in range(0,len(rows),audit.BATCH):
        queries=audit.queries(rows[first:first+audit.BATCH]); response=json.dumps({'results':[{} for q in queries]}).encode()
        pages.append({'queries':queries,'responseBase64':base64.b64encode(response).decode()})
    return audit.encode({'endpoint':audit.ENDPOINT,'batchSize':audit.BATCH,'coordinateSHA256':s.coordinate_digest(rows),'checkedAt':'2026-01-01T00:00:00+00:00','pages':pages})


def scanner_report_fixture(raw,kind):
    _,rows=s.module_coordinates(raw)
    target={s.BUILD:'opt/scanner/bin/trivy',s.RUNTIME:'usr/local/bin/trivy'}[kind]
    return {'Results':[{'Target':'Alpine','Class':'os-pkgs'},{'Target':target,'Class':'lang-pkgs','Type':'gobinary','Packages':[{'Name':p,'Version':v} for p,v in rows]}]}


class ScannerIdentityTests(unittest.TestCase):
    def test_resolved_compiled_and_runtime_identity(self):
        raw=test_fixture();binary='a'*64
        with synthetic_hashes(raw):
            receipt=s.validate_raw(raw,binary,binary)
            self.assertEqual(receipt['compiledModules'],102)
            self.assertEqual(receipt['testModules'],1)
            roles=json.loads(s.module_roles_bytes(raw)); row=next(r for r in roles['modules'] if r['path']=='example.invalid/test-only');self.assertTrue(row['tested'] and row['presentBeforeExhaustiveAudit'] and not row['compiled'])
            audit_only=next(r for r in roles['modules'] if r['path']=='github.com/yuin/goldmark');self.assertTrue(audit_only['auditOnlyDownload'] and not audit_only['tested'] and not audit_only['compiled'])
            receipt['moduleAdvisories']=audit.validate(raw,clean_advisory_fixture(raw))
            self.assertEqual(s.outputs(receipt)[s.RUNTIME]['/usr/local/bin/trivy'],binary)
            with self.assertRaises(ValueError):s.validate_raw(raw,binary,'b'*64)
            old=dict(raw,**{'build-info.txt':raw['build-info.txt'].replace(b'v0.64.0',b'v0.62.0')})
            with self.assertRaises(ValueError):s.validate_raw(old,binary,binary)
            stale=dict(raw,**{'build-info.txt':raw['build-info.txt'].replace(b'go1.27.5',b'go1.27.4')})
            with self.assertRaises(ValueError):s.validate_raw(stale,binary,binary)
            wrong=dict(raw,**{'build-info.txt':raw['build-info.txt'].replace(b'synthetic-13',b'unknown-module')})
            with self.assertRaises(ValueError):s.validate_raw(wrong,binary,binary)
            rows=s.json_stream(raw['selected-modules.json']); rows[2]['Replace']={'Path':'../unverified-local'}
            unknown=dict(raw,**{'selected-modules.json':('\n'.join(json.dumps(x) for x in rows)).encode()})
            with self.assertRaises(ValueError):s.validate_raw(unknown,binary,binary)
    def test_all_test_and_downloaded_modules_checked(self):
        raw=test_fixture(); payload=clean_advisory_fixture(raw)
        summary=audit.validate(raw,payload);rows,_=s.module_coordinates(raw)
        self.assertIn(('example.invalid/test-only','v3.0.0'),rows)
        self.assertIn(('toolchain','v1.27.5'),rows)
        self.assertEqual(summary['knownFindings'],0)
        missing=json.loads(payload)
        self.assertTrue(any(q['package']['name']=='example.invalid/test-only' for page in missing['pages'] for q in page['queries']))
        for page in missing['pages']:
            page['queries']=[q for q in page['queries'] if q['package']['name']!='example.invalid/test-only']
        with self.assertRaises(ValueError):audit.validate(raw,audit.encode(missing))
        stale=json.loads(payload);stale['pages'][0]['queries'][0]['version']='v0.0.0'
        with self.assertRaises(ValueError):audit.validate(raw,audit.encode(stale))
        # A clean-looking first page cannot hide a missing subsequent official response.
        partial=json.loads(payload);first=partial['pages'][0];responses=[{} for q in first['queries']];responses[0]={'next_page_token':'synthetic-next'};first['responseBase64']=base64.b64encode(json.dumps({'results':responses}).encode()).decode()
        with self.assertRaises(ValueError):audit.validate(raw,audit.encode(partial))
        flagged=json.loads(payload);first=flagged['pages'][0];responses[0]={'vulns':[{'id':'SYNTHETIC-1'}]};first['responseBase64']=base64.b64encode(json.dumps({'results':responses}).encode()).decode()
        with synthetic_hashes(raw):
            receipt=s.validate_raw(raw,'a'*64,'a'*64);receipt['moduleAdvisories']=audit.validate(raw,audit.encode(flagged))
            self.assertEqual(receipt['moduleAdvisories']['knownFindings'],1)
            with self.assertRaises(ValueError):s.validate_summary(receipt)
        wrong_zip=raw|{'actual-module-zips.txt':raw['actual-module-zips.txt'].replace(b'./example.invalid/test-only/@v/v3.0.0.zip\n',b'')}
        with synthetic_hashes(raw),self.assertRaises(ValueError):s.validate_raw(wrong_zip,'a'*64,'a'*64)
        polluted=raw|{'actual-module-zips-after-audit.txt':raw['actual-module-zips.txt']+b'./example.invalid/audit-only/@v/v1.0.0.zip\n'}
        with synthetic_hashes(raw),self.assertRaises(ValueError):s.validate_raw(polluted,'a'*64,'a'*64)
        changed_metadata=raw|{'actual-module-materials-after-audit.txt':raw['actual-module-materials.txt'].replace(b'b'*64,b'c'*64,1)}
        with synthetic_hashes(raw),self.assertRaises(ValueError):s.validate_raw(changed_metadata,'a'*64,'a'*64)
        selected=s.json_stream(raw['selected-modules.json']);next(x for x in selected if x['Path']=='github.com/yuin/goldmark')['Version']='v1.4.13';wrong=raw|{'selected-modules.json':('\n'.join(json.dumps(r) for r in selected)).encode()}
        with synthetic_hashes(raw),self.assertRaises(ValueError):s.validate_raw(wrong,'a'*64,'a'*64)
        test_rows=s.json_stream(raw['test-packages.json']);test_rows[1]['Module']['Version']='v9.0.0';wrong=raw|{'test-packages.json':('\n'.join(json.dumps(r) for r in test_rows)).encode()}
        with synthetic_hashes(raw), self.assertRaises(ValueError):s.validate_raw(wrong,'a'*64,'a'*64)

    def test_real_target_and_compiled_module_inventory(self):
        raw=test_fixture()
        for kind in (s.BUILD,s.RUNTIME):
            good=scanner_report_fixture(raw,kind)
            self.assertGreater(s.validate_binary_inventory(good,kind,raw)['packages'],100)
            wrong=copy.deepcopy(good);wrong['Results'][1]['Target']='opt/go/bin/go'
            with self.assertRaises(ValueError):s.validate_binary_inventory(wrong,kind,raw)
            partial=copy.deepcopy(good);partial['Results'][1]['Packages']=[p for p in partial['Results'][1]['Packages'] if p['Name']!='example.invalid/synthetic-33']
            with self.assertRaises(ValueError):s.validate_binary_inventory(partial,kind,raw)
            bad=copy.deepcopy(good);bad['Results'][1]['Packages']=[{'Name':'stdlib','Version':'v1.27.5'}]
            with self.assertRaises(ValueError):s.validate_binary_inventory(bad,kind,raw)


if __name__=='__main__':unittest.main()
