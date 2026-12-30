"""Synthetic provenance contract regressions only; no external source, scanner or network is run."""
import base64
import copy
import json
import io
import os
from contextlib import redirect_stdout
from urllib.error import HTTPError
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
    fixed=[{"Path":n,"Version":v,"Sum":h,"GoModSum":s.OTEL_FIXED_MOD_SUMS.get(n,checksum)} for n,(v,h) in s.PATCHED.items()]
    resolved=[*compiled,test_only,*fixed]
    raw={
        'source-identity.txt':('\n'.join(k+'='+v for k,v in s.ORIGINAL.items())+'\n').encode(),
        'source-archive.json':json.dumps({'moduleH1':s.ORIGINAL['module_sum'],'zipSHA256':'a'*64,'zipBytes':500,'files':101}).encode(),
        'original-go.mod':b'module example.invalid/synthetic-only\nrequire (\n golang.org/x/crypto/openpgp v0.1.0-deprecated // indirect\n)\n',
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


def legacy_scope_fixture():
    # Synthetic shaped proof only: exact reviewed role fields, no real old-module files.
    raw=test_fixture();checksum='h1:'+'A'*43+'='
    rows=[{'Path':n,'Version':v,'Sum':checksum,'GoModSum':checksum} for n,v in [s.LEGACY_DOCKER_COORD,*sorted(s.MODERN_DOCKER_MODULES),('github.com/aquasecurity/trivy-kubernetes','v0.9.1'),('github.com/aquasecurity/testdocker','v0.0.0-20260423080828-99e7cbfdbe56')]]
    for name in ('selected-modules.json','module-downloads.json'):
        raw[name]+=b'\n'+'\n'.join(json.dumps(r) for r in rows).encode()
    raw['module-graph.txt']+=('\n'.join(p+' '+s.LEGACY_DOCKER_COORD[0]+'@'+v for p,v in s.LEGACY_DOCKER_INCOMING)+'\n').encode()
    zips=raw['actual-module-zips.txt'].decode().splitlines();materials=dict((x.split('  ',1)[1],x.split('  ',1)[0]) for x in raw['actual-module-materials.txt'].decode().splitlines())
    # Metadata is physically present for the exact reviewed legacy descriptor. No source ZIP.
    n,v=s.LEGACY_DOCKER_COORD
    for ext in ('mod','info'):materials['./'+n+'/@v/'+v+'.'+ext]=s.LEGACY_DOCKER_PHYSICAL[ext]
    for row in rows[1:]:
        n,v=row['Path'],row['Version'];base='./'+n+'/@v/'+v+'.'
        if n=='github.com/aquasecurity/testdocker':
            for ext in ('mod','info'):materials[base+ext]='b'*64
            raw['module-graph.txt']+=('github.com/aquasecurity/trivy '+n+'@'+v+'\n').encode();continue
        zips.append(base+'zip')
        for ext in ('mod','info','zip'):materials[base+ext]='b'*64
        raw['module-graph.txt']+=('github.com/aquasecurity/trivy '+n+'@'+v+'\n').encode()
        raw['compiled-packages.txt']+=('\n'+n).encode()
        raw['build-info.txt']+=('\n\tdep\t'+n+'\t'+v+'\t'+row['Sum']).encode()
    raw['actual-module-zips.txt']=('\n'.join(sorted(zips))+'\n').encode();raw['actual-module-zips-after-audit.txt']=raw['actual-module-zips.txt']
    raw['actual-module-materials.txt']=('\n'.join(materials[n]+'  '+n for n in sorted(materials))+'\n').encode();raw['actual-module-materials-after-audit.txt']=raw['actual-module-materials.txt']
    return raw


def advisory_with(raw,legacy_ids,extra=False):
    report=json.loads(clean_advisory_fixture(raw))
    for page in report['pages']:
        groups=[]
        for q in page['queries']:
            coord=(q['package']['name'],q['version'])
            ids=legacy_ids if coord==s.LEGACY_DOCKER_COORD else (['SYNTHETIC-NEW'] if extra and coord==('example.invalid/test-only','v3.0.0') else [])
            groups.append({'vulns':[{'id':i} for i in ids]} if ids else {})
        page['responseBase64']=base64.b64encode(json.dumps({'results':groups}).encode()).decode()
    return audit.encode(report)


def otel_version_fixture():
    # Synthetic physical role replay of the reviewed, *compiled* version scope.
    raw=test_fixture()
    zips=raw['actual-module-zips.txt'].decode().splitlines()
    materials=dict((x.split('  ',1)[1],x.split('  ',1)[0]) for x in raw['actual-module-materials.txt'].decode().splitlines())
    for path in sorted(s.OTEL_TRACE_COMPILED):
        version,h1=s.PATCHED[path];stem='./'+path+'/@v/'+version+'.'
        zips.append(stem+'zip')
        for ext in ('mod','info','zip'):
            materials[stem+ext]=s.OTEL_TRACE_PHYSICAL[ext] if path==s.OTEL_TRACE_COORD[0] else 'b'*64
        raw['build-info.txt']+=('\n\tdep\t'+path+'\t'+version+'\t'+h1).encode()
        raw['compiled-packages.txt']+=('\n'+path).encode()
    raw['actual-module-zips.txt']=('\n'.join(sorted(zips))+'\n').encode()
    raw['actual-module-zips-after-audit.txt']=raw['actual-module-zips.txt']
    raw['actual-module-materials.txt']=('\n'.join(materials[n]+'  '+n for n in sorted(materials))+'\n').encode()
    raw['actual-module-materials-after-audit.txt']=raw['actual-module-materials.txt']
    return raw


def synthetic_otel_official_response():
    # A deliberately shaped public metadata fixture, no reproduced advisory text.
    expected=s.OTEL_TRACE_OFFICIAL_SCOPE
    def record(path,affected,fixed):
        return {'package':{'ecosystem':'go','name':path},'vulnerable_version_range':affected,'first_patched_version':fixed}
    return {'ghsa_id':expected['ghsa'],'url':s.OTEL_TRACE_ADVISORY_URL,'type':'reviewed','withdrawn_at':None,
            'source_code_location':'https://github.com/open-telemetry/opentelemetry-go',
            'vulnerabilities':[record(expected['package'],expected['affectedRange'],None),
                *[record(expected['package']+'/'+leaf,value,expected['transportFixedVersion']) for leaf,value in expected['transportRanges'].items()]],
            'references':['https://github.com/open-telemetry/opentelemetry-go/commit/'+expected['fixCommit'],
                'https://github.com/open-telemetry/opentelemetry-go/releases/tag/v1.48.0'],
            'description':'SYNTHETIC NOT A REAL ADVISORY'}


def otel_version_advisory(raw,proof=None,ids=(s.OTEL_TRACE_ID,)):
    document=json.loads(clean_advisory_fixture(raw))
    for page in document['pages']:
        groups=[{'vulns':[{'id':i} for i in ids]} if (q['package']['name'],q['version'])==s.OTEL_TRACE_COORD else {} for q in page['queries']]
        page['responseBase64']=base64.b64encode(json.dumps({'results':groups}).encode()).decode()
    if proof is not None:document['officialVersionRangeEvidence']=proof
    return audit.encode(document)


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
        old_indirect=raw|{'go.mod':raw['go.mod']+b'golang.org/x/crypto/openpgp v0.1.0-deprecated // indirect\n'}
        with synthetic_hashes(raw),self.assertRaises(ValueError):s.validate_raw(old_indirect,'a'*64,'a'*64)
        changed_metadata=raw|{'actual-module-materials-after-audit.txt':raw['actual-module-materials.txt'].replace(b'b'*64,b'c'*64,1)}
        with synthetic_hashes(raw),self.assertRaises(ValueError):s.validate_raw(changed_metadata,'a'*64,'a'*64)
        selected=s.json_stream(raw['selected-modules.json']);next(x for x in selected if x['Path']=='github.com/yuin/goldmark')['Version']='v1.4.13';wrong=raw|{'selected-modules.json':('\n'.join(json.dumps(r) for r in selected)).encode()}
        with synthetic_hashes(raw),self.assertRaises(ValueError):s.validate_raw(wrong,'a'*64,'a'*64)
        test_rows=s.json_stream(raw['test-packages.json']);test_rows[1]['Module']['Version']='v9.0.0';wrong=raw|{'test-packages.json':('\n'.join(json.dumps(r) for r in test_rows)).encode()}
        with synthetic_hashes(raw), self.assertRaises(ValueError):s.validate_raw(wrong,'a'*64,'a'*64)

    def test_exact_nonexecutable_scope_retains_original_findings(self):
        raw=legacy_scope_fixture();payload=advisory_with(raw,s.LEGACY_DOCKER_IDS)
        with synthetic_hashes(raw):
            result=s.validate_raw(raw,'a'*64,'a'*64);result['moduleAdvisories']=audit.validate(raw,payload)
            self.assertEqual(result['moduleAdvisories']['knownFindings'],12)
            self.assertEqual(result['moduleAdvisories']['unresolvedFindings'],0)
            self.assertEqual(len(result['moduleAdvisories']['outOfExecutionScopeFindings']),12)
            s.validate_summary(result)
            # General all-coordinate audit retains the same raw count; no ignore list.
            self.assertEqual(audit.validate_coordinates(s.module_coordinates(raw)[0],'Go',payload)['knownFindings'],12)
            for changed in (advisory_with(raw,s.LEGACY_DOCKER_IDS[:-1]),advisory_with(raw,(*s.LEGACY_DOCKER_IDS,'SYNTHETIC-NEW')),advisory_with(raw,s.LEGACY_DOCKER_IDS,extra=True)):
                result['moduleAdvisories']=audit.validate(raw,changed)
                self.assertGreater(result['moduleAdvisories']['unresolvedFindings'],0)
                with self.assertRaises(ValueError):s.validate_summary(result)
            # Actual package path is immutable scope. A linked or physically present
            # legacy implementation can never use this reviewed classification.
            compiled=raw|{'compiled-packages.txt':raw['compiled-packages.txt']+b'\ngithub.com/docker/docker/synthetic\n'}
            self.assertEqual(audit.validate(compiled,payload)['unresolvedFindings'],12)
            n,v=s.LEGACY_DOCKER_COORD; legacy='./'+n+'/@v/'+v+'.zip'
            physical=copy.deepcopy(raw);physical['actual-module-zips.txt']=('\n'.join(sorted(raw['actual-module-zips.txt'].decode().splitlines()+[legacy]))+'\n').encode();physical['actual-module-zips-after-audit.txt']=physical['actual-module-zips.txt']
            lines=raw['actual-module-materials.txt'].decode().splitlines()+['b'*64+'  '+legacy]; physical['actual-module-materials.txt']=('\n'.join(sorted(lines,key=lambda x:x.split('  ',1)[1]))+'\n').encode();physical['actual-module-materials-after-audit.txt']=physical['actual-module-materials.txt']
            self.assertEqual(audit.validate(physical,payload)['unresolvedFindings'],12)
            changed_descriptor=raw|{'actual-module-materials.txt':raw['actual-module-materials.txt'].replace(s.LEGACY_DOCKER_PHYSICAL['mod'].encode(),b'c'*64),'actual-module-materials-after-audit.txt':raw['actual-module-materials-after-audit.txt'].replace(s.LEGACY_DOCKER_PHYSICAL['mod'].encode(),b'c'*64)}
            self.assertEqual(audit.validate(changed_descriptor,payload)['unresolvedFindings'],12)
            for kind in (s.BUILD,s.RUNTIME):
                report=scanner_report_fixture(raw,kind);report['Results'][1]['Packages'].append({'Name':n,'Version':v})
                with self.assertRaises(ValueError):s.validate_binary_inventory(report,kind,raw)

    def test_official_otel_affected_version_discrepancy_is_physically_scoped(self):
        raw=otel_version_fixture(); official=synthetic_otel_official_response()
        official_bytes=json.dumps(official).encode()
        synthetic_scope={**s.OTEL_TRACE_OFFICIAL_SCOPE,'reviewedOfficialAdvisorySHA256':s.digest(official_bytes)}
        patched=patch.object(s,'OTEL_TRACE_OFFICIAL_SCOPE',synthetic_scope);patched.start();self.addCleanup(patched.stop)
        proof=audit.official_otel_proof_from_bytes(official_bytes)
        self.assertNotIn('description',json.dumps(proof))
        payload=otel_version_advisory(raw,proof)
        with synthetic_hashes(raw):
            receipt=s.validate_raw(raw,'a'*64,'a'*64);receipt['moduleAdvisories']=audit.validate(raw,payload)
            reviewed=receipt['moduleAdvisories'];self.assertEqual(reviewed['knownFindings'],1)
            self.assertEqual(reviewed,audit.validate(raw,payload,official_raw=official_bytes))
            # Forged SHA, omitted projection, or different current wire bytes
            # are all hard failures despite a semantically similar old range.
            fake=copy.deepcopy(proof);fake['responseSHA256']='0'*64
            self.assertEqual(audit.validate(raw,otel_version_advisory(raw,fake))['unresolvedFindings'],1)
            self.assertEqual(audit.validate(raw,payload,official_raw=official_bytes+b'\n')['unresolvedFindings'],1)
            with self.assertRaises(ValueError):audit.official_otel_proof_from_bytes(official_bytes+b'\n')
            with patch.object(audit,'collect_coordinates',return_value=({},None)):
                fake_path=type('SyntheticReceiptPath',(),{'read_bytes':lambda self:payload})()
                with self.assertRaisesRegex(ValueError,'current hosted official advisory bytes absent'):audit.collect(raw,fake_path)
            self.assertEqual(reviewed['outOfExecutionScopeFindings'],[])
            self.assertEqual(reviewed['outOfAffectedVersionRangeFindings'],[[*s.OTEL_TRACE_COORD,s.OTEL_TRACE_ID]])
            self.assertEqual(reviewed['unresolvedFindings'],0);s.validate_summary(receipt)
            self.assertEqual(audit.validate_coordinates(s.module_coordinates(raw)[0],'Go',payload)['knownFindings'],1)
            # Missing or mismatched official range, extra id or actual physical source
            # delta must all remain unresolved. The old broad count is never deleted.
            changed=copy.deepcopy(proof);changed['scope']['affectedRange']='>= 1.0.0-RC1'
            for item in (otel_version_advisory(raw),otel_version_advisory(raw,changed),
                         otel_version_advisory(raw,proof,(s.OTEL_TRACE_ID,'SYNTHETIC-NEW'))):
                r=audit.validate(raw,item);self.assertGreater(r['unresolvedFindings'],0)
                with self.assertRaises(ValueError):s.validate_summary({**receipt,'moduleAdvisories':r})
            changed_material=dict(raw,**{'actual-module-materials.txt':raw['actual-module-materials.txt'].replace(s.OTEL_TRACE_PHYSICAL['zip'].encode(),b'c'*64),
                'actual-module-materials-after-audit.txt':raw['actual-module-materials-after-audit.txt'].replace(s.OTEL_TRACE_PHYSICAL['zip'].encode(),b'c'*64)})
            self.assertEqual(audit.validate(changed_material,payload)['unresolvedFindings'],1)
            removed_link=dict(raw,**{'build-info.txt':('\n'.join(l for l in raw['build-info.txt'].decode().splitlines() if ('\t'+s.OTEL_TRACE_COORD[0]+'\t') not in l)).encode()})
            self.assertEqual(audit.validate(removed_link,payload)['unresolvedFindings'],1)
            missing_package=dict(raw,**{'compiled-packages.txt':('\n'.join(p for p in raw['compiled-packages.txt'].decode().splitlines() if p!=s.OTEL_TRACE_COORD[0])).encode()})
            self.assertEqual(audit.validate(missing_package,payload)['unresolvedFindings'],1)
            duplicate=copy.deepcopy(raw)
            duplicate['module-downloads.json']+=('\n'+json.dumps({'Path':s.OTEL_TRACE_COORD[0],'Version':'v1.47.0','Sum':'h1:'+'A'*43+'=','GoModSum':'h1:'+'A'*43+'='})).encode()
            self.assertEqual(audit.validate(duplicate,otel_version_advisory(duplicate,proof))['unresolvedFindings'],1)
            changed_doc=copy.deepcopy(official);changed_doc['vulnerabilities'][0]['vulnerable_version_range']='>= 1.0.0-RC1'
            with self.assertRaises(ValueError):audit.official_otel_proof_from_bytes(json.dumps(changed_doc).encode())
            changed_doc=copy.deepcopy(official);changed_doc['references']=[]
            with self.assertRaises(ValueError):audit.official_otel_proof_from_bytes(json.dumps(changed_doc).encode())
            selected=s.json_stream(raw['module-downloads.json']);next(x for x in selected if x['Path']==s.OTEL_TRACE_COORD[0])['GoModSum']='h1:'+'A'*43+'='
            bad=dict(raw,**{'module-downloads.json':('\n'.join(json.dumps(x) for x in selected)).encode()})
            with self.assertRaises(ValueError):s.validate_raw(bad,'a'*64,'a'*64)

    def test_official_public_advisory_workflow_authentication_isolated(self):
        token='synthetic-short-lived-read-context'
        env={'GITHUB_ACTIONS':'true','GITHUB_REPOSITORY_ID':'1510230919','GITHUB_API_URL':'https://api.github.com',
             audit.PUBLIC_ADVISORY_TOKEN_ENV:token}
        self.assertEqual(audit.pop_public_advisory_token(env),token)
        self.assertNotIn(audit.PUBLIC_ADVISORY_TOKEN_ENV,env)
        req=audit.official_otel_request(env,token)
        self.assertEqual(req.full_url,s.OTEL_TRACE_ADVISORY_URL)
        self.assertEqual(req.get_method(),'GET')
        self.assertEqual(req.get_header('Authorization'),'Bearer '+token)
        self.assertIsNone(audit.official_otel_request({},None).get_header('Authorization'))
        for bad,secret in ((env,None),({**env,'GITHUB_API_URL':'https://example.invalid'},token),({},token)):
            with self.assertRaises(ValueError):audit.official_otel_request(bad,secret)
        with self.assertRaises(ValueError):audit.NoRedirect().redirect_request(req,None,302,'redirect',{},'https://example.invalid')
        error=HTTPError(s.OTEL_TRACE_ADVISORY_URL,403,'synthetic forbidden',
            {'X-RateLimit-Remaining':'0','X-RateLimit-Reset':'1761000000','Retry-After':'120','X-Other':token},io.BytesIO(b'private synthetic body'))
        class Failure:
            def open(self,*args,**kwargs):raise error
        with patch.dict(os.environ,env,clear=True),patch.object(audit,'_PUBLIC_ADVISORY_TOKEN',token),patch.object(audit,'build_opener',return_value=Failure()):
            output=io.StringIO()
            with redirect_stdout(output),self.assertRaisesRegex(ValueError,'no identity fallback or retry'):audit.collect_official_otel_proof()
            recorded=output.getvalue();self.assertNotIn(token,recorded);self.assertNotIn('private synthetic body',recorded);self.assertIn('"status": 403',recorded);self.assertIn('"X-RateLimit-Remaining": 0',recorded)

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
