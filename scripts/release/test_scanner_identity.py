"""Synthetic provenance contract regressions only; no external source, scanner or network is run."""
import copy
import json
import unittest
from unittest.mock import patch
import scanner_identity as s


def test_fixture():
    checksum='h1:'+'A'*43+'='
    root={'Path':'github.com/aquasecurity/trivy','Main':True}
    net={'Path':'golang.org/x/net','Version':'v0.64.0','Sum':s.ORIGINAL['x_net_sum'],'GoModSum':checksum}
    others=[{'Path':f'example.invalid/synthetic-{i}','Version':'v1.0.0','Sum':checksum,'GoModSum':checksum} for i in range(101)]
    resolved=[net,*others]
    raw={
        'source-identity.txt':('\n'.join(k+'='+v for k,v in s.ORIGINAL.items())+'\n').encode(),
        'source-archive.json':json.dumps({'moduleH1':s.ORIGINAL['module_sum'],'zipSHA256':'a'*64,'zipBytes':500,'files':101}).encode(),
        'original-go.mod':b'module example.invalid/synthetic-only\n',
        'original-go.sum':b'synthetic-original-sum',
        'go.mod':b'module example.invalid/synthetic-only\nrequire (\n golang.org/x/net v0.64.0\n)\n',
        'go.sum':('golang.org/x/net v0.64.0 '+s.ORIGINAL['x_net_sum']+'\n').encode(),
        'module-downloads.json':('\n'.join(json.dumps(a) for a in resolved)).encode(),
        'selected-modules.json':('\n'.join(json.dumps(a) for a in (root,*resolved))).encode(),
        'compiled-packages.txt':('github.com/aquasecurity/trivy/cmd/trivy\n'+'\n'.join(a['Path'] for a in others)).encode(),
        'build-info.txt':('synthetic-path: go1.27.5\n'+'\n'.join('\tdep\t'+a['Path']+'\t'+a['Version']+'\t'+a['Sum'] for a in resolved)).encode(),
        'LICENSE':b'Synthetic placeholder; never an actual upstream source/license receipt',
    }
    return raw


def synthetic_hashes(raw):
    return patch.multiple(s, ORIGINAL_MOD_SHA=s.digest(raw['original-go.mod']),LICENSE_SHA=s.digest(raw['LICENSE']))


class ScannerIdentityTests(unittest.TestCase):
    def test_resolved_compiled_and_runtime_identity(self):
        raw=test_fixture();binary='a'*64
        with synthetic_hashes(raw):
            receipt=s.validate_raw(raw,binary,binary)
            self.assertEqual(receipt['compiledModules'],102)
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

if __name__=='__main__':unittest.main()
