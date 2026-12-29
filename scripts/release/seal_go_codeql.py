"""Retain PR-only Go source scan originals without exposing plaintext SARIF or logs."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import zipfile
import sealed_scan_reports as crypto

FILES=('codeql-version.json','codeql-executable.sha256','database-create.log','database-analyze.log','go-codeql.sarif','receipt.json')
LIMIT=64*1024*1024
TOTAL=160*1024*1024


def require(ok,why):
    if not ok: raise ValueError(why)


def sha(raw): return hashlib.sha256(raw).hexdigest()


def identity(source,head,run,attempt):
    require(crypto.SHA.fullmatch(source) and crypto.SHA.fullmatch(head) and crypto.RUN.fullmatch(run) and re.fullmatch('[1-9][0-9]*',attempt),'invalid Go PR source/run/attempt identity')


def prepare(private,encoded):
    require(not private.exists(), 'Go report directory already exists')
    private.mkdir(mode=0o700)
    digest=crypto.recipient(encoded,private/'recipient.pem')
    (private/'recipient.sha256').write_text(digest+'\n',encoding='ascii')
    return digest


def seal(private,public,source,head,run,attempt):
    identity(source,head,run,attempt)
    require(private.is_dir() and not private.is_symlink() and not public.exists(),'private Go report directory missing or public output exists')
    cert=private/'recipient.pem'; require(cert.is_file() and not cert.is_symlink(),'public owner recipient missing')
    recipient_sha=(private/'recipient.sha256').read_text(encoding='ascii').strip()
    der=crypto.openssl(['x509','-in',cert,'-outform','DER']);require(sha(der)==recipient_sha,'recipient identity changed')
    payload={}; total=0
    for name in FILES:
        p=private/name
        if not p.exists():continue
        st=p.lstat();require(stat.S_ISREG(st.st_mode) and not p.is_symlink() and st.st_nlink==1 and 0<=st.st_size<=LIMIT,'invalid raw Go scan file')
        total+=st.st_size; require(total<=TOTAL,'Go scan material exceeds limit'); raw=p.read_bytes();require(len(raw)==st.st_size,'raw input changed while sealing');payload[name]=raw
    entries=[{'name':n,'bytes':len(v),'sha256':sha(v)} for n,v in sorted(payload.items())]
    manifest={'source':source,'prHead':head,'run':run,'attempt':attempt,'version':1,'entries':entries}
    public.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix='seal-',dir=private) as tmp:
        bundle=Path(tmp)/'go-codeql.zip';pending=Path(tmp)/'report.cms'
        with zipfile.ZipFile(bundle,'x',compression=zipfile.ZIP_DEFLATED) as z:
            for name,raw in sorted(payload.items()):z.writestr(name,raw)
            z.writestr('manifest.json',json.dumps(manifest,sort_keys=True).encode())
        crypto.openssl(['cms','-encrypt','-binary','-aes-256-gcm','-in',bundle,'-outform','DER','-out',pending,'-recip',cert,'-keyopt','rsa_padding_mode:oaep'])
        pending.rename(public/'go-codeql-reports.cms')
    report=None
    if 'receipt.json' in payload:
        candidate=json.loads(payload['receipt.json']);require(candidate['source']==source and candidate['prHead']==head and candidate['run']==run and candidate['attempt']==attempt and candidate['uploadedToDefaultSetup'] is False and type(candidate['results']) is int and candidate['results']>=0 and crypto.digest(payload.get('go-codeql.sarif',b''))==candidate['sarifSHA256'] and 'go-codeql.sarif' in payload,'actual Go original identity differs')
        report={k:candidate[k] for k in ('sourceSHA256','sarifSHA256','goVersion','suite','results')}
        require(all(re.fullmatch('[a-f0-9]{64}',report[k]) for k in ('sourceSHA256','sarifSHA256')) and report['goVersion']=='go1.27.5' and report['suite']=='go-code-scanning.qls','unexpected actual Go source receipt')
    version=None
    if 'codeql-version.json' in payload:
        version=json.loads(payload['codeql-version.json']).get('version');require(isinstance(version,str) and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?',version),'unexpected CodeQL tool version')
    exe=None
    if 'codeql-executable.sha256' in payload:
        exe=payload['codeql-executable.sha256'].decode('ascii').strip();require(re.fullmatch('[a-f0-9]{64}',exe),'invalid CodeQL executable identity')
    result={'source':source,'prHead':head,'run':run,'attempt':attempt,'recipientSHA256':recipient_sha,'sealedSHA256':sha((public/'go-codeql-reports.cms').read_bytes()),'files':len(entries),'rawReportPresent':'go-codeql.sarif' in payload,'actualAnalysis':report,'toolVersion':version,'executableSHA256':exe,'uploadedToDefaultSetup':False}
    (public/'receipt-public.json').write_text(json.dumps(result,sort_keys=True)+'\n',encoding='utf8')
    return result


def main():
    q=argparse.ArgumentParser();q.add_argument('operation',choices=('prepare','seal'));args=q.parse_args()
    require(os.environ['GITHUB_REPOSITORY_ID']=='1510230919' and os.environ['GITHUB_EVENT_NAME']=='pull_request','only actual vocational-school PR')
    temp=Path(os.environ['RUNNER_TEMP']).resolve(strict=True);private=temp/'vocschool-go-codeql-private';public=temp/'vocschool-go-codeql-proof'
    if args.operation=='prepare':print(json.dumps({'recipientSHA256':prepare(private,os.environ['PR_SCAN_RECIPIENT_CERT_DER'])}))
    else:print(json.dumps(seal(private,public,os.environ['GITHUB_SHA'],os.environ['PR_HEAD'],os.environ['GITHUB_RUN_ID'],os.environ['GITHUB_RUN_ATTEMPT']),sort_keys=True))


if __name__=='__main__':main()
