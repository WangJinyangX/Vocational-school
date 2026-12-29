"""All actual Go module coordinates queried against the public OSV advisory API.

Only official public module names/versions are sent; no project or user data.
Record the exact unmodified response bytes (including pagination) for independent review.
"""
import base64
import datetime
import json
import re
from urllib.request import Request, build_opener, HTTPRedirectHandler

import scanner_identity as identity

ENDPOINT='https://api.osv.dev/v1/querybatch'
LIMIT=4*1024*1024
BATCH=100


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('unexpected advisory endpoint redirect')


def require(ok, message):
    if not ok: raise ValueError(message)


def encode(obj):
    return (json.dumps(obj,sort_keys=True,separators=(',',':'))+'\n').encode()


def queries(rows,ecosystem="Go"):
    return [{'package':{'ecosystem':ecosystem,'name':path},'version':version} for path,version in rows]


def evaluate(pending,raw,findings):
    result=json.loads(raw); groups=result.get('results')
    require(isinstance(groups,list) and len(groups)==len(pending) and set(result)=={'results'},'incomplete advisory batch')
    next_pending=[]
    for query,group in zip(pending,groups,strict=True):
        require(isinstance(group,dict) and not set(group)-{'vulns','next_page_token'} and isinstance(group.get('vulns',[]),list),'unexpected advisory record')
        key=(query['package']['name'],query['version'])
        for row in group.get('vulns',[]):
            ident=row.get('id') if isinstance(row,dict) else None
            require(isinstance(ident,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]{1,200}',ident),'missing advisory identity')
            findings.add((key[0],key[1],ident))
        token=group.get('next_page_token')
        if token:
            require(isinstance(token,str) and len(token)<=8192 and token!=query.get('page_token'),'invalid advisory pagination token')
            next_pending.append({**{k:v for k,v in query.items() if k!='page_token'},'page_token':token})
        else:require('next_page_token' not in group or token=='','invalid advisory pagination')
    return next_pending


def collect(raw_inputs,path):
    rows,_=identity.module_coordinates(raw_inputs)
    collect_coordinates(rows,"Go",path)
    return validate(raw_inputs,path.read_bytes())


def collect_coordinates(rows,ecosystem,path):
    require(ecosystem in {"Go","Maven"} and rows==sorted(set(rows)) and rows,"invalid advisory scope")
    opener=build_opener(NoRedirect()); records=[]; found=set()
    try:
        for start in range(0,len(rows),BATCH):
            pending=queries(rows[start:start+BATCH],ecosystem); pages=0
            while pending:
                pages+=1;require(pages<=50,'advisory pagination limit exceeded')
                request=encode({'queries':pending})
                req=Request(ENDPOINT,data=request,headers={'Content-Type':'application/json','User-Agent':'vocschool-maintenance'},method='POST')
                with opener.open(req,timeout=90) as response:
                    require(response.status==200 and response.geturl()==ENDPOINT,'unexpected advisory result endpoint')
                    raw=response.read(LIMIT+1)
                require(0<len(raw)<=LIMIT,'advisory response too large')
                records.append({'queries':pending,'responseBase64':base64.b64encode(raw).decode('ascii')})
                pending=evaluate(pending,raw,found)
    finally:
        payload=encode({'endpoint':ENDPOINT,'batchSize':BATCH,'coordinateSHA256':identity.coordinate_digest(rows),'checkedAt':datetime.datetime.now(datetime.timezone.utc).isoformat(),'pages':records})
        # Preserve the raw responses before enforcing a no-known-finding gate.
        require(len(payload)<=32*1024**2,'advisory receipt too large')
        with path.open('xb') as stream:stream.write(payload)
    return validate_coordinates(rows,ecosystem,payload)


def validate(raw_inputs,payload):
    rows,_=identity.module_coordinates(raw_inputs)
    report,findings=_validated_coordinates(rows,"Go",payload)
    approved={(*identity.LEGACY_DOCKER_COORD,i) for i in identity.LEGACY_DOCKER_IDS}
    docker_matches={r for r in findings if r[0]==identity.LEGACY_DOCKER_COORD[0]}
    # Keep all 12 original matching records, their exact version, descriptor
    # evidence, full graph, compiler/test and raw linked coordinates. Do not
    # apply this limited disposition if any original identity or role changes.
    disposed=approved if docker_matches==approved and identity.legacy_docker_scope_proven(raw_inputs) else set()
    remaining=findings-disposed
    report.update(outOfExecutionScopeFindings=[list(r) for r in sorted(disposed)],unresolvedFindings=len(remaining),
                  unresolvedFindingCoordinates=[list(r) for r in sorted(remaining)],scopeRoleSHA256=identity.digest(identity.module_roles_bytes(raw_inputs)))
    return report


def validate_coordinates(rows,ecosystem,payload):
    # General callers retain their complete original raw finding count.
    # Any exact independently reviewed stage-specific treatment must be validated
    # separately against physical input evidence, not suppressed in this query.
    return _validated_coordinates(rows,ecosystem,payload)[0]


def _validated_coordinates(rows,ecosystem,payload):
    require(ecosystem in {"Go","Maven"} and rows==sorted(set(rows)) and rows,"invalid advisory scope")
    data=json.loads(payload)
    require(set(data)=={'endpoint','batchSize','coordinateSHA256','checkedAt','pages'} and data['endpoint']==ENDPOINT and data['batchSize']==BATCH and data['coordinateSHA256']==identity.coordinate_digest(rows),'advisory input identity differs')
    checked=datetime.datetime.fromisoformat(data['checkedAt']); require(checked.utcoffset()==datetime.timedelta(0),'advisory UTC timestamp missing')
    records=data['pages'];require(isinstance(records,list),'missing advisory original responses')
    ix=0; findings=set()
    for start in range(0,len(rows),BATCH):
        pending=queries(rows[start:start+BATCH],ecosystem); pages=0
        while pending:
            pages+=1;require(pages<=50 and ix<len(records),'advisory response missing')
            page=records[ix];ix+=1
            require(set(page)=={'queries','responseBase64'} and page['queries']==pending,'missing, changed or repeated advisory query coordinate')
            raw=base64.b64decode(page['responseBase64'],validate=True)
            require(0<len(raw)<=LIMIT,'invalid original advisory response length')
            pending=evaluate(pending,raw,findings)
    require(ix==len(records),'unexpected additional advisory response')
    return {'endpoint':ENDPOINT,'coordinates':len(rows),'coordinateSHA256':identity.coordinate_digest(rows),
            'responsePages':ix,'knownFindings':len(findings),'checkedAt':data['checkedAt'],'rawSHA256':identity.digest(payload)}, findings
