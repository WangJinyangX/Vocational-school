"""All actual Go module coordinates queried against the public OSV advisory API.

Only official public module names/versions are sent; no project or user data.
Record the exact unmodified response bytes (including pagination) for independent review.
"""
import base64
import datetime
import json
import os
import re
from email.utils import parsedate_to_datetime
from urllib.error import HTTPError
from urllib.request import Request, build_opener, HTTPRedirectHandler

import scanner_identity as identity

ENDPOINT='https://api.osv.dev/v1/querybatch'
LIMIT=4*1024*1024
BATCH=100
PUBLIC_ADVISORY_TOKEN_ENV='VOCSCHOOL_PUBLIC_ADVISORY_TOKEN'


def pop_public_advisory_token(environment):
    # This is the existing short-lived, repository-scoped, read-only workflow
    # context. Remove it at import, before the candidate launches subprocesses
    # or copies its environment for the actual Docker and business fixtures.
    return environment.pop(PUBLIC_ADVISORY_TOKEN_ENV,None)


_PUBLIC_ADVISORY_TOKEN=pop_public_advisory_token(os.environ)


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


def official_otel_proof_from_bytes(raw):
    # Only retain identities, affected versions and a digest of the authoritative
    # public GitHub record. Do not forward advisory descriptions or diagnostics.
    expected=identity.OTEL_TRACE_OFFICIAL_SCOPE
    # Reuse the already independently retained *identical* official raw response.
    # The actual current request is mandatory. Any wire-byte change is a new
    # evidence object and must be independently reviewed; never trust a digest
    # just because it has the right syntax or the affected range looks similar.
    require(identity.digest(raw)==expected['reviewedOfficialAdvisorySHA256'],
            'official raw advisory response differs from independently retained bytes')
    data=json.loads(raw)
    require(data.get('ghsa_id')==expected['ghsa'] and data.get('url')==identity.OTEL_TRACE_ADVISORY_URL and
            data.get('type')=='reviewed' and 'withdrawn_at' in data and data['withdrawn_at'] is None and
            data.get('source_code_location')=='https://github.com/open-telemetry/opentelemetry-go','official affected-version record identity changed')
    entries=data.get('vulnerabilities');require(isinstance(entries,list),'official affected versions missing')
    def version_record(path):
        rows=[x for x in entries if x.get('package')=={'ecosystem':'go','name':path}]
        require(len(rows)==1 and 'vulnerable_version_range' in rows[0] and 'first_patched_version' in rows[0],'official affected-version package absent or ambiguous')
        return rows[0].get('vulnerable_version_range'),rows[0].get('first_patched_version')
    require(version_record(expected['package'])==(expected['affectedRange'],expected['firstPatchedVersion']),
            'official historical aggregate-module affected range changed')
    for leaf,affected in expected['transportRanges'].items():
        require(version_record(expected['package']+'/'+leaf)==(affected,expected['transportFixedVersion']),
                'official repaired transport-module range changed')
    refs=data.get('references')
    need={'https://github.com/open-telemetry/opentelemetry-go/commit/'+expected['fixCommit'],
          'https://github.com/open-telemetry/opentelemetry-go/releases/tag/v1.48.0'}
    require(isinstance(refs,list) and need<=set(refs),'official fix or release reference changed')
    return {'endpoint':identity.OTEL_TRACE_ADVISORY_URL,'responseSHA256':identity.digest(raw),'scope':expected}


def official_otel_request(environment,token):
    headers={'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28',
             'User-Agent':'vocschool-maintenance'}
    if environment.get('GITHUB_ACTIONS')=='true':
        require(environment.get('GITHUB_REPOSITORY_ID')=='1510230919' and
                environment.get('GITHUB_API_URL')=='https://api.github.com' and
                isinstance(token,str) and 16<=len(token)<=1024 and not re.search(r'\s',token),
                'existing official read-only workflow authentication unavailable')
        headers['Authorization']='Bearer '+token
    else:
        require(token is None,'workflow advisory token not permitted outside repository CI')
    # This request is always a single GET to the exact official public advisory.
    # The existing NoRedirect handler forbids forwarding the authorization.
    return Request(identity.OTEL_TRACE_ADVISORY_URL,headers=headers,method='GET')


def official_http_failure(error):
    # Do not read the response body or print the exception/request headers.
    # Respect rate-limit and Retry-After information; a failed request stops,
    # never retries with another identity or falls back to anonymous access.
    safe={'status':error.code}
    for key in ('X-RateLimit-Remaining','X-RateLimit-Reset','Retry-After'):
        value=error.headers.get(key,'') if error.headers is not None else ''
        if re.fullmatch(r'[0-9]{1,15}',value):safe[key]=int(value)
        elif key=='Retry-After' and value:
            try:
                date=parsedate_to_datetime(value)
                if date.tzinfo is not None:safe[key]=date.astimezone(datetime.timezone.utc).isoformat()
            except (ValueError,TypeError,OverflowError):pass
    return safe


def collect_official_otel_proof():
    opener=build_opener(NoRedirect());req=official_otel_request(os.environ,_PUBLIC_ADVISORY_TOKEN)
    try:
        with opener.open(req,timeout=90) as response:
            require(response.status==200 and response.geturl()==identity.OTEL_TRACE_ADVISORY_URL,'unexpected official advisory endpoint')
            raw=response.read(LIMIT+1)
    except HTTPError as error:
        safe=official_http_failure(error);error.close()
        print('OFFICIAL_ADVISORY_HTTP_FAILURE',json.dumps(safe,sort_keys=True),flush=True)
        raise ValueError('official public advisory HTTP failure; no identity fallback or retry') from None
    require(0<len(raw)<=LIMIT,'official advisory response too large')
    return official_otel_proof_from_bytes(raw),raw


def collect(raw_inputs,path):
    rows,_=identity.module_coordinates(raw_inputs)
    _,official_raw=collect_coordinates(rows,"Go",path,reviewed_go=True)
    payload=path.read_bytes()
    require(('officialVersionRangeEvidence' in json.loads(payload))==isinstance(official_raw,bytes),
            'current hosted official advisory bytes absent or unrelated')
    return validate(raw_inputs,payload,official_raw=official_raw)


def collect_coordinates(rows,ecosystem,path,reviewed_go=False):
    require(ecosystem in {"Go","Maven"} and rows==sorted(set(rows)) and rows,"invalid advisory scope")
    require(not reviewed_go or ecosystem=="Go",'official Go review scope used with another ecosystem')
    opener=build_opener(NoRedirect()); records=[]; found=set(); official=None; official_raw=None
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
        if reviewed_go and (*identity.OTEL_TRACE_COORD,identity.OTEL_TRACE_ID) in found:
            official,official_raw=collect_official_otel_proof()
    finally:
        document={'endpoint':ENDPOINT,'batchSize':BATCH,'coordinateSHA256':identity.coordinate_digest(rows),'checkedAt':datetime.datetime.now(datetime.timezone.utc).isoformat(),'pages':records}
        if official is not None:document['officialVersionRangeEvidence']=official
        payload=encode(document)
        # Preserve the raw responses before enforcing a no-known-finding gate.
        require(len(payload)<=32*1024**2,'advisory receipt too large')
        with path.open('xb') as stream:stream.write(payload)
    summary=validate_coordinates(rows,ecosystem,payload)
    return (summary,official_raw) if reviewed_go else summary


def validate(raw_inputs,payload,official_raw=None):
    rows,_=identity.module_coordinates(raw_inputs)
    report,findings=_validated_coordinates(rows,"Go",payload)
    approved={(*identity.LEGACY_DOCKER_COORD,i) for i in identity.LEGACY_DOCKER_IDS}
    docker_matches={r for r in findings if r[0]==identity.LEGACY_DOCKER_COORD[0]}
    # Keep all 12 original matching records, their exact version, descriptor
    # evidence, full graph, compiler/test and raw linked coordinates. Do not
    # apply this limited disposition if any original identity or role changes.
    disposed=approved if docker_matches==approved and identity.legacy_docker_scope_proven(raw_inputs) else set()
    trace=(*identity.OTEL_TRACE_COORD,identity.OTEL_TRACE_ID)
    trace_matches={r for r in findings if r[0]==identity.OTEL_TRACE_COORD[0]}
    proof=json.loads(payload).get('officialVersionRangeEvidence')
    # Actual hosted collection supplies the exact currently fetched public raw in
    # memory. Independent offline review may supply the existing independently
    # retained byte-identical raw, or check the same pinned reviewed digest. No
    # additional public artifact contains the official advisory body.
    raw_matches=True
    if official_raw is not None:
        try:raw_matches=official_otel_proof_from_bytes(official_raw)==proof
        except (ValueError,TypeError,KeyError):raw_matches=False
    version_scope=({trace} if trace_matches=={trace} and raw_matches and identity.official_otel_scope_matches(proof)
                    and identity.otel_trace_version_scope_proven(raw_inputs) else set())
    remaining=findings-disposed-version_scope
    report.update(outOfExecutionScopeFindings=[list(r) for r in sorted(disposed)],
                  outOfAffectedVersionRangeFindings=[list(r) for r in sorted(version_scope)],
                  officialVersionRangeProof=proof if version_scope else None,unresolvedFindings=len(remaining),
                  unresolvedFindingCoordinates=[list(r) for r in sorted(remaining)],scopeRoleSHA256=identity.digest(identity.module_roles_bytes(raw_inputs)))
    return report


def validate_coordinates(rows,ecosystem,payload):
    # General callers retain their complete original raw finding count.
    # Any exact independently reviewed stage-specific treatment must be validated
    # separately against physical input evidence, not suppressed in this query.
    return _validated_coordinates(rows,ecosystem,payload)[0]


def _validated_coordinates(rows,ecosystem,payload):
    require(ecosystem in {"Go","Maven"} and rows==sorted(set(rows)) and rows,"invalid advisory scope")
    data=json.loads(payload);keys={'endpoint','batchSize','coordinateSHA256','checkedAt','pages'}
    allowed=(keys,keys|{'officialVersionRangeEvidence'}) if ecosystem=='Go' else (keys,)
    require(set(data) in allowed and data['endpoint']==ENDPOINT and data['batchSize']==BATCH and data['coordinateSHA256']==identity.coordinate_digest(rows),'advisory input identity differs')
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
    if 'officialVersionRangeEvidence' in data:
        require((*identity.OTEL_TRACE_COORD,identity.OTEL_TRACE_ID) in findings,'unrelated affected-version proof')
    return {'endpoint':ENDPOINT,'coordinates':len(rows),'coordinateSHA256':identity.coordinate_digest(rows),
            'responsePages':ix,'knownFindings':len(findings),'checkedAt':data['checkedAt'],'rawSHA256':identity.digest(payload)}, findings
