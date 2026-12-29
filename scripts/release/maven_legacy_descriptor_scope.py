"""Exact independent-review boundary for one old, non-executed Maven descriptor.

The original public advisory is retained. This is not a POM filter or a
scanner exception. Each actual stage must prove all its current JARs are
the exact reviewed bytes, actual loaded realms contain the maintained code,
and its complete actual application object has the reviewed 56 libraries.
Any new or changed material, finding, or missing proof is unresolved.
"""
import hashlib
import json
from pathlib import Path

import scanner_module_audit as advisory

SPEC=Path(__file__).with_name('maven-reviewed-plexus-descriptor-scope-v1.json')
SPEC_SHA='0c0d5dea669836c4c5f80775f638ef9fa498b4d658f87c9033110cf4473333ee'
FINDING=('org.codehaus.plexus:plexus-utils','3.6.0','GHSA-6fmv-xxpf-w3cw')
DESCRIPTOR_SHA='6138300481471c7fe6aeb115f912961f886e1a46ee9c2bd2841b65184824da28'
RUNTIME_COUNT=56


def require(ok,message):
    if not ok:raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def object_digest(obj):
    return digest(advisory.encode(obj))


def reviewed_spec():
    raw=SPEC.read_bytes()
    require(digest(raw)==SPEC_SHA,'reviewed precise Maven scope input differs')
    value=json.loads(raw)
    require(value['schema']=='vocschool-reviewed-plexus-descriptor-scope-v1' and value['originalFinding']==list(FINDING) and len(value['approvedPublicArchives'])==223 and len(value['reviewedApplication']['runtimeLibraries'])==RUNTIME_COUNT,'reviewed precise Maven scope input incomplete')
    require(len(value['officialDescriptorInputs'])==4 and len(value['actualPlexusClassRealmEntries'])==4,'reviewed descriptor or realm identities incomplete')
    return value


def row_identity(row):
    return {k:row[k] for k in ('role','path','coordinate','sha256','bytes')}|{'inspectionSHA256':object_digest(row['inspection'])}


def bound_libraries(application):
    return [{k:n[k] for k in ('memberPathSHA256','sha256','bytes')} for n in application['inspection']['nestedArchives']]


def prove(spec,resolver,archive,realm,pom_sha,jar_sha):
    if pom_sha!=spec['projectPomSHA256']:return False
    rows={(r['name'],r['version']):r for r in resolver}
    if len(rows)!=len(resolver):return False
    old=rows.get(FINDING[:2])
    if old is None or old['files']!={'plexus-utils-3.6.0.pom':DESCRIPTOR_SHA}:return False
    # The exact upstream resources/shade/filtering POM descriptors explain the
    # original physical metadata resolution. Do not accept a generic POM-only
    # record with a different official identity.
    for expected in spec['officialDescriptorInputs']:
        key=(expected['name'],expected['version']);row=rows.get(key)
        filename=key[0].split(':')[1]+'-'+key[1]+'.pom'
        if row is None or row['files'].get(filename)!=expected['pomSHA256']:return False
    actual_plexus=[x for x in realm.decode('ascii').splitlines() if ':plexus-utils:' in x]
    if actual_plexus!=spec['actualPlexusClassRealmEntries']:return False
    # The current stage may omit real test-only JARs that it did not resolve.
    # All actually present JARs, including each launcher and any nested archive,
    # still must match reviewed path, coordinate, full byte digest and inspection.
    allowed={object_digest(r) for r in spec['approvedPublicArchives']}
    current=archive['publicArchives']
    if not current or not all(object_digest(row_identity(r)) in allowed for r in current):return False
    app=archive['application'];reference=spec['reviewedApplication']
    if (app['sha256']!=jar_sha or app['sha256']!=reference['sha256'] or app['bytes']!=reference['bytes'] or
        object_digest(app['inspection'])!=reference['inspectionSHA256']):return False
    actual_libraries=bound_libraries(app)
    if actual_libraries!=reference['runtimeLibraries'] or len(actual_libraries)!=RUNTIME_COUNT or len({n['sha256'] for n in actual_libraries})!=RUNTIME_COUNT:return False
    if app['inspection']['markers'] or app['inspection']['plexusMetadata']:return False
    # Require current physical source objects for all actual application nested
    # hashes, including Boot jarmode tools which is itself nested in an actual
    # public loader-tools JAR. Old evidence alone cannot establish this.
    physical=set()
    def visit(inspect):
        for item in inspect['nestedArchives']:
            physical.add(item['sha256']);visit(item['inspection'])
    for row in current:
        physical.add(row['sha256']);visit(row['inspection'])
    return {v['sha256'] for v in actual_libraries}<=physical


def proof_fields(spec,resolver_sha,archive_summary,realm_sha,pom_sha):
    return {'reviewedSpecSHA256':SPEC_SHA,'reviewedEvidence':spec['proofOfIndependentReview'],
            'exactFinding':list(FINDING),'descriptorSHA256':DESCRIPTOR_SHA,'projectPomSHA256':pom_sha,
            'actualResolverInventorySHA256':resolver_sha,'actualArchiveInventorySHA256':archive_summary['inventorySHA256'],
            'actualClassRealmSHA256':realm_sha,'actualApplicationSHA256':archive_summary['actualApplicationSHA256'],
            'matchedActualPublicArchives':archive_summary['publicArchiveCount'],'matchedActualRuntimeLibraries':RUNTIME_COUNT}


def classify(coordinates,advisory_raw,resolver_raw,archive_raw,realm_raw,pom_sha,jar_sha,archive_summary):
    report,findings=advisory._validated_coordinates(coordinates,'Maven',advisory_raw)
    disposed=set();proof=None
    # If there is ANY other original match, changed identity or missing proof,
    # the stage remains blocked. Preserve the complete original advisory pages.
    if findings=={FINDING}:
        spec=reviewed_spec()
        if prove(spec,json.loads(resolver_raw),json.loads(archive_raw),realm_raw,pom_sha,jar_sha):
            disposed={FINDING}
            proof=proof_fields(spec,digest(resolver_raw),archive_summary,digest(realm_raw),pom_sha)
    unresolved=findings-disposed
    report.update(outOfExecutionScopeFindings=[list(x) for x in sorted(disposed)],
                  unresolvedFindingCoordinates=[list(x) for x in sorted(unresolved)],
                  unresolvedFindings=len(unresolved),scopeProof=proof)
    return report


def validate_summary(summary):
    a=summary['advisories'];disposed=a['outOfExecutionScopeFindings']
    require(disposed in ([],[list(FINDING)]) and a['unresolvedFindings']==0 and a['unresolvedFindingCoordinates']==[] and a['knownFindings']==len(disposed),'unresolved Maven advisory findings; exact non-executed descriptor not proved')
    if disposed:
        spec=reviewed_spec();archive=summary['archiveInventory']
        require(summary['pomSHA256']==spec['projectPomSHA256'] and summary['appJarSHA256']==spec['reviewedApplication']['sha256'] and archive['actualApplicationSHA256']==summary['appJarSHA256'] and archive['applicationNestedArchives']==RUNTIME_COUNT and archive['publicArchiveCount']<=len(spec['approvedPublicArchives']),'Maven exact reviewed material boundary changed')
        require(a['scopeProof']==proof_fields(spec,summary['resolverInventorySHA256'],archive,summary['classRealm']['sha256'],summary['pomSHA256']),'actual same-stage Maven scope receipt differs')
    else:
        require(a['scopeProof'] is None,'unexpected scope evidence without original match')
