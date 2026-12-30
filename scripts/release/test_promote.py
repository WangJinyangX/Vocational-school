"""Offline publication contract tests. No registry or GitHub writes."""
import json
import hashlib
import unittest
from unittest.mock import patch

import promote as p
from test_scanner_tool_materials import scope_summary_fixture
import scanner_tool_vendor_scope as scope


class PublicationTests(unittest.TestCase):
    def test_only_explicit_manifest_absence_authorizes_push(self):
        missing = json.dumps({"errors": [{"code": "MANIFEST_UNKNOWN"}]})
        p.require_absent_response(404, missing)
        for status, body in [(200, missing), (403, missing), (404, "{}"),
                             (404, '{"errors":[{"code":"DENIED"}]}')]:
            with self.assertRaises(p.Blocked):
                p.require_absent_response(status, body)

    def test_stage_reports_bound_to_reviewed_images(self):
        sha = "a" * 64
        image = "sha256:" + sha
        info = dict(reportSHA256=sha, checkedAt="2026-01-01T00:00:00Z",
                    resultRecords=1, imageID=image, archiveSHA256=sha)
        clean = dict(info, vulnerabilities=0, secrets=0, failedMisconfigurations=0)
        closure = dict(images={n: image for n in p.SERVICES}, appJarSHA256=sha,
                       webActualAssets={"index.html": sha},
                       nativeSourceBuildEvidence={
                           "api": {"/opt/vocmedia/bin/ffmpeg": sha},
                           "db": {"/opt/postgresql/bin/postgres": sha}})
        scanner=dict(identity=p.scanner_identity.ORIGINAL,goVersion="go1.27.5",binarySHA256=scope.policy()["scannerBinarySHA256"],
                     selectedModules=400,compiledModules=380,compiledPackages=1200,testPackages=20,testModules=3,advisoryCoordinateCount=402,advisoryCoordinatesSHA256=sha,compiledCoordinatesSHA256=sha,moduleAdvisories=dict(endpoint="https://api.osv.dev/v1/querybatch",coordinates=402,coordinateSHA256=sha,knownFindings=0,rawSHA256=sha,responsePages=5,checkedAt="2026-01-01T00:00:00+00:00"),
                     files={n:sha for n in p.scanner_identity.PROVENANCE})
        scanner["fixedModuleInputs"]={n:{"version":v,"sum":h} for n,(v,h) in sorted(p.scanner_identity.PATCHED.items())}
        scanner["moduleRolesSHA256"]=sha
        scanner["removedUnusedIndirect"]=p.scanner_identity.REMOVED_UNUSED_INDIRECT
        scanner["moduleAdvisories"].update(outOfExecutionScopeFindings=[],outOfAffectedVersionRangeFindings=[],officialVersionRangeProof=None,unresolvedFindings=0,unresolvedFindingCoordinates=[],scopeRoleSHA256=sha)
        scanner["files"]["original-go.mod"]=p.scanner_identity.ORIGINAL_MOD_SHA
        scanner["files"]["LICENSE"]=p.scanner_identity.LICENSE_SHA
        closure["scannerAuxiliary"]=scanner
        from test_maven_stage_identity import maven_fixture
        maven,_=maven_fixture(hashlib.sha256((p.ROOT/"pom.xml").read_bytes()).hexdigest(),sha,image);closure["mavenBuild"]=maven
        targets = {}
        for svc, (context, stages) in p.full_graph_layout().items():
            recipe = (p.P(context)/"Dockerfile").as_posix()
            for target in (svc, *stages):
                targets[target] = dict(imageID=image, exportBinding=dict(kind="direct-config",config=image,engineID=image), recipe=recipe,
                    recipeSHA256=hashlib.sha256((p.ROOT/recipe).read_bytes()).hexdigest(),
                    platform="linux/amd64", args={"SOURCE_REVISION": sha[:40]},
                    stage=None if target==svc and svc in p.SERVICES else target,
                    dependsOn=sorted(stages) if target==svc else [])
        receipt = dict(sourceCommit=sha[:40], sourceTree=sha[:40],
            buildGraph=dict(sourceCommit=sha[:40], sourceTree=sha[:40], definitionSHA256=sha, metadataSHA256=sha, targets=targets),
            baseImages={n: dict(info, findings=[]) for n in p.base_images(p.ROOT)},
            auxiliaryImages={n: dict(info, findings=[]) for n in p.auxiliary_images(p.ROOT)},
            inputConsumerMap=p.input_dispositions.consumers(p.ROOT, p.full_graph_layout()),
            scannerAuxiliary=scanner.copy(),
            mavenBuild=maven.copy(),
            inputReview=dict(resolved=[], unresolved=[]),
            toolchains={n: dict(clean, outputs=v) for n, v in p.build_outputs(closure).items()},
            fullScans={n: clean.copy() for n in [*p.SERVICES, "source"]},
            images={n: dict(id=image, tag=n) for n in p.SERVICES},
            archiveIdentity={n: dict(configSHA256=image) for n in p.SERVICES})
        for kind,path in ((p.scanner_identity.BUILD,"opt/scanner/bin/trivy"),(p.scanner_identity.RUNTIME,"usr/local/bin/trivy")):
            receipt['toolchains'][kind]['binaryInventory']=dict(target=path,**scope.policy()["scannerBinaryInventory"])
        receipt["toolchains"][p.scanner_identity.BUILD].update(goToolMaterialSHA256=sha,goToolVendorAdvisories=scope_summary_fixture(sha,image,receipt["fullScans"]))
        with patch.object(p, "SOURCE_RECEIPT_AT", "2026-01-01T00:01:00Z", create=True):
            p.validate_reports(receipt, closure)
            for target, change in (
                (next(iter(receipt["baseImages"].values())), dict(resultRecords=0)),
                (receipt["toolchains"]["java-tools"], dict(outputs={})),
                (receipt["buildGraph"]["targets"]["api"], dict(dependsOn=[])),
                (receipt["buildGraph"]["targets"]["java-tools"], dict(imageID="sha256:"+"b"*64)),
                (next(iter(receipt["auxiliaryImages"].values())), dict(resultRecords=0)),
                (next(iter(receipt["auxiliaryImages"].values())), dict(findings=[{"Severity":"LOW"}])),
                (receipt["inputReview"], dict(unresolved=[{"Severity":"LOW"}])),
                (receipt["fullScans"]["db"], dict(archiveSHA256="")),
                (receipt["fullScans"]["api"], dict(checkedAt="2026-01-02T00:00:00Z")),
                (receipt["archiveIdentity"]["web"], dict(configSHA256="sha256:" + "b"*64)),
                (receipt["toolchains"]["media-tools"], dict(secrets=1)),
                (receipt["toolchains"][p.scanner_identity.BUILD],dict(goToolVendorAdvisories={"coordinates":14,"knownFindings":1,"unresolvedFindings":1})),
                (receipt["scannerAuxiliary"], dict(binarySHA256="b"*64)),
                (receipt["toolchains"][p.scanner_identity.RUNTIME], dict(outputs={})),
                (receipt["buildGraph"]["targets"][p.scanner_identity.RUNTIME], dict(dependsOn=[])),
            ):
                with patch.dict(target, change):
                    self.assertRaises(p.Blocked, p.validate_reports, receipt, closure)

    def test_source_available_before_runtime(self):
        def time(n):
            return f"2026-01-01T00:00:0{n}Z"

        sha = "a" * 64
        src = p.PREFIX + "-source.zip"
        details = dict(RELEASE_ID=7, SOURCE_RECEIPT_AT=time(4),
                       SOURCE_RELEASE_PUBLISHED_AT=time(3),
                       SOURCE_ASSETS={src: (1, 123, sha)},
                       SOURCE_ASSET_TIMES={src: (time(1), time(2))},
                       RUNTIME_ASSET_ID=2, RUNTIME_SHA=sha, RUNTIME_SIZE=123,
                       RUNTIME_CREATED_AT=time(5), RUNTIME_UPDATED_AT=time(6))
        assets = [dict(name=name, id=i, size=123, digest="sha256:" + sha,
                       state="uploaded", browser_download_url=p.DL + name,
                       created_at=time(start), updated_at=time(start + 1))
                  for i, name, start in [(1, src, 1), (2, p.RUNTIME, 5)]]
        r = dict(id=7, tag_name=p.TAG, name="Vocational-school " + p.TAG, draft=False,
                 prerelease=True, published_at=time(3), assets=assets)
        with patch.multiple(p, create=True, **details):
            self.assertEqual(set(p.validate_release(r)), {src, p.RUNTIME})
            for changed in (dict(prerelease=False), dict(tag_name="v0.0.0"),
                            dict(assets=assets[:1]), dict(assets=assets + assets[:1])):
                self.assertRaises(p.Blocked, p.validate_release, r | changed)
            for when in (time(2), time(3), time(5), time(6)):
                with patch.object(p, "SOURCE_RECEIPT_AT", when):
                    self.assertRaises(p.Blocked, p.validate_release, r)
            assets[0]["digest"] = "sha256:" + "0" * 64
            self.assertRaises(p.Blocked, p.validate_release, r)


if __name__ == "__main__":
    unittest.main()
