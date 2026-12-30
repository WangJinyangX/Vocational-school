"""Publish a reviewed archive without rebuilding or overwriting existing tags."""

from candidate import (
    archive_identity, auxiliary_images, base_images, build_outputs, full_graph_layout, ROOT, TOOL_STAGES, VERSION, REPO, OWNER, S, SERVICES, scope_allowed
)
import base64, datetime, gzip, hashlib, io, json, os, pathlib, re, subprocess, sys, tarfile, tempfile, urllib.error, urllib.parse, urllib.request, zipfile
import input_dispositions
import scanner_identity
import scanner_tool_materials
import scanner_tool_vendor_scope
import maven_stage_identity

P = pathlib.Path
REPO_ID = 1510230919
TAG = "v" + VERSION
PREFIX = "Vocational-school-" + TAG
RUNTIME = PREFIX + "-runtime-images.tar.gz"
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA = re.compile(r"^[0-9a-f]{64}$")
API = "https://api.github.com/repos/" + REPO
DL = "https://github.com/" + REPO + "/releases/download/" + TAG + "/"
ACCEPT = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json"
ALLOWED = {
    "api.github.com",
    "github.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
    "github-releases.githubusercontent.com",
    "pkg-containers.githubusercontent.com",
    "ghcr.io",
}


class Blocked(Exception):
    pass


def req(ok, msg="strict identity gate blocked"):
    if not ok:
        raise Blocked(msg)


def allowed(u):
    x = urllib.parse.urlsplit(u)
    return (
        x.scheme == "https"
        and x.hostname in ALLOWED
        and x.username is None
        and x.password is None
        and x.port in (None, 443)
    )


class SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, q, fp, code, msg, headers, newurl):
        req(allowed(newurl), "official redirect rejected")
        r = super().redirect_request(q, fp, code, msg, headers, newurl)
        if (
            r is not None
            and urllib.parse.urlsplit(q.full_url).hostname
            != urllib.parse.urlsplit(newurl).hostname
        ):
            r.remove_header("Authorization")
            r.unredirected_hdrs.pop("Authorization", None)
        return r


OP = urllib.request.build_opener(SafeRedirect())


def opened(url, headers=None):
    req(allowed(url), "unapproved endpoint")
    return OP.open(
        urllib.request.Request(
            url,
            headers={
                "User-Agent": "Vocational-school-promotion",
                "Accept-Encoding": "identity",
                **(headers or {}),
            },
        ),
        timeout=180,
    )


def http_bytes(url, headers=None, limit=5 * 1024**2):
    try:
        r = opened(url, headers)
    except urllib.error.HTTPError as e:
        r = e
    except urllib.error.URLError:
        raise Blocked("ordinary official HTTPS network error; stop") from None
    except TimeoutError:
        raise Blocked("ordinary official HTTPS timeout; stop") from None
    except Exception:
        raise Blocked("ordinary official HTTPS transport error; stop") from None
    with r:
        b = r.read(limit + 1)
        req(len(b) <= limit, "official metadata exceeded limit")
        return r.status, b, dict(r.headers.items())


def gh(path):
    code, b, _ = http_bytes(
        API + path,
        {
            "Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    req(code == 200, f"public GitHub metadata HTTP {code}; stop")
    return json.loads(b)


def hashstream(f):
    h = hashlib.sha256()
    n = 0
    for b in iter(lambda: f.read(1024 * 1024), b""):
        h.update(b)
        n += len(b)
    return h.hexdigest(), n


def pathhash(p):
    with p.open("rb") as f:
        return hashstream(f)


def tagref(svc, tag=TAG):
    return "ghcr.io/wangjinyangx/vocational-school-" + svc + ":" + tag


def package(svc):
    return "wangjinyangx/vocational-school-" + svc


def load_review(review):
    global TREE, RELEASE_ID, OLD_TAG, OLD_S, OLD_RELEASE_ID, OLD_MANIFESTS
    global SOURCE_RECEIPT_AT, SOURCE_RELEASE_PUBLISHED_AT, RUNTIME_CREATED_AT, RUNTIME_UPDATED_AT
    global RUNTIME_ASSET_ID, RUNTIME_SIZE, RUNTIME_SHA, SOURCE_ASSETS, SOURCE_ASSET_TIMES
    global CANDIDATE_ARTIFACT, CANDIDATE_RUN, CANDIDATE_ZIP_SHA, CANDIDATE_ZIP_BYTES, CI
    req(
        review["source"] == S
        and re.fullmatch("[a-f0-9]{40}", S)
        and review["tag"] == TAG
    )
    TREE = review["tree"]
    RELEASE_ID = review["release"]
    OLD_TAG, OLD_S, OLD_RELEASE_ID, OLD_MANIFESTS = review["previous"]
    req(OLD_TAG != TAG and re.fullmatch(r"v[0-9]+[.][0-9]+[.][0-9]+", OLD_TAG))
    req(
        set(OLD_MANIFESTS) == set(SERVICES)
        and all(DIGEST.fullmatch(d) for d in OLD_MANIFESTS.values())
    )
    SOURCE_RECEIPT_AT = review["checked"]
    SOURCE_RELEASE_PUBLISHED_AT = review["published"]
    rows = review["assets"]
    req(
        set(rows)
        == {
            "SHA256SUMS-source-first",
            RUNTIME,
            PREFIX + "-third-party-sources.zip",
            PREFIX + "-source.zip",
            PREFIX + "-release-manifest.json",
        }
    )
    (
        RUNTIME_ASSET_ID,
        RUNTIME_SIZE,
        RUNTIME_SHA,
        RUNTIME_CREATED_AT,
        RUNTIME_UPDATED_AT,
    ) = rows[RUNTIME]
    SOURCE_ASSETS = {k: v[:3] for k, v in rows.items() if k != RUNTIME}
    SOURCE_ASSET_TIMES = {k: v[3:] for k, v in rows.items() if k != RUNTIME}
    CANDIDATE_RUN, CANDIDATE_ARTIFACT, CANDIDATE_ZIP_SHA, CANDIDATE_ZIP_BYTES = review[
        "candidate"
    ]
    CI = {
        review["codeql"][0]: ("Push on main", "dynamic", review["codeql"][1]),
        review["verify"][0]: ("Independent source verification", "push", review["verify"][1]),
        CANDIDATE_RUN: ("Verify release candidate", "workflow_dispatch", 1),
    }
    req(
        len(CI) == 3
        and all(type(i) == int and i > 0 for i in (*CI, CANDIDATE_ARTIFACT, RELEASE_ID))
    )
    req(SHA.fullmatch(CANDIDATE_ZIP_SHA) and SHA.fullmatch(review["receipt"]))
    req(
        hashlib.sha256(P("candidate-receipt.json").read_bytes()).hexdigest()
        == review["receipt"]
    )
    receipt = json.loads(P("candidate-receipt.json").read_bytes())
    req(
        receipt["sourceCommit"] == S
        and receipt["sourceTree"] == TREE
        and receipt["runId"] == str(CANDIDATE_RUN)
    )
    req(
        receipt["cleanup"]
        and not receipt["publishing"]
        and receipt["candidateArchiveSHA256"] == RUNTIME_SHA
    )
    closure = json.loads(P("actual-closure.json").read_bytes())
    req(closure["sourceCommit"] == S and closure["sourceTree"] == TREE)
    validate_reports(receipt, closure)
    global IMAGES, EXPECTED_ARCHIVE, TRACKED
    IMAGES = receipt["images"]
    EXPECTED_ARCHIVE = receipt["archiveIdentity"]
    TRACKED = receipt["trackedFiles"]
    req(set(IMAGES) == set(SERVICES) and len(EXPECTED_ARCHIVE) == 3)
    for svc, i in IMAGES.items():
        req(
            i["tag"]
            == f"vocschool-independent-candidate-{S[:12]}-r{CANDIDATE_RUN}-{svc}:latest"
        )
        req(i["version"] == VERSION and i["revision"] == S)


def validate_reports(receipt, closure):
    bases, auxiliary, tools, scans = (receipt[k] for k in ("baseImages", "auxiliaryImages", "toolchains", "fullScans"))
    req(set(bases) == set(base_images(ROOT)), "upstream image coverage")
    req(set(auxiliary) == set(auxiliary_images(ROOT)), "test and scanner auxiliary image coverage")
    req(set(tools) == {n for names in TOOL_STAGES.values() for n in names})
    req(set(scans) == {"source", *SERVICES})
    mapping = input_dispositions.consumers(ROOT, full_graph_layout())
    req(receipt["inputConsumerMap"] == mapping, "actual base consumer map differs")
    try:
        input_dispositions.validate(mapping, bases, auxiliary, dict(scans)|dict(tools), receipt["inputReview"])
    except ValueError:
        raise Blocked("unresolved input findings or unmatched treatment") from None
    try:
        scanner_identity.validate_summary(receipt["scannerAuxiliary"])
    except (KeyError,ValueError,TypeError):
        raise Blocked("scanner maintenance provenance missing or invalid") from None
    req(receipt["scannerAuxiliary"] == closure["scannerAuxiliary"])
    req(instant(receipt["scannerAuxiliary"]["moduleAdvisories"]["checkedAt"]) <= instant(SOURCE_RECEIPT_AT),"advisory coverage timing differs")
    for kind in (scanner_identity.BUILD,scanner_identity.RUNTIME):
        inventory=tools[kind].get("binaryInventory",{})
        req(inventory.get("target")=={scanner_identity.BUILD:"opt/scanner/bin/trivy",scanner_identity.RUNTIME:"usr/local/bin/trivy"}[kind] and type(inventory.get("packages")) is int and inventory["packages"]>100 and SHA.fullmatch(inventory.get("packageCoordinatesSHA256","")),"exact scanner binary inventory missing")
    graph = receipt["buildGraph"]
    try:scanner_tool_vendor_scope.validate_delivery(tools[scanner_identity.BUILD]["goToolVendorAdvisories"],graph,scans,tools)
    except (KeyError,TypeError,ValueError,AttributeError):raise Blocked("exact internal tool risk scope missing or changed") from None
    req(tools[scanner_identity.BUILD]["goToolVendorAdvisories"]["scannerBinarySHA256"]==receipt["scannerAuxiliary"]["binarySHA256"],"actual scanner binary differs from risk scope")
    req(instant(tools[scanner_identity.BUILD]["goToolVendorAdvisories"]["checkedAt"])<=instant(SOURCE_RECEIPT_AT),"Go tool advisory timing differs")
    maven=receipt["mavenBuild"]
    try:maven_stage_identity.validate_summary(maven)
    except (KeyError,TypeError,ValueError):raise Blocked("Maven stage dependency and classpath proof missing or unresolved") from None
    req(maven==closure["mavenBuild"] and maven["stage"]=="candidate-java-tools" and maven["stageImageID"]==graph["targets"]["java-tools"]["imageID"] and maven["pomSHA256"]==hashlib.sha256((ROOT/"pom.xml").read_bytes()).hexdigest() and maven["appJarSHA256"]==closure["appJarSHA256"],"Maven actual build source/object identity differs")
    req(instant(maven["advisories"]["checkedAt"])<=instant(SOURCE_RECEIPT_AT),"Maven advisory timing differs")
    req(graph["sourceCommit"] == receipt["sourceCommit"] and graph["sourceTree"] == receipt["sourceTree"])
    req(SHA.fullmatch(graph["definitionSHA256"]) and SHA.fullmatch(graph["metadataSHA256"]))
    req(set(graph["targets"]) == set(SERVICES) | set(tools))
    for svc, (context, stages) in full_graph_layout().items():
        recipe = (P(context)/"Dockerfile").as_posix()
        expected_recipe = hashlib.sha256((ROOT/recipe).read_bytes()).hexdigest()
        for target in (svc, *stages):
            item = graph["targets"][target]
            req(item["recipe"] == recipe and item["recipeSHA256"] == expected_recipe)
            req(item["platform"] == "linux/amd64" and item["args"] == {"SOURCE_REVISION": receipt["sourceCommit"]})
            req(item["stage"] == (None if target == svc and svc in SERVICES else target))
            req(item["dependsOn"] == (sorted(stages) if target == svc else []))
            req(item["imageID"] == (scans[target]["imageID"] if target in SERVICES else tools[target]["imageID"]))
            binding=item["exportBinding"];req(binding.get("engineID")==item["imageID"] and binding.get("kind") in ("direct-config","oci-manifest") and re.fullmatch(r"sha256:[0-9a-f]{64}",binding.get("config","")),"exported config binding missing")
    for group in (bases, auxiliary, tools, scans):
        for name, item in group.items():
            req(item["resultRecords"] > 0 and SHA.fullmatch(item["reportSHA256"]))
            req(instant(item["checkedAt"]) <= instant(SOURCE_RECEIPT_AT))
            if name != "source":
                req(DIGEST.fullmatch(item["imageID"]) and SHA.fullmatch(item["archiveSHA256"]))
            if group is bases or group is auxiliary:
                req(isinstance(item["findings"], list))
            else:
                req(scanner_tool_materials.clean_summary(name,item))
    for name, files in build_outputs(closure).items():
        req(files and tools[name]["outputs"] == files and all(SHA.fullmatch(h) for h in files.values()))
    for name in SERVICES:
        image = receipt["images"][name]
        req(scans[name]["imageID"] == image["id"])
        req(closure["images"][name] == receipt["archiveIdentity"][image["tag"]]["configSHA256"])


def expected_assets():
    req(
        isinstance(RUNTIME_ASSET_ID, int) and RUNTIME_ASSET_ID > 0,
        "actual runtime asset ID not frozen; draft cannot execute",
    )
    return SOURCE_ASSETS | {RUNTIME: (RUNTIME_ASSET_ID, RUNTIME_SIZE, RUNTIME_SHA)}


def instant(text):
    try:
        t = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except Exception:
        raise Blocked("official UTC timing metadata malformed") from None
    req(t.tzinfo is not None, "timezone-aware official timing required")
    return t.astimezone(datetime.timezone.utc)


def validate_release(r):
    checked = instant(SOURCE_RECEIPT_AT)
    req(
        r["id"] == RELEASE_ID
        and r["tag_name"] == TAG
        and r["name"] == "Vocational-school " + TAG
        and r["draft"] is False
        and r["prerelease"] is True
        and instant(r["published_at"])
        == instant(SOURCE_RELEASE_PUBLISHED_AT)
        < checked,
        "wrong exact source-first prerelease or chronology",
    )
    expected = expected_assets()
    assets = {a["name"]: a for a in r["assets"]}
    req(
        len(r["assets"]) == len(expected) and set(assets) == set(expected),
        "exact source/runtime upload inventory differs",
    )
    for n, (ident, size, sha) in expected.items():
        a = assets[n]
        req(
            a["id"] == ident
            and a["size"] == size
            and a["digest"] == "sha256:" + sha
            and a["state"] == "uploaded"
            and a["browser_download_url"] == DL + urllib.parse.quote(n),
            "exact official asset identity differs",
        )
        created, updated = instant(a["created_at"]), instant(a["updated_at"])
        if n == RUNTIME:
            req(
                created == instant(RUNTIME_CREATED_AT)
                and updated == instant(RUNTIME_UPDATED_AT)
                and checked < created <= updated,
                "runtime asset does not follow verified anonymous source-first receipt",
            )
        else:
            t = SOURCE_ASSET_TIMES[n]
            req(
                created == instant(t[0])
                and updated == instant(t[1])
                and created <= updated < checked,
                "source asset does not match its public identity read before runtime upload",
            )
    return assets


def public_gate():
    repo = gh("")
    req(
        repo["id"] == REPO_ID
        and repo["full_name"] == REPO
        and repo["private"] is False
        and repo["default_branch"] == "main",
        "wrong repository",
    )
    for ident, (name, event, attempt) in CI.items():
        a = gh("/actions/runs/" + str(ident))
        req(
            (ident != CANDIDATE_RUN or a["path"] == ".github/workflows/candidate.yml")
            and a["id"] == ident
            and a["name"] == name
            and a["event"] == event
            and a["head_sha"] == S
            and a["head_branch"] == "main"
            and a["status"] == "completed"
            and a["conclusion"] == "success"
            and type(attempt) == int and attempt > 0 and a["run_attempt"] == attempt
            and a["repository"]["id"] == REPO_ID,
            "required exact completed CI differs",
        )
    a = gh("/actions/artifacts/" + str(CANDIDATE_ARTIFACT))
    req(
        a["id"] == CANDIDATE_ARTIFACT
        and a["name"] == "validated-container-images"
        and a["size_in_bytes"] == CANDIDATE_ZIP_BYTES
        and a["digest"] == "sha256:" + CANDIDATE_ZIP_SHA
        and a["expired"] is False
        and a["workflow_run"]["id"] == CANDIDATE_RUN
        and a["workflow_run"]["head_sha"] == S
        and a["workflow_run"]["repository_id"] == REPO_ID,
        "actual reviewed candidate artifact identity differs",
    )
    for tag, sha in ((TAG, S), (OLD_TAG, OLD_S)):
        q = gh("/git/ref/tags/" + tag)
        req(
            q["ref"] == "refs/tags/" + tag
            and q["object"]["type"] == "commit"
            and q["object"]["sha"] == sha,
            "fixed tag mismatch",
        )
    c = gh("/git/commits/" + S)
    req(c["sha"] == S and c["tree"]["sha"] == TREE, "source tree mismatch")
    old = gh("/releases/latest")
    req(
        old["id"] == OLD_RELEASE_ID
        and old["tag_name"] == OLD_TAG
        and not old["draft"]
        and not old["prerelease"],
        "old formal latest changed",
    )
    return validate_release(gh("/releases/tags/" + TAG))


def download_checked(directory, n, assets):
    ident, size, sha = expected_assets()[n]
    path = directory / n
    req(not path.exists(), "unexpected existing file")
    with opened(assets[n]["browser_download_url"]) as x, path.open("xb") as f:
        req(
            x.status == 200 and int(x.headers.get("Content-Length", "0")) == size,
            "ordinary anonymous asset size status differs",
        )
        h = hashlib.sha256()
        count = 0
        for b in iter(lambda: x.read(1024 * 1024), b""):
            count += len(b)
            req(count <= size, "anonymous asset oversized")
            h.update(b)
            f.write(b)
    req(count == size and h.hexdigest() == sha, "anonymous full asset SHA differs")
    return path


def verify_source(directory, tree):
    req(tree["sha"] == TREE and not tree["truncated"], "source Git tree unavailable")
    blobs = {x["path"]: x["sha"] for x in tree["tree"] if x["type"] == "blob"}
    req(len(blobs) == TRACKED, "Git source inventory differs")
    with zipfile.ZipFile(directory / (PREFIX + "-source.zip")) as z:
        req(z.testzip() is None, "source ZIP CRC")
        prefix = PREFIX + "/"
        files = {n[len(prefix) :] for n in z.namelist() if not n.endswith("/")}
        req(files == set(blobs), "source ZIP file inventory differs")
        for name, sha in blobs.items():
            b = z.read(prefix + name)
            req(
                hashlib.sha1(b"blob " + str(len(b)).encode() + b"\0" + b).hexdigest()
                == sha,
                "source ZIP Git bytes differ",
            )
    manifest = json.loads((directory / (PREFIX + "-release-manifest.json")).read_text())
    req(
        manifest["sourceCommit"] == S
        and manifest["sourceTree"] == TREE
        and manifest["version"] == TAG,
        "public candidate manifest source differs",
    )
    req(
        manifest["runtimeCandidateArchive"]["sha256"] == RUNTIME_SHA
        and manifest["runtimeCandidateArchive"]["bytes"] == RUNTIME_SIZE
        and manifest["runtimeCandidateArchive"]["assetName"] == RUNTIME,
        "public manifest runtime identity differs",
    )
    for svc in SERVICES:
        i = manifest["images"][svc]
        e = EXPECTED_ARCHIVE[IMAGES[svc]["tag"]]
        req(
            i["candidateConfig"] == e["configSHA256"]
            and i["candidateManifest"] == e["manifestSHA256"]
            and i["candidateStoredLayerSHA256"] == e["storedLayerSHA256"]
            and i["orderedUncompressedLayerDiffIDs"] == e["orderedDiffIDs"]
            and i["runtimeUser"] == IMAGES[svc]["user"]
            and i["sourceRevision"] == S,
            "public manifest exact image differs",
        )
    checks = {}
    for line in (directory / "SHA256SUMS-source-first").read_text().splitlines():
        sha, name = line.split("  ", 1)
        req(
            name in SOURCE_ASSETS
            and name != "SHA256SUMS-source-first"
            and name not in checks
            and sha == SOURCE_ASSETS[name][2],
            "public source checksum differs",
        )
        checks[name] = sha
    req(
        set(checks) == set(SOURCE_ASSETS) - {"SHA256SUMS-source-first"},
        "source checksum coverage differs",
    )
    with zipfile.ZipFile(directory / (PREFIX + "-third-party-sources.zip")) as z:
        req(z.testzip() is None, "corresponding source ZIP CRC")
        idx = json.load(z.open("SOURCE-CORRESPONDENCE.json"))
        req(
            idx["sourceCommit"] == S
            and idx["version"] == VERSION
            and idx["images"]
            == {
                svc: EXPECTED_ARCHIVE[IMAGES[svc]["tag"]]["configSHA256"]
                for svc in SERVICES
            }
            and len(idx["files"]) == 176,
            "source index identity differs",
        )
        req(
            len(z.namelist()) == 177
            and set(z.namelist())
            == {
                "SOURCE-CORRESPONDENCE.json",
                *[x["archivePath"] for x in idx["files"]],
            },
            "source index member inventory differs",
        )
        for x in idx["files"]:
            with z.open(x["archivePath"]) as f:
                sha, n = hashstream(f)
            req(
                sha == x["sha256"] and n == x["bytes"],
                "exact corresponding source bytes differ",
            )
    return manifest


def docker(args, env, input=None):
    p = subprocess.run(
        ["docker", *args],
        env=env,
        input=input,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    req(p.returncode == 0, "ordinary Docker command failed; stop")
    return p.stdout


def image_matches(i, svc):
    e = EXPECTED_ARCHIVE[IMAGES[svc]["tag"]]
    c = i["Config"]
    ls = c["Labels"]
    return (
        i["Id"] in (e["configSHA256"], e["manifestSHA256"])
        and i["RootFS"]["Layers"] == e["orderedDiffIDs"]
        and i["Os"] == "linux"
        and i["Architecture"] == "amd64"
        and ls["org.opencontainers.image.revision"] == S
        and ls["org.opencontainers.image.version"] == VERSION
        and c["User"] == IMAGES[svc]["user"]
    )


def registry_token(svc, actor, token):
    req(
        svc in SERVICES and actor == OWNER and bool(token),
        "unauthorized registry scope",
    )
    scope = "repository:" + package(svc) + ":pull,push"
    auth = base64.b64encode((actor + ":" + token).encode()).decode()
    url = "https://ghcr.io/token?" + urllib.parse.urlencode(
        {"service": "ghcr.io", "scope": scope}
    )
    code, b, _ = http_bytes(url, {"Authorization": "Basic " + auth})
    req(code == 200, "ordinary registry authorization failed; stop")
    j = json.loads(b)
    bearer = j.get("token") or j.get("access_token")
    req(
        isinstance(bearer, str) and len(bearer) > 0,
        "registry authorization response missing",
    )
    return bearer


def registry_url(svc, kind, ref):
    req(
        svc in SERVICES
        and kind in ("manifests", "blobs")
        and (ref in (TAG, OLD_TAG) or DIGEST.fullmatch(ref)),
        "unexpected fixed registry target",
    )
    return "https://ghcr.io/v2/" + package(svc) + "/" + kind + "/" + ref


def registry_get(svc, kind, ref, bearer):
    return http_bytes(
        registry_url(svc, kind, ref),
        {"Authorization": "Bearer " + bearer, "Accept": ACCEPT},
    )


def require_absent_response(code, b):
    req(code == 404, "new tag not verified absent; no overwrite")
    j = json.loads(b)
    errs = j.get("errors", [])
    req(
        isinstance(errs, list)
        and errs
        and all(x.get("code") in ("MANIFEST_UNKNOWN", "NAME_UNKNOWN") for x in errs),
        "registry 404 not explicit manifest absence",
    )


def require_absent(svc, bearer):
    code, b, _ = registry_get(svc, "manifests", TAG, bearer)
    require_absent_response(code, b)


def response_digest(b, hdr):
    d = next((v for k, v in hdr.items() if k.lower() == "docker-content-digest"), None)
    req(
        DIGEST.fullmatch(d or "") and d == "sha256:" + hashlib.sha256(b).hexdigest(),
        "actual registry manifest digest mismatch",
    )
    return d


def verify_old(svc, bearer):
    code, b, h = registry_get(svc, "manifests", OLD_TAG, bearer)
    req(
        code == 200 and response_digest(b, h) == OLD_MANIFESTS[svc],
        "previous tag changed",
    )


def verify_layer_stream(f, media, size, digest, diffid):
    req(
        DIGEST.fullmatch(digest)
        and DIGEST.fullmatch(diffid)
        and isinstance(size, int)
        and size > 0,
        "layer descriptor malformed",
    )
    gztypes = {
        "application/vnd.oci.image.layer.v1.tar+gzip",
        "application/vnd.docker.image.rootfs.diff.tar.gzip",
        "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
    }
    plain = {
        "application/vnd.oci.image.layer.v1.tar",
        "application/vnd.docker.image.rootfs.diff.tar",
        "application/vnd.oci.image.layer.nondistributable.v1.tar",
    }
    if media in gztypes:

        class HashReader:
            def __init__(self, wrapped):
                self.wrapped = wrapped
                self.h = hashlib.sha256()
                self.n = 0

            def read(self, n=-1):
                b = self.wrapped.read(n)
                self.h.update(b)
                self.n += len(b)
                return b

        source = HashReader(f)
        with gzip.GzipFile(fileobj=source) as g:
            uncompressed = hashstream(g)[0]
        req(not source.read(1), "layer has unexpected trailing data")
        raw, n = source.h.hexdigest(), source.n
    elif media in plain:
        raw, n = hashstream(f)
        uncompressed = raw
    else:
        raise Blocked("unsupported layer representation; stop")
    req(
        n == size and "sha256:" + raw == digest and "sha256:" + uncompressed == diffid,
        "registry layer raw bytes/size or uncompressed diffID differs",
    )
    return {"actualStoredLayerSHA256": digest, "orderedDiffID": diffid, "bytes": size}


def verify_pushed(svc, bearer):
    e = EXPECTED_ARCHIVE[IMAGES[svc]["tag"]]
    code, b, hdr = registry_get(svc, "manifests", TAG, bearer)
    req(code == 200, "published exact manifest unavailable")
    root = response_digest(b, hdr)
    m = json.loads(b)
    platform = root
    if "manifests" in m:
        matches = [
            x
            for x in m["manifests"]
            if x.get("platform", {}).get("os") == "linux"
            and x.get("platform", {}).get("architecture") == "amd64"
        ]
        req(
            len(m["manifests"]) == len(matches) == 1,
            "unexpected published platform inventory",
        )
        platform = matches[0]["digest"]
        code, b, hdr = registry_get(svc, "manifests", platform, bearer)
        req(
            code == 200
            and response_digest(b, hdr) == platform
            and len(b) == matches[0]["size"],
            "platform manifest digest differs",
        )
        m = json.loads(b)
    req(
        m["schemaVersion"] == 2
        and m["config"]["digest"] == e["configSHA256"]
        and len(m["layers"]) == len(e["orderedDiffIDs"]),
        "published candidate configuration/layer count differs",
    )
    code, config, _ = registry_get(svc, "blobs", e["configSHA256"], bearer)
    req(
        code == 200
        and len(config) == m["config"]["size"]
        and "sha256:" + hashlib.sha256(config).hexdigest() == e["configSHA256"],
        "actual registry config bytes differ",
    )
    c = json.loads(config)
    ls = c["config"]["Labels"]
    req(
        c["rootfs"]["diff_ids"] == e["orderedDiffIDs"]
        and c["os"] == "linux"
        and c["architecture"] == "amd64"
        and ls["org.opencontainers.image.revision"] == S
        and ls["org.opencontainers.image.version"] == VERSION
        and c["config"]["User"] == IMAGES[svc]["user"],
        "published actual source/runtime identity differs",
    )
    layers = []
    for desc, diff in zip(m["layers"], e["orderedDiffIDs"]):
        with opened(
            registry_url(svc, "blobs", desc["digest"]),
            {"Authorization": "Bearer " + bearer, "Accept": "application/octet-stream"},
        ) as f:
            req(f.status == 200, "registry layer unavailable")
            length = f.headers.get("Content-Length")
            req(
                length is None or int(length) == desc["size"],
                "registry layer response size differs",
            )
            layers.append(
                verify_layer_stream(
                    f, desc["mediaType"], desc["size"], desc["digest"], diff
                )
            )
    stored = [x["actualStoredLayerSHA256"] for x in layers]
    return {
        "package": package(svc),
        "tag": TAG,
        "actualRegistryManifest": root,
        "actualPlatformManifest": platform,
        "candidateManifest": e["manifestSHA256"],
        "configSHA256": e["configSHA256"],
        "candidateStoredLayerSHA256": e["storedLayerSHA256"],
        "actualRegistryStoredLayerSHA256": stored,
        "orderedUncompressedLayerDiffIDs": e["orderedDiffIDs"],
        "storedRepresentationExactlySame": stored == e["storedLayerSHA256"],
        "platformManifestExactlySame": platform == e["manifestSHA256"],
    }


def main():
    req(scope_allowed(os.environ))
    load_review(json.loads(os.environ["REVIEW"]))
    expected_assets()
    token = os.environ.get("GITHUB_TOKEN", "")
    req(token, "normal workflow packages token missing")
    current = "public-gates"
    done = []
    try:
        assets = public_gate()
        mainref = gh("/git/ref/heads/main")
        head = mainref["object"]["sha"]
        req(
            head == os.environ.get("GITHUB_SHA")
            and mainref["object"]["type"] == "commit",
            "actual dispatch main changed",
        )
        req(head == S)
        with tempfile.TemporaryDirectory(
            prefix="vocschool-reviewed-promotion-"
        ) as folder:
            directory = P(folder)
            current = "anonymous-fixed-source-and-runtime"
            for n in expected_assets():
                download_checked(directory, n, assets)
            verify_source(directory, gh("/git/trees/" + TREE + "?recursive=1"))
            runtime = directory / RUNTIME
            req(
                archive_identity(runtime, list(IMAGES.values())) == EXPECTED_ARCHIVE,
                "actual runtime OCI archive identity differs",
            )
            env = dict(os.environ)
            cfg = directory / "docker-config"
            cfg.mkdir(mode=0o700)
            env["DOCKER_CONFIG"] = str(cfg)
            current = "docker-load-reviewed-runtime"
            docker(["load", "--input", str(runtime)], env)
            for svc in SERVICES:
                req(
                    image_matches(
                        json.loads(
                            docker(["image", "inspect", IMAGES[svc]["tag"]], env)
                        )[0],
                        svc,
                    ),
                    "loaded exact image differs",
                )
            current = "authenticated-new-tag-absence"
            bearers = {svc: registry_token(svc, OWNER, token) for svc in SERVICES}
            for svc in SERVICES:
                verify_old(svc, bearers[svc])
                require_absent(svc, bearers[svc])
            current = "registry-login"
            docker(
                ["login", "ghcr.io", "--username", OWNER, "--password-stdin"],
                env,
                input=(token + "\n").encode(),
            )
            try:
                for svc in SERVICES:
                    current = "fixed-tag-" + svc
                    bearer = registry_token(svc, OWNER, token)
                    require_absent(svc, bearer)
                    verify_old(svc, bearer)
                    docker(["tag", IMAGES[svc]["tag"], tagref(svc)], env)
                    req(
                        image_matches(
                            json.loads(docker(["image", "inspect", tagref(svc)], env))[
                                0
                            ],
                            svc,
                        ),
                        "local tagged image differs",
                    )
                    docker(["push", tagref(svc)], env)
                    current = "registry-verify-" + svc
                    result = verify_pushed(svc, registry_token(svc, OWNER, token))
                    done.append(result)
                    print(
                        "AUTHENTICATED_EXACT_PROMOTION_VERIFIED",
                        json.dumps(result, sort_keys=True),
                        flush=True,
                    )
                current = "final-old-and-source-state"
                for svc in SERVICES:
                    verify_old(svc, registry_token(svc, OWNER, token))
                validate_release(gh("/releases/tags/" + TAG))
                req(
                    gh("/releases/latest")["id"] == OLD_RELEASE_ID,
                    "old latest changed during candidate promotion",
                )
            finally:
                subprocess.run(
                    ["docker", "logout", "ghcr.io"],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
        req(len(done) == 3, "three exact images not verified")
        print("PROMOTION_COMPLETE_AUTHENTICATED_ONLY", flush=True)
    except Exception as e:
        detail = (
            str(e)
            if isinstance(e, Blocked)
            else (
                f"official HTTP {e.code}; stop"
                if isinstance(e, urllib.error.HTTPError)
                else (
                    "ordinary network error; stop"
                    if isinstance(e, urllib.error.URLError)
                    else (
                        "ordinary timeout; stop"
                        if isinstance(e, TimeoutError)
                        else "unexpected local/remote condition"
                    )
                )
            )
        )
        print(
            "PROMOTION_BLOCKED",
            current,
            "verified_images",
            len(done),
            detail,
            "no automatic retry/delete",
            flush=True,
        )
        raise Blocked(
            "publication stopped; independently review any partial state"
        ) from None
    finally:
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf8") as f:
                f.write("## Reviewed authenticated OCI delivery\n\n")
                for r in done:
                    f.write(
                        "- "
                        + r["package"]
                        + ":"
                        + TAG
                        + " actual registry "
                        + r["actualRegistryManifest"]
                        + "; config "
                        + r["configSHA256"]
                        + "\n"
                    )
                f.write(
                    "\nAnonymous acquisition and private daily installation/upgrade are independent later gates. No promotion makes this prerelease Latest. Partial publication must not be blindly retried.\n"
                )


if __name__ == "__main__":
    try:
        main()
    except Blocked as e:
        print("PROMOTION_STOP", str(e), flush=True)
        sys.exit(1)
    except Exception:
        print("PROMOTION_STOP unexpected local/remote condition", flush=True)
        sys.exit(1)
