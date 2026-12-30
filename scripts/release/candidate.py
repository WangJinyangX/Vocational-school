"""Fixed non-publishing hosted candidate: public source and synthetic data only."""

from contextlib import contextmanager

import base64, csv, datetime, gzip, hashlib, io, json, os, pathlib, re, secrets, shlex, shutil, stat, subprocess, sys, tarfile, urllib.error, urllib.parse, urllib.request, zipfile

P = pathlib.Path
import xml.etree.ElementTree as ET
import input_dispositions
import scanner_identity
import scanner_module_audit
import scanner_tool_materials as tool_materials
import scanner_tool_vendor_scope as tool_scope
import oci_export
import maven_stage_identity

ROOT = P(__file__).resolve().parents[2]
VERSION = ET.parse(ROOT / "pom.xml").findtext("{*}version")
S = os.environ.get("GITHUB_SHA", "")
OWNER = "WangJinyangX"
REPO = "WangJinyangX/Vocational-school"
BRANCH = "refs/heads/main"
PROJECT = (
    "vocschool-independent-candidate-"
    + S[:12]
    + "-r"
    + os.environ.get("GITHUB_RUN_ID", "")
)
RESTORE = PROJECT + "-restore"
SERVICES = ("db", "api", "web")
TRIVY = f"{PROJECT}-{scanner_identity.RUNTIME}:latest"
VERIFY_POSTGRES = "ghcr.io/wangjinyangx/vocational-school-db@sha256:e9833e67b092a85ea58ea2d27accf30364ed931383757094497fd88e59f4a78e"
DBS = {
    "db": (
        "trivy-db",
        "TRIVY_DB_MANIFEST",
        "trivy.db",
        "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip",
    ),
    "java-db": (
        "trivy-java-db",
        "TRIVY_JAVA_MANIFEST",
        "trivy-java.db",
        "application/vnd.aquasec.trivy.javadb.layer.v1.tar+gzip",
    ),
}
FF_FLAGS = frozenset(
    shlex.split(
        "--prefix=/opt/vocmedia --enable-rpath --enable-gpl --enable-libx264 --enable-zlib --disable-autodetect --disable-network --disable-avdevice --disable-devices --disable-ffplay --disable-hwaccels --disable-v4l2-m2m --disable-encoders --enable-encoder=libx264,aac --disable-demuxers --enable-demuxer=mov --disable-muxers --enable-muxer=mp4 --disable-protocols --enable-protocol=file,pipe --disable-filters --enable-filter=scale,aresample,format,aformat,anull,null,trim,atrim,setpts,asetpts,transpose,hflip,vflip,rotate --enable-shared --disable-static --disable-doc --disable-debug"
    )
)
PG_FLAGS = frozenset(
    shlex.split(
        "--prefix=/opt/postgresql --with-ssl=openssl --with-icu --with-system-tzdata=/usr/share/zoneinfo"
    )
)
HEX = re.compile(r"^[0-9a-f]{64}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
SAFE = re.compile(r"^[a-z_][a-z_0-9]*$")
STAGES = {
    "preflight",
    "resource",
    "source",
    "build-graph",
    "db-build",
    "api-build",
    "web-build",
    "image-identity",
    "scanner-identity",
    "closure",
    "closure-native-db",
    "closure-native-api",
    "closure-native-web",
    "closure-native-compare",
    "closure-maven",
    "maven-build-inputs",
    "closure-npm",
    "closure-native-probes",
    "closure-ffmpeg-config",
    "closure-postgres-config",
    "closure-license-api",
    "closure-license-db",
    "closure-web-assets",
    "official-db",
    "source-scan",
    "db-scan",
    "api-scan",
    "web-scan",
    "base-images",
    "aux-images",
    "input-review",
    "input-gate",
    "toolchains",
    "static-scan-gate",
    "browser-setup",
    "fresh-stack",
    "browser",
    "backup",
    "restore",
    "readback",
    "artifact",
    "cleanup",
}


class Blocked(Exception):
    pass


class KnownStaticFindings(Blocked):
    """Only an otherwise complete, identified ordinary vulnerability/config report."""
    def __init__(self, summary):
        super().__init__("unresolved static findings")
        self.summary = summary


class StaticScanCollection:
    """Capture independent original reports; never let a finding pass the gate."""
    def __init__(self):
        self.results = {}
        self.rejected = set()

    def collect(self, name, operation):
        req(name not in self.results)
        try:
            result = operation()
        except KnownStaticFindings as rejected:
            result = rejected.summary
            self.rejected.add(name)
            print("CANDIDATE_STATIC_REJECTED", name, flush=True)
        self.results[name] = result
        return result

    def require_clean(self, expected):
        req(set(self.results) == set(expected) and not self.rejected)
        req(all(tool_materials.clean_summary(name,value) for name,value in self.results.items()))


def req(ok):
    if not ok:
        raise Blocked()


def hashstream(f):
    h = hashlib.sha256()
    n = 0
    for b in iter(lambda: f.read(1024 * 1024), b""):
        h.update(b)
        n += len(b)
    return h.hexdigest(), n


def filehash(p):
    with p.open("rb") as f:
        return hashstream(f)


def js(x):
    return json.dumps(
        x, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf8")


def write_json(p, x):
    p.write_bytes(js(x) + b"\n")


def stamp():
    return datetime.datetime.now(datetime.timezone.utc)


def stage(name):
    req(name in STAGES)
    print("CANDIDATE_STAGE", name, flush=True)


def clean_public(b):
    req(
        not re.search(
            rb"(?i)(?:[a-z]:[/\\]+(?:project|users)[/\\]|\.local[/\\]+audit|/home/runner/work/|/tmp/|legacy-data-inspection|BEGIN (?:RSA |OPENSSH )?PRIVATE KEY|gh[pousr]_[A-Za-z0-9]{20,})",
            b,
        )
    )


def run(
    args, cwd=None, env=None, output=None, inputfile=None, check=True, combined=False
):
    with inputfile.open("rb") if inputfile else open(os.devnull, "rb") as inp:
        if output:
            with output.open("xb") as out:
                p = subprocess.run(
                    args,
                    cwd=cwd,
                    env=env,
                    stdin=inp,
                    stdout=out,
                    stderr=subprocess.STDOUT if combined else subprocess.DEVNULL,
                )
            if check:
                req(p.returncode == 0)
            return p.returncode
        p = subprocess.run(
            args,
            cwd=cwd,
            env=env,
            stdin=inp,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if combined else subprocess.DEVNULL,
        )
        if check:
            req(p.returncode == 0)
        return p.stdout


def scope_allowed(env):
    return all(
        env.get(k) == v
        for k, v in {
            "GITHUB_ACTIONS": "true",
            "RUNNER_OS": "Linux",
            "RUNNER_ARCH": "X64",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_REPOSITORY_ID": "1510230919",
            "GITHUB_ACTOR": OWNER,
            "GITHUB_TRIGGERING_ACTOR": OWNER,
            "GITHUB_REF": BRANCH,
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
        }.items()
    )


def api_context_contract(recipe, ignore):
    """The root API context stays a literal allowlist of its actual local COPY inputs."""
    local = []
    for raw in recipe.splitlines():
        if not re.match(r"^\s*(COPY|ADD)\s+", raw, re.IGNORECASE):
            continue
        fields = shlex.split(raw.strip(), comments=False)
        req(fields[0].upper() == "COPY")
        # Named-stage copies are not host context inputs. The build graph
        # independently checks both producer/consumer stage identities.
        if fields[1].startswith("--from="):
            continue
        req(len(fields) == 3 and not fields[1].startswith("-"))
        local.append(fields[1])
    reviewed = {"pom.xml", "src", "scripts/ci-maven.sh", "scripts/maven-classrealm.sh"}
    req(len(local) == len(reviewed) and set(local) == reviewed)
    rules = [row.strip() for row in ignore.splitlines() if row.strip() and not row.lstrip().startswith("#")]
    expected = {"!Dockerfile", "!src/", "!src/**"} | {"!" + name for name in reviewed if name != "src"}
    # The leading wildcard excludes private files; no extra negation, broad
    # scripts directory, or trailing pattern may enlarge the reviewed context.
    req(rules[:1] == ["*"] and len(rules) == 1 + len(expected) and set(rules[1:]) == expected)


def preflight():
    req(scope_allowed(os.environ))
    source = ROOT
    temp = P(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    req(re.fullmatch("[0-9a-f]{40}", S) and S == os.environ.get("REVIEWED_SOURCE"))
    req(re.fullmatch("[0-9]+", os.environ["GITHUB_RUN_ID"]))
    req(re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", VERSION))
    req(
        run(["git", "rev-parse", "HEAD"], source).decode().strip() == S
        and not run(["git", "status", "--porcelain"], source)
    )
    tree = run(["git", "rev-parse", "HEAD^{tree}"], source).decode().strip()
    tracked = run(["git", "ls-files", "-z"], source).split(b"\0")[:-1]
    api_context_contract((source / "Dockerfile").read_text(encoding="utf-8"), (source / ".dockerignore").read_text(encoding="utf-8"))
    req(b"AGENTS.md" in tracked and b".env.example" in tracked)
    req(
        not any(
            p == b".env" or p.startswith((b".local/", b"target/", b"web/node_modules/"))
            for p in tracked
        )
    )
    for _, key, _, _ in DBS.values():
        req(DIGEST.fullmatch(os.environ[key]))
    req(shutil.disk_usage(temp).free >= 12 * 1024**3)
    for project in (PROJECT, RESTORE):
        for kind in ("container", "volume", "network"):
            args = [
                "docker",
                kind,
                "ls",
                "-q",
                "--filter",
                "label=com.docker.compose.project=" + project,
            ]
            if kind == "container":
                args.insert(3, "-a")
            req(not run(args).strip())
    print("REVIEWED_SOURCE", S, tree, len(tracked), flush=True)
    return source, temp, tree, len(tracked)


class RegistryRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req0, fp, code, msg, headers, newurl):
        u = urllib.parse.urlsplit(newurl)
        req(
            u.scheme == "https"
            and u.hostname
            in (
                "ghcr.io",
                "pkg-containers.githubusercontent.com",
                "github.com",
                "objects.githubusercontent.com",
                "release-assets.githubusercontent.com",
            )
            and u.username is None
            and u.password is None
            and u.port in (None, 443)
        )
        r = super().redirect_request(req0, fp, code, msg, headers, newurl)
        if urllib.parse.urlsplit(req0.full_url).hostname != u.hostname:
            r.remove_header("Authorization")
        return r


def metadata_ok(m):
    now = stamp()
    upd = datetime.datetime.fromisoformat(m["UpdatedAt"].replace("Z", "+00:00"))
    nxt = datetime.datetime.fromisoformat(m["NextUpdate"].replace("Z", "+00:00"))
    req(upd <= now < nxt)


def obtain_db(root, key):
    repo, variable, dbfile, media = DBS[key]
    manifest = os.environ[variable]
    base = "https://ghcr.io/v2/aquasecurity/" + repo
    op = urllib.request.build_opener(RegistryRedirect())
    hdr = {"Accept": "application/vnd.oci.image.manifest.v1+json"}
    try:
        r = op.open(
            urllib.request.Request(base + "/manifests/" + manifest, headers=hdr),
            timeout=60,
        )
    except urllib.error.HTTPError as e:
        req(e.code == 401)
        c = e.headers.get("WWW-Authenticate", "")
        scope = "repository:aquasecurity/" + repo + ":pull"
        req(
            c.startswith("Bearer ")
            and 'realm="https://ghcr.io/token"' in c
            and 'service="ghcr.io"' in c
            and ('scope="' + scope + '"') in c
        )
        with op.open(
            "https://ghcr.io/token?"
            + urllib.parse.urlencode({"service": "ghcr.io", "scope": scope}),
            timeout=60,
        ) as t:
            token = json.load(t)["token"]
        hdr["Authorization"] = "Bearer " + token
        r = op.open(
            urllib.request.Request(base + "/manifests/" + manifest, headers=hdr),
            timeout=60,
        )
    with r:
        raw = r.read()
        req(
            r.status == 200
            and "sha256:" + hashlib.sha256(raw).hexdigest() == manifest
            and r.headers.get("Docker-Content-Digest") == manifest
        )
        m = json.loads(raw)
        req(
            m["mediaType"] == "application/vnd.oci.image.manifest.v1+json"
            and len(m["layers"]) == 1
            and m["layers"][0]["mediaType"] == media
        )
        layer = m["layers"][0]["digest"]
        size = m["layers"][0]["size"]
        req(DIGEST.fullmatch(layer) and 0 < size <= 2 * 1024**3)
    archive = root / (key + ".tar.gz")
    h = hashlib.sha256()
    n = 0
    with op.open(
        urllib.request.Request(
            base + "/blobs/" + layer,
            headers=(
                {"Authorization": hdr["Authorization"]}
                if "Authorization" in hdr
                else {}
            ),
        ),
        timeout=75,
    ) as r, archive.open("xb") as f:
        req(r.status == 200 and int(r.headers.get("Content-Length", "0")) == size)
        for b in iter(lambda: r.read(1024 * 1024), b""):
            n += len(b)
            req(n <= size)
            h.update(b)
            f.write(b)
    req(n == size and "sha256:" + h.hexdigest() == layer)
    folder = root / key
    folder.mkdir()
    records = {}
    with tarfile.open(archive, "r:gz") as tf:
        for m in tf:
            req(
                m.isfile()
                and m.name in (dbfile, "metadata.json")
                and m.name not in records
                and 0 < m.size <= (3 * 1024**3 if m.name == dbfile else 16384)
            )
            h = hashlib.sha256()
            n = 0
            with tf.extractfile(m) as f, (folder / m.name).open("xb") as o:
                for b in iter(lambda: f.read(1024 * 1024), b""):
                    n += len(b)
                    h.update(b)
                    o.write(b)
            req(n == m.size)
            records[m.name] = {"sha256": h.hexdigest(), "bytes": n}
    req(set(records) == {dbfile, "metadata.json"})
    meta = json.loads((folder / "metadata.json").read_text())
    metadata_ok(meta)
    archive.unlink()
    return {
        "manifest": manifest,
        "layer": layer,
        "files": records,
        "metadata": {"UpdatedAt": meta["UpdatedAt"], "NextUpdate": meta["NextUpdate"]},
    }


def static_scan_log_completed(raw):
    # Never print raw diagnostics. An explicit execution error is not an
    # ordinary findings-only exit, even if a report file was emitted.
    req(isinstance(raw, bytes) and len(raw) <= 32 * 1024**2
        and not re.search(rb"(?m)(?:^|[ \t])(?:FATAL|ERROR)(?:[ \t]|$)", raw))


def scan_count(report, status, kind, material=None):
    results = report.get("Results")
    req(isinstance(results, list) and len(results) > 0)
    req(all(x.get("Target") and x.get("Class") for x in results))
    if kind == "source":
        targets = {P(x["Target"]).name for x in results if x["Class"] == "lang-pkgs"}
        req({"pom.xml", "package-lock.json"} <= targets)
    else:
        req(any(x["Class"] == "os-pkgs" for x in results))
        if kind in ("api", "java-tools"):
            req(any(x.get("Type") == "jar" for x in results))
        if kind in (scanner_identity.BUILD, scanner_identity.RUNTIME):
            try: scanner_identity.validate_binary_inventory(report,kind)
            except ValueError: raise Blocked("exact scanner binary inventory incomplete") from None
    v = sum(len(x.get("Vulnerabilities") or []) for x in results)
    s = sum(len(x.get("Secrets") or []) for x in results)
    m = sum(
        sum(a.get("Status") == "FAIL" for a in (x.get("Misconfigurations") or []))
        for x in results
    )
    print("Scan totals", v, s, m, flush=True)
    if kind.startswith(("base-", "aux-")):
        req(status in (0, 1) and s == 0 and m == 0)
        findings = [
            {k: item[k] for k in ("VulnerabilityID", "PkgName", "InstalledVersion", "Severity")}
            for x in results for item in (x.get("Vulnerabilities") or [])
        ]
        req((status == 1) == bool(findings))
        return {"resultRecords": len(results), "findings": findings}
    disposition = None
    if kind == scanner_identity.BUILD and material is not None:
        try: disposition = tool_materials.fixture_disposition(report,material)
        except ValueError: raise Blocked("unexpected secret or public fixture identity differs") from None
    active_secrets = s - int(disposition is not None)
    counts = {
        "vulnerabilities": v,
        "secrets": s,
        "failedMisconfigurations": m,
        "resultRecords": len(results),
    }
    # Continue collection only for a complete, recognized report with a matching
    # findings exit status. Secrets, missing coverage, mismatched exit status or
    # unknown/malformed scan errors still stop immediately.
    if disposition is not None:
        req(status==1 and report.get("SchemaVersion")==2 and report.get("Trivy",{}).get("Version")=="0.77.0" and report.get("ArtifactType")=="container_image")
        counts["publicTestFixtureDisposition"]=disposition
    if status == 1 and active_secrets == 0 and v + m > 0:
        req(report.get("SchemaVersion") == 2 and report.get("Trivy", {}).get("Version") == "0.77.0"
            and report.get("ArtifactType") == ("filesystem" if kind == "source" else "container_image"))
        severities = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
        for row in results:
            for item in row.get("Vulnerabilities") or []:
                req(all(isinstance(item.get(key), str) and item[key] for key in
                        ("VulnerabilityID", "PkgName", "InstalledVersion"))
                    and item.get("Severity") in severities)
            for item in row.get("Misconfigurations") or []:
                req(item.get("Status") in ("PASS", "FAIL") and isinstance(item.get("ID"), str)
                    and bool(item["ID"]) and item.get("Severity") in severities)
        raise KnownStaticFindings(counts)
    req(status == int(disposition is not None) and v + active_secrets + m == 0)
    return counts


TOOL_STAGES = {
    "Dockerfile": ("java-tools", "media-tools"),
    "deploy/docker/postgres/Dockerfile": ("postgres-tools",),
    "web/Dockerfile": ("web-tools",),
    "deploy/docker/trivy/Dockerfile": (scanner_identity.BUILD, scanner_identity.RUNTIME),
}


def recipe_images(lines):
    images, stages = set(), set()
    for line in lines:
        fields = line.split()
        if not fields or fields[0].upper() != "FROM":
            continue
        req(len(fields) == 2 or (len(fields) == 4 and fields[2].upper() == "AS"))
        ref = fields[1]
        if ref not in stages:
            req(DIGEST.fullmatch(ref.partition("@")[2]))
            images.add(ref)
        if len(fields) == 4:
            req(fields[-1] not in stages)
            stages.add(fields[-1])
    req(images)
    return images, stages


def base_images(source):
    images = set()
    for recipe, mandatory in TOOL_STAGES.items():
        refs, stages = recipe_images((source / recipe).read_text().splitlines())
        req(set(mandatory) == stages)
        images.update(refs)
    return sorted(images)


def auxiliary_images(source):
    # Scan the exact previously published, source-built PostgreSQL 16.16 fixture used by both CI jobs.
    # The locally rebuilt scanner itself has two real linked tool targets, never borrowed output.
    workflow = (source / ".github/workflows/verify.yml").read_text()
    images = re.findall(r"^\s+image:\s+(\S+)\s*$", workflow, re.M)
    req(len(images) == 2 and set(images) == {VERIFY_POSTGRES})
    return [VERIFY_POSTGRES]


def graph_layout():
    return {"db": ("deploy/docker/postgres", ("postgres-tools",)),
            "api": (".", ("java-tools", "media-tools")),
            "web": ("web", ("web-tools",))}


def full_graph_layout():
    return graph_layout() | {scanner_identity.RUNTIME: ("deploy/docker/trivy", (scanner_identity.BUILD,))}


def graph_definition(config, source, revision, project):
    req(set(config["services"]) == set(SERVICES))
    targets = {}
    for service, (context, stages) in graph_layout().items():
        build = config["services"][service]["build"]
        req(set(build) <= {"context", "dockerfile", "args"})
        req(P(build["context"]).resolve() == (source / context).resolve())
        req(build.get("dockerfile", "Dockerfile") == "Dockerfile")
        req(build.get("args") == {"SOURCE_REVISION": revision})
        base = {"context": context, "dockerfile": "Dockerfile",
                "args": {"SOURCE_REVISION": revision}, "platforms": ["linux/amd64"]}
        for name in stages:
            targets[name] = dict(base, target=name, tags=[f"{project}-{name}:latest"])
        # The named additional context with the same name as COPY --from overrides
        # that stage in the final target; BuildKit links it to the exact exported target.
        targets[service] = dict(base, contexts={name: f"target:{name}" for name in stages},
                                tags=[f"{project}-{service}:latest"])
    # The maintenance scanner is a separate auxiliary product of the same explicit build solve.
    targets.update(scanner_graph_targets(revision, project))
    return {"group": {"default": {"targets": sorted(targets)}}, "target": targets}


def scanner_graph_targets(revision, project):
    req(re.fullmatch(r"[a-f0-9]{40}", revision))
    base = {"context": "deploy/docker/trivy", "dockerfile": "Dockerfile",
            "args": {"SOURCE_REVISION": revision}, "platforms": ["linux/amd64"]}
    builder, runtime = scanner_identity.BUILD, scanner_identity.RUNTIME
    return {builder: dict(base, target=builder, tags=[f"{project}-{builder}:latest"]),
            runtime: dict(base, target=runtime, contexts={builder: f"target:{builder}"},
                          tags=[f"{project}-{runtime}:latest"])}


def build_graph(source, srcdir, work, config, tree, env):
    definition = graph_definition(config, source, S, PROJECT)
    path = work / "build-definition.json"
    path.write_bytes(js(definition) + b"\n")
    metadata_path = work / "build-metadata.json"
    run(["docker", "buildx", "bake", "--file", "-", "--load", "--progress", "plain",
         "--metadata-file", str(metadata_path), "default"], cwd=srcdir, env=env,
         inputfile=path, output=work/"build-graph.log", combined=True)
    metadata = json.loads(metadata_path.read_bytes())
    req(set(metadata) == set(definition["target"]))
    records = {}
    for name, target in definition["target"].items():
        tag, = target["tags"]
        inspected, = json.loads(run(["docker","image","inspect",tag]))
        try: export=oci_export.bind_export(tag,metadata[name],inspected)
        except ValueError: raise Blocked("Buildx output identity is not bound") from None
        actual=inspected["Id"]
        recipe = P(target["context"]) / target["dockerfile"]
        req(recipe.as_posix() in TOOL_STAGES)
        records[name] = {"imageID": actual, "exportBinding":export,"recipe": recipe.as_posix(),
                         "recipeSHA256": filehash(srcdir/recipe)[0],
                         "stage": target.get("target"), "args": target["args"],
                         "dependsOn": sorted(target.get("contexts", {})), "platform": "linux/amd64"}
    summary = {"sourceCommit": S, "sourceTree": tree, "definitionSHA256": filehash(path)[0],
               "metadataSHA256": filehash(metadata_path)[0], "targets": records}
    (work/"build-graph.json").write_bytes(js(summary)+b"\n")
    return summary


def scanner_runtime_executable_probe(config):
    # This exact executable-only probe applies to a multi-minute CLI scan.
    # It cannot attest to a successful scan or an application service's health.
    req(isinstance(config, dict) and config.get("Test") == ["CMD", "/usr/local/bin/trivy", "--version"]
        and config.get("Interval") == 30_000_000_000 and config.get("Timeout") == 10_000_000_000
        and config.get("Retries") == 2)


def capture_scanner(graph, work):
    # Read the exact same linked stage IDs exported by Buildx. Do not rebuild or use an official vulnerable tag.
    builder, runtime = scanner_identity.BUILD, scanner_identity.RUNTIME
    ids = {n: graph["targets"][n]["imageID"] for n in (builder, runtime)}
    def from_image(name, program, *args):
        return run(["docker", "run", "--rm", "--network", "none", "--entrypoint", program, ids[name], *args])
    def sha(name, path):
        pieces = from_image(name, "sha256sum", path).decode().split(maxsplit=1)
        req(len(pieces) == 2 and HEX.fullmatch(pieces[0]) and pieces[1].strip()==path)
        return pieces[0]
    raw = {}
    for name in scanner_identity.PROVENANCE:
        value = from_image(builder, "cat", "/opt/scanner/provenance/" + name)
        req(0 < len(value) <= 64 * 1024**2)
        raw[name] = value
        (work / ("scanner-provenance-" + name)).write_bytes(value)
    a = sha(builder, "/opt/scanner/bin/trivy")
    b = sha(runtime, "/usr/local/bin/trivy")
    summary = scanner_identity.validate_raw(raw, a, b)
    (work/"scanner-module-roles.json").write_bytes(scanner_identity.module_roles_bytes(raw))
    summary["moduleAdvisories"] = scanner_module_audit.collect(raw,work/"scanner-module-advisories.json")
    req(sha(runtime, "/usr/share/licenses/trivy/LICENSE") == summary["files"]["LICENSE"])
    probe = json.loads(run(["docker", "image", "inspect", "--format", "{{json .Config.Healthcheck}}", ids[runtime]]))
    scanner_runtime_executable_probe(probe)
    req(b"Version: 0.77.0" in from_image(runtime, "/usr/local/bin/trivy", "--version").splitlines())
    print("CANDIDATE_SCANNER_EXECUTABLE_PROBE", ids[runtime], "Version: 0.77.0", flush=True)
    (work / "scanner-identity.json").write_bytes(js(summary) + b"\n")
    print("CANDIDATE_SCANNER", summary["binarySHA256"], summary["compiledModules"],"module-advisory-inputs",summary["advisoryCoordinateCount"],"known-findings",summary["moduleAdvisories"]["knownFindings"],"exact-out-of-execution-scope",len(summary["moduleAdvisories"]["outOfExecutionScopeFindings"]),"exact-out-of-affected-version-range",len(summary["moduleAdvisories"]["outOfAffectedVersionRangeFindings"]),"unresolved-findings",summary["moduleAdvisories"]["unresolvedFindings"],"rolesSHA256",summary["moduleRolesSHA256"],flush=True)
    scanner_identity.validate_summary(summary)
    return summary


def capture_maven_stage(source,graph,work,jar):
    image=graph["targets"]["java-tools"]["imageID"]
    cid=run(["docker","create","--network","none","--entrypoint","/bin/sh",image,"-c","true"]).decode().strip()
    req(re.fullmatch(r"[a-f0-9]{64}",cid))
    area=work/"actual-maven-stage"; area.mkdir(exist_ok=False)
    try:
        launcher=area/"launcher";launcher.mkdir()
        for name in ("boot","lib"):
            run(["docker","cp",cid+":/opt/apache-maven-3.10.3/"+name,str(launcher/name)])
        resolved=area/"resolver"
        run(["docker","cp",cid+":/opt/vocschool-maven-resolved",str(resolved)])
        marker=area/"pom.sha256";realm=area/"classrealm.txt";actual_jar=area/"vocschool.jar"
        for src,dest in (("/opt/vocschool-maven-resolved.pom-sha256",marker),("/opt/vocschool-maven-classrealm.txt",realm),("/work/target/vocschool.jar",actual_jar)):
            run(["docker","cp",cid+":"+src,str(dest)])
        pom=filehash(source/"pom.xml")[0];maven_stage_identity.marker(marker.read_bytes(),pom)
        jar_sha=filehash(jar)[0];req(filehash(actual_jar)[0]==jar_sha)
        return maven_stage_identity.collect(resolved,launcher,work,realm.read_bytes(),pom,actual_jar,"candidate-java-tools",image,exported=True)
    finally:
        run(["docker","rm",cid])
        # Only this candidate's temporary copy is removed; original stage, raw inventory and reports remain.
        req(area.resolve().parent==work.resolve())
        shutil.rmtree(area)


def build_outputs(closure):
    paths = {
        "java-tools": {"/work/target/vocschool.jar": closure["appJarSHA256"],
                       "/opt/vocschool-maven-resolved.pom-sha256":hashlib.sha256((closure["mavenBuild"]["pomSHA256"]+"\n").encode()).hexdigest(),
                       "/opt/vocschool-maven-classrealm.txt":closure["mavenBuild"]["classRealm"]["sha256"]},
        "web-tools": {
            "/work/dist/" + name: sha
            for name, sha in closure["webActualAssets"].items()
            if name != "50x.html"  # Shipped by nginx, outside the Vite output.
        },
    }
    for stage_name, service in (("postgres-tools", "db"), ("media-tools", "api")):
        files = closure["nativeSourceBuildEvidence"][service]
        paths[stage_name] = {path: sha for path, sha in files.items() if "/bin/" in path}
    return paths | scanner_identity.outputs(closure["scannerAuxiliary"])


def verify_outputs(expected, lines):
    req(expected and len(lines) == len(expected))
    for line, (path, sha) in zip(lines, expected.items()):
        req(HEX.fullmatch(sha) and line.split(maxsplit=1) == [sha, path])


RUNTIME_CHECK_NAMES = {"api","db","web",scanner_identity.RUNTIME,"review-runtime","synthetic"}
TREE_CHECK_NAMES = {"src/vendor":"core-tree-stdlib","src/cmd/vendor":"core-tree-cmd","bin":"core-tree-bin","pkg/tool/linux_amd64":"core-tree-linux-tools"}
TOOL_CHECKS = {"core-manifests","core-binaries","core-graphs","core-roles","core-version","core-fixture","core-test-source","candidate-material","candidate-vendor-advisories","shell-positive","shell-hardlink","shell-symlink"} | set(TREE_CHECK_NAMES.values()) | {f"runtime-{name}-{step}" for name in RUNTIME_CHECK_NAMES for step in ("volume","create","identity","export-start","headers","trailer","exit","cleanup")}


@contextmanager
def tool_check(phase):
    # Only predefined labels and coarse failure classes; no exception strings or output.
    req(phase in TOOL_CHECKS)
    print("CANDIDATE_TOOL_CHECK",phase,"begin",flush=True)
    try:
        yield
    except Exception as error:
        kind=("archive" if isinstance(error,tarfile.TarError) else
              "blocked" if isinstance(error,Blocked) else
              "validation" if isinstance(error,(ValueError,TypeError,KeyError)) else
              "command" if isinstance(error,subprocess.SubprocessError) else
              "io" if isinstance(error,OSError) else "unknown")
        print("CANDIDATE_TOOL_CHECK",phase,"blocked",kind,flush=True)
        raise
    print("CANDIDATE_TOOL_CHECK",phase,"passed",flush=True)


def runtime_absence(image_id,name="synthetic"):
    """Export the same immutable image from a fresh, never started, unmounted container."""
    req(name in RUNTIME_CHECK_NAMES and DIGEST.fullmatch(image_id))
    prefix="runtime-"+name+"-"
    with tool_check(prefix+"volume"):
        volumes=json.loads(run(["docker","image","inspect","--format","{{json .Config.Volumes}}",image_id]))
        req(volumes in (None,{}))
    with tool_check(prefix+"create"):
        cid=run(["docker","create","--network","none","--pull","never","--read-only","--entrypoint","/bin/true",image_id]).decode("ascii").strip()
        req(HEX.fullmatch(cid))
    try:
        with tool_check(prefix+"identity"):
            # Inspect only identity, mounts and state; never inspect Env or user content.
            identity=run(["docker","inspect","--format","{{.Image}}|{{.State.Status}}|{{json .Mounts}}",cid]).decode("ascii").strip()
            actual,status,mounts=identity.split("|")
            req(actual==image_id and status=="created" and json.loads(mounts)==[])
        with tool_check(prefix+"export-start"):
            process=subprocess.Popen(["docker","export",cid],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        with process:
            try:
                with tool_check(prefix+"headers"):
                    archive=tarfile.open(fileobj=process.stdout,mode="r|")
                    try:proof=tool_materials.rootfs_absence(archive,formal=name in tool_materials.FORMAL)
                    except BaseException:
                        archive.close()
                        raise
                with archive:
                    with tool_check(prefix+"trailer"):
                        # Tar iteration ended at its first zero record. Drain the buffered
                        # archive stream and require the remaining zero trailer, not an
                        # early EOF or a second archive hiding additional headers.
                        terminal=0
                        while block:=archive.fileobj.read(1024*1024):
                            req(not any(block))
                            terminal+=len(block)
                        req(terminal>=512 and terminal%512==0)
            except BaseException:
                if process.poll() is None:process.terminate()
                process.wait()
                raise
            with tool_check(prefix+"exit"):
                req(process.wait()==0)
        return {"imageID":image_id,"absent":True,**proof}
    finally:
        with tool_check(prefix+"cleanup"):
            # Retire only this exact newly created container.
            req(run(["docker","rm","-v",cid]).decode("ascii").strip()==cid)


# Fixed public subtree only; each record has path/type/mode/size/digest.
# Check ancestor symlinks, non-regular files and multiply linked files before hashing.
GO_TREE_SCRIPT = r"""
base=$1
d=$base
while [ "$d" != / ]; do test -d "$d" && test ! -L "$d" || exit 1; d=$(dirname "$d"); done
find "$base" -exec sh -ec '
base=$1; shift
for p do
  test ! -L "$p" || exit 1
  if [ "$p" = "$base" ]; then rel=.; else rel=${p#"$base"/}; test "$p" != "$rel" || exit 1; fi
  mode=$(stat -c %a "$p")
  if [ -d "$p" ]; then typ=dir; sz=0; sha=
  elif [ -f "$p" ]; then
    test "$(stat -c %h "$p")" = 1 || exit 1
    typ=file; sz=$(stat -c %s "$p"); sum=$(sha256sum "$p"); sha=${sum%% *}
  else exit 1
  fi
  printf "%s\0%s\0%s\0%s\0%s\0" "$rel" "$typ" "$mode" "$sz" "$sha"
done
' sh "$base" {} +
"""

def scanner_tool_shell_contract(graph):
    """Real isolated BusyBox syntax/exit contract on the already built tool image."""
    stage=graph["targets"][scanner_identity.BUILD]["imageID"]
    req(DIGEST.fullmatch(stage))
    script=r"""
set -eu
base=/tmp/vocschool-tree-contract
mkdir "$base" "$base/sub"
printf 'synthetic manifest\n' > "$base/modules.txt"
printf 'package synthetic\n' > "$base/sub/sample.go"
case "$2" in
    positive) ;;
    hardlink) ln "$base/sub/sample.go" "$base/link"; printf 'SYNTHETIC_LINK_READY\n' >&2 ;;
    symlink) ln -s modules.txt "$base/link"; printf 'SYNTHETIC_LINK_READY\n' >&2 ;;
    *) exit 2 ;;
esac
exec sh -ec "$1" sh "$base"
"""
    for case in ("positive","hardlink","symlink"):
        with tool_check("shell-"+case):
            p=subprocess.run(["docker","run","--rm","--network","none","--pull","never","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges:true","--tmpfs","/tmp:rw,nosuid,nodev","--entrypoint","/bin/sh",stage,"-ec",script,"sh",GO_TREE_SCRIPT,case],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            if case=="positive":
                req(p.returncode==0)
                proof,files=tool_materials.canonical_tree(p.stdout)
                req(proof["entries"]==4 and proof["files"]==2 and files=={"modules.txt":tool_materials.digest(b"synthetic manifest\n"),"sub/sample.go":tool_materials.digest(b"package synthetic\n")})
            else:
                # A Docker/create failure is not a successful rejection by the actual shell.
                req(p.returncode==1 and b"SYNTHETIC_LINK_READY" in p.stderr.splitlines())


def capture_go_tool_core(graph,work):
    """Same actual immutable builder's official materials; no network or business service."""
    stage=graph["targets"][scanner_identity.BUILD]["imageID"]
    req(DIGEST.fullmatch(stage))
    def image(program,*args,temp=False):
        opts=["docker","run","--rm","--network","none","--pull","never","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges:true"]
        if temp:opts += ["--tmpfs","/tmp:rw,nosuid,nodev","-e","GOCACHE=/tmp/go-cache","-e","GOMODCACHE=/tmp/go-mod","-e","GOENV=off","-e","GOWORK=off","-e","GOPROXY=off"]
        return run(opts+["--entrypoint",program,stage,*args])
    def public_hash(path):
        # Fixed public file identity only, never output or extract key material.
        raw=image("/bin/sh","-ec",'d=$(dirname "$1"); while [ "$d" != / ]; do test -d "$d" && test ! -L "$d" || exit 1; d=$(dirname "$d"); done; test -f "$1" && test ! -L "$1" && test "$(stat -c %h "$1")" = 1 && stat -c %s "$1" && sha256sum "$1"',"sh",path).decode().splitlines()
        req(len(raw)==2 and raw[0].isdigit())
        pieces=raw[1].split(maxsplit=1);req(len(pieces)==2 and HEX.fullmatch(pieces[0]) and pieces[1].strip()==path)
        return {"path":path,"bytes":int(raw[0]),"sha256":pieces[0]}
    with tool_check("core-manifests"):
        manifests={kind:base64.b64encode(image("cat",path)).decode("ascii") for kind,(path,_,_) in tool_materials.VENDORS.items()}
        tool_materials.vendor_rows(manifests)
    trees={};by_path={}
    for root in tool_materials.TREE_COMMITMENTS:
        with tool_check(TREE_CHECK_NAMES[root]):
            output=image("/bin/sh","-ec",GO_TREE_SCRIPT,"sh","/opt/go/"+root)
            trees[root],files=tool_materials.canonical_tree(output)
            req(trees[root]==tool_materials.TREE_COMMITMENTS[root])
            if root in {"bin","pkg/tool/linux_amd64"}:
                by_path.update({"/opt/go/"+root+"/"+path:sha for path,sha in files.items()})
    with tool_check("core-binaries"):
        req(set(by_path)==set(tool_materials.TOOLS.values()))
        binaries={name:by_path[path] for name,path in tool_materials.TOOLS.items()}
        tool_materials.validate_tree_identity(trees,binaries)
    with tool_check("core-graphs"):
        # Source role evidence; never claim a reconstructed upstream binary build trace.
        lines=image("/opt/go/bin/go","list","-f",'{{.ImportPath}}|{{join .Deps ","}}',*sorted(tool_materials.TOOLS),temp=True).decode().splitlines()
        deps={}
        for line in lines:
            name,sep,paths=line.partition("|");req(sep and paths and name in tool_materials.TOOLS and name not in deps);deps[name]=paths.split(",")
        req(set(deps)==set(tool_materials.TOOLS))
    with tool_check("core-roles"):
        raw={n:(work/("scanner-provenance-"+n)).read_bytes() for n in scanner_identity.PROVENANCE}
        roles=tool_materials.roles(manifests,deps,raw)
    with tool_check("core-version"):
        version=image("/opt/go/bin/go","version").decode().strip()
        req(version=="go version go1.27.5 linux/amd64")
    with tool_check("core-fixture"):
        fixture=public_hash(tool_materials.FIXTURE)
        req(fixture=={"path":tool_materials.FIXTURE,"bytes":227,"sha256":tool_materials.FIXTURE_SHA})
    with tool_check("core-test-source"):
        test_source=public_hash(tool_materials.TEST)
        req(test_source=={"path":tool_materials.TEST,"bytes":7405,"sha256":tool_materials.TEST_SHA})
    return {"officialDistributionSHA256":tool_materials.GO_SHA,"officialGoTag":tool_materials.GO_TAG,"goVersion":version,"fixture":fixture,"testSource":test_source,"vendorManifests":manifests,"toolGraphs":deps,"toolBinarySHA256":binaries,"toolTreeCommitments":trees,"roles":roles}


def capture_go_tool_materials(graph,work):
    """Exact actual same candidate graph; both full runtime absence and vendor audit are required."""
    core=capture_go_tool_core(graph,work)
    absent={name:runtime_absence(graph["targets"][name]["imageID"],name) for name in sorted(tool_materials.ABSENT)}
    with tool_check("candidate-material"):
        raw={n:(work/("scanner-provenance-"+n)).read_bytes() for n in scanner_identity.PROVENANCE}
        material={"source":graph["sourceCommit"],"definitionSHA256":graph["definitionSHA256"],"metadataSHA256":graph["metadataSHA256"],"builderImageID":graph["targets"][scanner_identity.BUILD]["imageID"],"absentIn":absent,**core}
        rows=tool_materials.validate_materials(material,graph,raw);path=work/"scanner-tool-materials.json"
        with path.open("xb") as f:f.write(tool_materials.encode(material))
    with tool_check("candidate-vendor-advisories"):
        ap=work/"scanner-tool-vendor-advisories.json";scanner_module_audit.collect_coordinates(rows,"Go",ap)
        formal={n:((work/(n+"-scan.json")).read_bytes(),(work/(n+"-scan-receipt.json")).read_bytes()) for n in tool_scope.FORMAL}
        vendor=tool_scope.review(material,graph,raw,json.loads((work/"scanner-identity.json").read_bytes()),ap.read_bytes(),formal)
    print("CANDIDATE_GO_TOOL_VENDOR",vendor["coordinates"],vendor["knownFindings"],vendor["unresolvedFindings"],flush=True)
    print("CANDIDATE_GO_TOOL_SCOPE",vendor["resolvedOrNotApplicableFindings"],vendor["unremediatedFindings"],vendor["acceptedRiskFindings"],flush=True)
    return material,vendor


def audit_toolchains(source, cache, work, closure, graph, collection):
    expected = build_outputs(closure)
    results = {}
    for recipe, stages in TOOL_STAGES.items():
        for name in stages:
            print("Verifying tool stage", name, flush=True)
            tag = f"{PROJECT}-{name}:latest"
            archive = work / (name + ".tar")
            try:
                # No rebuild: these are the linked targets from the same candidate solve.
                run(["docker", "image", "save", "--output", str(archive), tag])
                material = capture_go_tool_materials(graph,work) if name==scanner_identity.BUILD else None
                results[name] = collection.collect(name, lambda: scan(cache, work, name, archive, tag, material))
                req(results[name]["imageID"] == graph["targets"][name]["imageID"])
                if name in collection.rejected:
                    # Preserve the static original but do not execute a flagged
                    # tool image to verify exported outputs.
                    continue
                outputs = expected[name]
                actual = run([
                    "docker", "run", "--rm", "--network", "none", "--entrypoint",
                    "sha256sum", tag, *outputs,
                ]).decode().splitlines()
                verify_outputs(outputs, actual)
                results[name]["outputs"] = outputs
            finally:
                archive.unlink(missing_ok=True)
    req(results.keys() == expected.keys())
    return results

def audit_inputs(source, cache, work):
    # A pinned upstream image can precede the package upgrades in the final stage.
    # Retain its findings separately for review against the build and final inventory.
    inputs = {}
    for index, ref in enumerate(base_images(source)):
        name = f"base-{index}"
        archive = work / (name + ".tar")
        run(["docker", "pull", ref], output=work / (name + "-pull.log"))
        run(["docker", "image", "save", "--output", str(archive), ref])
        inputs[ref] = scan(cache, work, name, archive, ref)
        archive.unlink()
    return inputs


def audit_aux_images(source, cache, work):
    results = {}
    for index, ref in enumerate(auxiliary_images(source)):
        name = f"aux-{index}"
        archive = work / (name + ".tar")
        run(["docker", "pull", ref], output=work / (name + "-pull.log"))
        run(["docker", "image", "save", "--output", str(archive), ref])
        try:
            results[ref] = scan(cache, work, name, archive, ref)
        finally:
            archive.unlink()
    return results


def review_inputs(source, work, bases, auxiliary, scans, tools):
    mapping = input_dispositions.consumers(source, full_graph_layout())
    reports = {name: json.loads((work / (name+"-scan.json")).read_bytes())
               for name in [*scans, *tools, *(f"base-{i}" for i in range(len(mapping)))]}
    records = dict(scans) | dict(tools)
    comparisons = {}
    def compare(name, left, right):
        key = (name, left, right)
        if key not in comparisons:
            # Use the current actual Alpine consumer's own version comparator, not an approximation.
            try:
                image_id = records[name]["imageID"]
                req(DIGEST.fullmatch(image_id))
                value = run(["docker","run","--rm","--pull=never","--network","none","--read-only","--cap-drop","ALL",
                    "--security-opt","no-new-privileges:true","--entrypoint","/sbin/apk",
                    image_id,"version","-t",left,right]).decode().strip()
                comparisons[key] = value if value in ("<","=",">") else "unknown"
            except Exception:
                comparisons[key] = "unknown"
        return comparisons[key]
    decision = input_dispositions.review(mapping, bases, auxiliary, reports, records, compare,
        scanner_material=json.loads((work/"scanner-tool-materials.json").read_bytes()),
        scanner_report_bytes=(work/(scanner_identity.BUILD+"-scan.json")).read_bytes())
    (work/"input-review.json").write_bytes(js({"consumerMap": mapping, "decision": decision})+b"\n")
    print("CANDIDATE_INPUT_REVIEW", len(decision["resolved"]), len(decision["unresolved"]), flush=True)
    return mapping, decision


def report_summary(data):
    # Never log source lines, matches or raw file paths, even when a gate fails.
    matches = []
    for row in data.get("Results") or []:
        for item in row.get("Secrets") or []:
            path = row["Target"].lstrip("/")
            group = next((p for p in (
                "usr/lib/jvm/", "opt/apache-maven-", "work/node_modules/", "work/src/",
                "build/postgresql-", "build/ffmpeg-", "etc/", "usr/share/", "opt/",
            ) if path.startswith(p)), "other")
            rule = item.get("RuleID", "")
            matches.append({
                "component": group,
                "pathSHA256": hashlib.sha256(path.encode()).hexdigest(),
                "rule": rule if re.fullmatch(r"[a-z0-9-]{1,60}", rule) else "other",
            })
    return matches


def scan(cache, work, kind, inputfile, image=None, tool_evidence=None):
    for n in ("db", "java-db"):
        metadata_ok(json.loads((cache / n / "metadata.json").read_text()))
    report = work / (kind + "-scan.json")
    common = ["docker", "run", "--rm", "--network", "none", "--pull", "never",
              "--user", f"{os.getuid()}:{os.getgid()}", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true"]
    # Keep the cache parent writable by this isolated runner UID; DB inputs remain separately read-only.
    common += ["--mount", f"type=bind,source={cache},target=/cache"]
    for k, (_, _, dbfilename, _) in DBS.items():
        for name in (dbfilename, "metadata.json"):
            common += [
                "--mount",
                f"type=bind,source={cache/k/name},target=/cache/{k}/{name},readonly",
            ]
    common += ["--mount", f"type=bind,source={work},target=/receipts"]
    flags = [
        "--cache-dir",
        "/cache",
        "--cache-backend",
        "memory",
        "--skip-db-update",
        "--skip-java-db-update",
        "--offline-scan",
        "--timeout",
        "8m",
        "--format",
        "json",
        "--exit-code",
        "1",
    ]
    if kind == "source":
        args = (
            common
            + [
                "--mount",
                f"type=bind,source={inputfile},target=/source,readonly",
                TRIVY,
                "fs",
            ]
            + flags
            + [
                "--include-dev-deps",
                "--skip-check-update",
                "--scanners",
                "vuln,secret,misconfig",
                "--output",
                "/receipts/" + report.name,
                "/source",
            ]
        )
    else:
        args = (
            common
            + [
                "--mount",
                f"type=bind,source={inputfile},target=/image.tar,readonly",
                TRIVY,
                "image",
            ]
            + flags
            + [
                "--scanners",
                "vuln,secret",
                "--list-all-pkgs",
                "--output",
                "/receipts/" + report.name,
                "--input",
                "/image.tar",
            ]
        )
    status = run(args, output=work / (kind + "-scanner.log"), check=False)
    req(report.is_file())
    data = json.loads(report.read_bytes())
    identity = {"reportSHA256": filehash(report)[0], "checkedAt": stamp().isoformat()}
    if image:
        image_id = run(["docker", "image", "inspect", "--format", "{{.Id}}", image]).decode().strip()
        req(DIGEST.fullmatch(image_id))
        identity.update(imageID=image_id, archiveSHA256=filehash(inputfile)[0])
    event = dict(identity, target=kind, status=status, secretRules=report_summary(data))
    # Bind the original bytes to the exact target even if the next gate rejects the scan.
    (work / (kind + "-scan-receipt.json")).write_bytes(js(event) + b"\n")
    print("CANDIDATE_REPORT", js(event).decode(), flush=True)
    rejected = False
    try:
        summary = scan_count(data,status,kind,tool_evidence[0] if tool_evidence else None) | identity
    except KnownStaticFindings as findings:
        # Identity is still required, including the exact compiled scanner
        # inventory below, before independent collection may continue.
        log = work / (kind + "-scanner.log")
        req(log.is_file() and log.stat().st_size <= 32 * 1024**2)
        static_scan_log_completed(log.read_bytes())
        summary = findings.summary | identity
        rejected = True
    if kind in (scanner_identity.BUILD,scanner_identity.RUNTIME):
        raw={n:(work/("scanner-provenance-"+n)).read_bytes() for n in scanner_identity.PROVENANCE}
        try: summary["binaryInventory"]=scanner_identity.validate_binary_inventory(data,kind,raw)
        except ValueError: raise Blocked("actual compiled modules absent from scanner stage") from None
    if kind == scanner_identity.BUILD:
        req(tool_evidence is not None)
        material,vendor=tool_evidence
        req(summary["imageID"]==material["builderImageID"] and data.get("Metadata",{}).get("ImageID")==summary["imageID"])
        tool_materials.verify_tool_binary_scan(data)
        if summary.get("publicTestFixtureDisposition") is not None:
            static_scan_log_completed((work/(kind+"-scanner.log")).read_bytes())
        summary["goToolMaterialSHA256"]=tool_materials.digest(tool_materials.encode(material))
        summary["goToolVendorAdvisories"]=vendor
        if vendor["unresolvedFindings"]:rejected=True
    if rejected:
        raise KnownStaticFindings(summary)
    return summary


def apk_inventory(data, image):
    out = []
    for block in data.decode("utf8").split("\n\n"):
        fields = {l[0]: l[2:] for l in block.splitlines() if len(l) > 2 and l[1] == ":"}
        if not fields.get("P"):
            continue
        req(all(fields.get(x) for x in ("P", "V", "o", "L")))
        commit = fields.get("c") or None
        if commit is None:
            # The exact previously reviewed official Nginx runtime package
            # is not built from Alpine aports and has no aports commit field.
            # Its full official corresponding source is separately indexed.
            req(
                (image, fields["P"], fields["V"], fields["o"], fields["L"])
                == ("web", "nginx", "1.30.9-r1", "nginx", "2-clause BSD-like license")
            )
        out.append(
            dict(
                image=image,
                package=fields["P"],
                version=fields["V"],
                origin=fields["o"],
                commit=commit,
                license=fields["L"],
            )
        )
    return out


def native_delta(actual, expected):
    """Only already reviewed public package identities; no arbitrary APK DB text."""
    fields = ("version", "origin", "commit", "license")
    wanted = {(row["image"], row["package"]): row for row in expected}
    req(len(wanted) == len(expected))
    seen = set()
    changes = []
    unknown = duplicates = 0
    for row in actual:
        key = (row["image"], row["package"])
        old = wanted.get(key)
        if old is None:
            unknown += 1
            continue
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        updated = [field for field in fields if row[field] != old[field]]
        if not updated:
            continue
        item = {"image": old["image"], "package": old["package"], "changed": updated}
        # Version and aports commit are public from the signed installed package
        # under its already known origin. Do not print a license, unknown name,
        # unexpected origin, or arbitrary text that resembles a path/diagnostic.
        v, co = row["version"], row["commit"]
        if (row["origin"] == old["origin"] and isinstance(v, str)
                and re.fullmatch(r"[0-9]{1,10}(?:\.[0-9]{1,10}){0,5}(?:_p[0-9]{1,10}|[a-z])?-r[0-9]{1,6}", v)
                and isinstance(co, str) and re.fullmatch(r"[a-f0-9]{40}", co)):
            item.update(actualVersion=v, actualCommit=co)
        changes.append(item)
    return {"actualSHA256": hashlib.sha256(js(actual)).hexdigest(), "actualCount": len(actual),
            "expectedCount": len(expected), "knownChanges": changes, "unknownPackages": unknown,
            "duplicatePackages": duplicates, "missingPackages": len(wanted.keys() - seen)}


def nested_inventory(path):
    with zipfile.ZipFile(path) as z:
        req(z.testzip() is None)
        return {
            x.filename: hashlib.sha256(z.read(x)).hexdigest()
            for x in z.infolist()
            if x.filename.startswith("BOOT-INF/lib/") and x.filename.endswith(".jar")
        }


def ffmpeg_config_tokens(text):
    # Standard FFmpeg prints shell-quoted flag values in its banner and/or
    # buildconf's one-option-per-line display. Interpret tokens, never execute them.
    displays = []
    listed = []
    for row in text.splitlines():
        if "configuration:" in row:
            value = row.split("configuration:", 1)[1].strip()
            if value:
                displays.append(shlex.split(value))
        elif row.strip().startswith("--"):
            listed.extend(shlex.split(row.strip()))
    if listed:
        displays.append(listed)
    req(
        displays
        and all(len(x) == len(FF_FLAGS) and frozenset(x) == FF_FLAGS for x in displays)
    )
    return FF_FLAGS


def postgres_config_tokens(text):
    tokens = shlex.split(text)
    req(len(tokens) == len(PG_FLAGS) and frozenset(tokens) == PG_FLAGS)
    return PG_FLAGS


def inspect_image(service):
    tag = PROJECT + "-" + service + ":latest"
    i = json.loads(run(["docker", "image", "inspect", tag]))[0]
    c = i["Config"]
    labels = c["Labels"]
    req(
        DIGEST.fullmatch(i["Id"])
        and labels["org.opencontainers.image.revision"] == S
        and labels["org.opencontainers.image.version"] == VERSION
        and c["User"]
        in ({"db": ("70:70",), "api": ("10001:10001",), "web": ("nginx",)}[service])
        and i["Architecture"] == "amd64"
        and i["Os"] == "linux"
        and i["RootFS"]["Layers"]
        and all(DIGEST.fullmatch(x) for x in i["RootFS"]["Layers"])
    )
    return {
        "tag": tag,
        "id": i["Id"],
        "user": c["User"],
        "revision": S,
        "version": VERSION,
        "layers": i["RootFS"]["Layers"],
    }


def archive_identity(path, images):
    # One pass over the nested Docker save archive. The actual uncompressed
    # layer hashes, ordered config diffIDs and config bytes must all agree.
    records = {}
    manifest = None
    with tarfile.open(path, "r|*") as tf:
        for m in tf:
            if m.isdir():
                continue
            req(
                m.isfile()
                and m.name not in records
                and not pathlib.PurePosixPath(m.name).is_absolute()
                and ".." not in pathlib.PurePosixPath(m.name).parts
            )
            with tf.extractfile(m) as f:
                if m.size <= 1024 * 1024:
                    b = f.read()
                    raw = hashlib.sha256(b).hexdigest()
                    diff = raw
                    value = None
                    if m.name == "manifest.json":
                        manifest = json.loads(b)
                    else:
                        try:
                            value = json.loads(b)
                        except (ValueError, UnicodeError):
                            pass
                    if b.startswith(b"\x1f\x8b"):
                        with gzip.GzipFile(fileobj=io.BytesIO(b)) as g:
                            diff = hashstream(g)[0]
                    records[m.name] = (raw, diff, value, m.size)
                else:
                    stream = io.BufferedReader(f)
                    first = stream.peek(2)[:2]
                    # For large layer blobs, the raw digest follows the archive
                    # member content; the uncompressed digest is the layer diffID.
                    if first == b"\x1f\x8b":

                        class HashReader:
                            def __init__(self, wrapped):
                                self.wrapped = wrapped
                                self.h = hashlib.sha256()

                            def read(self, n=-1):
                                b = self.wrapped.read(n)
                                self.h.update(b)
                                return b

                        source = HashReader(stream)
                        with gzip.GzipFile(fileobj=source) as g:
                            diff = hashstream(g)[0]
                        req(not source.read(1))
                        raw = source.h.hexdigest()
                    else:
                        raw = diff = hashstream(stream)[0]
                    records[m.name] = (raw, diff, None, m.size)
    req(isinstance(manifest, list) and len(manifest) == len(images))
    expected = {v["tag"]: v for v in images}
    seen = set()
    identities = {}
    descriptors = []
    used = set()
    if "index.json" in records:
        index = records["index.json"][2]
        layout = records.get("oci-layout", (None, None, None, None))[2]
        req(
            index["schemaVersion"] == 2
            and layout == {"imageLayoutVersion": "1.0.0"}
            and len(index["manifests"]) == len(images)
        )
        for d in index["manifests"]:
            req(
                d["mediaType"]
                in (
                    "application/vnd.oci.image.manifest.v1+json",
                    "application/vnd.docker.distribution.manifest.v2+json",
                )
                and DIGEST.fullmatch(d["digest"])
            )
            path = "blobs/sha256/" + d["digest"].split(":")[1]
            raw = records[path]
            req(
                "sha256:" + raw[0] == d["digest"]
                and raw[3] == d["size"]
                and raw[2]["schemaVersion"] == 2
            )
            descriptors.append((d, raw[2]))
    for item in manifest:
        tags = item["RepoTags"]
        req(len(tags) == 1 and tags[0] in expected and tags[0] not in seen)
        tag = tags[0]
        seen.add(tag)
        i = expected[tag]
        cfg = records[item["Config"]]
        config_sha = "sha256:" + cfg[0]
        stored = ["sha256:" + records[x][0] for x in item["Layers"]]
        req(
            cfg[2]["rootfs"]["diff_ids"] == i["layers"]
            and ["sha256:" + records[x][1] for x in item["Layers"]] == i["layers"]
            and cfg[2]["architecture"] == "amd64"
            and cfg[2]["os"] == "linux"
        )
        req(
            cfg[2]["config"]["User"] == i["user"]
            and cfg[2]["config"]["Labels"]["org.opencontainers.image.revision"]
            == i["revision"]
            and cfg[2]["config"]["Labels"]["org.opencontainers.image.version"]
            == i["version"]
        )
        manifest_sha = None
        if descriptors:
            matches = [
                (d, m)
                for d, m in descriptors
                if m["config"]["digest"] == config_sha
                and [x["digest"] for x in m["layers"]] == stored
            ]
            req(len(matches) == 1)
            d, m = matches[0]
            manifest_sha = d["digest"]
            req(manifest_sha not in used)
            used.add(manifest_sha)
            req(
                m["config"]["size"] == cfg[3]
                and [x["size"] for x in m["layers"]]
                == [records[x][3] for x in item["Layers"]]
            )
            name = d.get("annotations", {}).get("io.containerd.image.name")
            req(name is None or name in (tag, "docker.io/library/" + tag))
        req(
            i["id"] == config_sha
            or (manifest_sha is not None and i["id"] == manifest_sha)
        )
        identities[tag] = {
            "engineId": i["id"],
            "configSHA256": config_sha,
            "manifestSHA256": manifest_sha,
            "storedLayerSHA256": stored,
            "orderedDiffIDs": i["layers"],
        }
    req(seen == set(expected) and len(used) == len(descriptors))
    return identities


def media_inventory(path):
    files = {}
    with tarfile.open(path, "r:*") as tf:
        for m in tf:
            p = pathlib.PurePosixPath(m.name)
            req(not p.is_absolute() and ".." not in p.parts)
            if m.isdir():
                continue
            req(m.isfile() and str(p) not in files and m.size > 0)
            with tf.extractfile(m) as f:
                h, n = hashstream(f)
            req(n == m.size)
            files[str(p)] = {
                "bytes": n,
                "sha256": h,
                "uid": m.uid,
                "gid": m.gid,
                "mode": m.mode,
            }
    req(files)
    return files


def compare_media_db(files, rows):
    expected = {}
    for row in rows:
        ident, fmt, full_sha, full_size, preview_sha, preview_size = row
        req(
            re.fullmatch(r"[0-9a-f-]{36}", ident)
            and fmt == "MP4"
            and HEX.fullmatch(full_sha)
            and HEX.fullmatch(preview_sha)
        )
        expected[ident + "/complete.mp4"] = (full_sha, int(full_size))
        expected[ident + "/preview.mp4"] = (preview_sha, int(preview_size))
    req(expected and set(files) == set(expected))
    req(
        all(
            (r["sha256"], r["bytes"]) == expected[n]
            and r["uid"] == 10001
            and r["gid"] == 10001
            for n, r in files.items()
        )
    )


def candidate():
    global TRIVY
    source, temp, TREE, tracked_count = preflight()
    work = temp / "vocschool-candidate-private"
    delivery = temp / "vocschool-candidate-delivery"
    work.mkdir(mode=0o700)
    envfile = work / "synthetic.env"
    env = os.environ.copy()
    env["SOURCE_REVISION"] = S
    pwd = secrets.token_hex(32)
    app = secrets.token_hex(32)
    admin = secrets.token_hex(32)
    user = "synthetic-admin"
    envfile.write_text(
        f"PG_ADMIN_PASSWORD={pwd}\nPG_APP_PASSWORD={app}\nBOOTSTRAP_ADMIN_USERNAME={user}\nBOOTSTRAP_ADMIN_PASSWORD={admin}\nWEB_PORT=18174\n"
    )
    envfile.chmod(0o600)
    restore_env = work / "restore.env"
    restore_env.write_text(
        envfile.read_text().replace("WEB_PORT=18174", "WEB_PORT=18175")
    )
    restore_env.chmod(0o600)
    override = work / "restore.yaml"
    override.write_text(
        "services:\n"
        + "".join(f"  {n}:\n    image: {PROJECT}-{n}:latest\n" for n in SERVICES)
    )

    def compose(project, args):
        return (
            [
                "docker",
                "compose",
                "--project-name",
                project,
                "--env-file",
                str(envfile if project == PROJECT else restore_env),
                "-f",
                str(source / "compose.yaml"),
            ]
            + ([] if project == PROJECT else ["-f", str(override)])
            + args
        )

    def c(project, args, **kw):
        return run(compose(project, args), cwd=source, env=env, **kw)

    def db(project, args, **kw):
        return c(
            project,
            [
                "exec",
                "-T",
                "db",
                "sh",
                "-c",
                'export PGPASSWORD="$POSTGRES_PASSWORD"; exec "$@"',
                "sh",
            ]
            + args,
            **kw,
        )

    def sql(project, q):
        return db(
            project,
            [
                "psql",
                "-X",
                "-qAt",
                "-v",
                "ON_ERROR_STOP=1",
                "-h",
                "/tmp",
                "-U",
                "voc_admin",
                "-d",
                "vocschool",
                "-c",
                q,
            ],
        )

    def fingerprint(project):
        tables = (
            sql(
                project,
                "SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname='public' ORDER BY tablename",
            )
            .decode()
            .splitlines()
        )
        req(len(tables) == 40 and all(SAFE.fullmatch(x) for x in tables))
        out = {}
        for t in tables:
            count = int(sql(project, f'SELECT count(*) FROM public."{t}"').strip())
            raw = sql(
                project,
                f'COPY (SELECT row_to_json(t)::text FROM public."{t}" t ORDER BY row_to_json(t)::text) TO STDOUT',
            )
            out[t] = {"rows": count, "sha256": hashlib.sha256(raw).hexdigest()}
        req(out["flyway_schema_history"]["rows"] == 13)
        return out

    def media_tar(project, path):
        run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--mount",
                f"type=volume,source={project}_media-data,target=/var/lib/vocschool/media,readonly",
                "--entrypoint",
                "tar",
                PROJECT + "-api:latest",
                "-C",
                "/var/lib/vocschool/media",
                "-cf",
                "-",
                ".",
            ],
            output=path,
        )

    def http(port):
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/api/catalog?size=100", timeout=15
        ) as x:
            req(x.status == 200)
            return json.loads(x.read())

    def published_media(project):
        q = "COPY (SELECT l.course_id,l.lesson_id,a.preview_sha256,a.preview_bytes FROM released_lesson l JOIN course c ON c.id=l.course_id JOIN media_asset a ON a.id=l.media_id AND a.course_id=l.course_id WHERE l.preview AND c.public_state='PUBLISHED' AND a.preview_sha256 IS NOT NULL ORDER BY l.course_id,l.lesson_id) TO STDOUT WITH CSV"
        rows = list(csv.reader(io.StringIO(sql(project, q).decode())))
        req(rows)
        return rows

    def preview_readback(port, rows):
        for course, lesson, digest, size in rows:
            req(
                re.fullmatch(r"[0-9a-f-]{36}", course)
                and re.fullmatch(r"[0-9a-f-]{36}", lesson)
                and HEX.fullmatch(digest)
                and int(size) > 16
            )
            base = f"http://127.0.0.1:{port}/api"
            url = f"{base}/catalog/{course}/preview/{lesson}/media"
            with urllib.request.urlopen(url, timeout=20) as x:
                req(x.status == 200 and x.headers.get_content_type() == "video/mp4")
                h, n = hashstream(x)
                req(h == digest and n == int(size))
            with urllib.request.urlopen(
                urllib.request.Request(url, headers={"Range": "bytes=0-15"}), timeout=20
            ) as x:
                req(
                    x.status == 206
                    and x.headers.get("Content-Range") == f"bytes 0-15/{size}"
                    and len(x.read()) == 16
                )
            try:
                with urllib.request.urlopen(
                    f"{base}/study/{course}/{lesson}/media", timeout=15
                ):
                    raise Blocked()
            except urllib.error.HTTPError as e:
                req(e.code in (401, 403))
        return len(rows)

    expected = json.loads((source / "scripts/release/dependencies.json").read_text())
    images = {}
    identities = {}
    current = "source"
    cleanup_ok = False
    try:
        stage("source")
        source_archive = work / "source.tar"
        run(
            ["git", "archive", "--format=tar", "--output=" + str(source_archive), S],
            source,
        )
        srcdir = work / "source"
        srcdir.mkdir()
        run(["tar", "-xf", str(source_archive), "-C", str(srcdir)])
        current = "build-graph"
        stage(current)
        req(shutil.disk_usage(work).free >= 6 * 1024**3)
        c(PROJECT, ["config", "--quiet"])
        rendered = json.loads(c(PROJECT, ["config", "--format", "json"]))
        graph = build_graph(source, srcdir, work, rendered, TREE, env)
        current = "scanner-identity"
        stage(current)
        scanner = capture_scanner(graph, work)
        TRIVY = graph["targets"][scanner_identity.RUNTIME]["imageID"]
        current = "image-identity"
        stage(current)
        images = {n: inspect_image(n) for n in SERVICES}
        req(all(images[n]["id"] == graph["targets"][n]["imageID"] for n in SERVICES))
        current = "closure"
        stage(current)
        native = []
        jar = work / "candidate.jar"
        for n in SERVICES:
            current = "closure-native-" + n
            stage(current)
            cid = (
                run(["docker", "create", "--network", "none", images[n]["tag"]])
                .decode()
                .strip()
            )
            req(re.fullmatch(r"[0-9a-f]{64}", cid))
            try:
                installed = work / (n + "-installed")
                run(["docker", "cp", cid + ":/lib/apk/db/installed", str(installed)])
                packages = apk_inventory(installed.read_bytes(), n)
                native += packages
                print("CANDIDATE_NATIVE_PACKAGE_COUNT", n, len(packages), flush=True)
                if n == "api":
                    run(["docker", "cp", cid + ":/app/vocschool.jar", str(jar)])
                if n == "web":
                    run(
                        [
                            "docker",
                            "cp",
                            cid + ":/usr/share/nginx/html",
                            str(work / "actual-web"),
                        ]
                    )
            finally:
                run(["docker", "rm", cid])
        current = "closure-native-compare"
        stage(current)
        native.sort(key=lambda x: (x["image"], x["package"]))
        origins = len({(x["origin"], x["commit"]) for x in native})
        print("CANDIDATE_NATIVE_TOTALS", len(native), origins, flush=True)
        if native != expected["native"] or origins != 43:
            print("CANDIDATE_NATIVE_DIFFERENCE", js(native_delta(native, expected["native"])).decode(), flush=True)
        req(native == expected["native"] and origins == 43)
        current = "closure-maven"
        stage(current)
        nested = nested_inventory(jar)
        print("CANDIDATE_EMBEDDED_MAVEN_COUNT", len(nested), flush=True)
        req(
            nested == {x["entry"]: x["sha256"] for x in expected["maven"]}
            and len(expected["maven"]) == 56
        )
        current = "maven-build-inputs"
        stage(current)
        maven_build=capture_maven_stage(source,graph,work,jar)
        current = "closure-npm"
        stage(current)
        lock = json.loads((source / "web/package-lock.json").read_text())
        npm = {
            k: {
                "version": v["version"],
                "integrity": v["integrity"],
                "resolved": v["resolved"],
            }
            for k, v in lock["packages"].items()
            if k and not v.get("dev")
        }
        print("CANDIDATE_RUNTIME_NPM_COUNT", len(npm), flush=True)
        req(npm == expected["npm"] and len(npm) == 24)
        current = "closure-native-probes"
        stage(current)
        native_versions = {}
        for service, cmd, needle in (
            ("api", "/opt/vocmedia/bin/ffmpeg", "ffmpeg version 9.1"),
            ("api", "/opt/vocmedia/bin/ffprobe", "ffprobe version 9.1"),
            ("db", "/opt/postgresql/bin/postgres", "PostgreSQL) 16.16"),
            ("db", "/opt/postgresql/bin/pg_restore", "PostgreSQL) 16.16"),
        ):
            out = run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    "--entrypoint",
                    cmd,
                    images[service]["tag"],
                    "-version" if service == "api" else "--version",
                ],
                combined=True,
            ).decode()
            req(needle in out)
            native_versions[pathlib.PurePosixPath(cmd).name] = hashlib.sha256(
                out.encode()
            ).hexdigest()
        current = "closure-ffmpeg-config"
        stage(current)
        ffconf = run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--entrypoint",
                "/opt/vocmedia/bin/ffmpeg",
                images["api"]["tag"],
                "-buildconf",
            ],
            combined=True,
        ).decode()
        ffmpeg_config_tokens(ffconf)
        current = "closure-postgres-config"
        stage(current)
        pgconf = run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--entrypoint",
                "/opt/postgresql/bin/pg_config",
                images["db"]["tag"],
                "--configure",
            ]
        ).decode()
        postgres_config_tokens(pgconf)
        native_evidence = {}
        for service, paths0, marker in (
            (
                "api",
                [
                    "/opt/vocmedia/bin/ffmpeg",
                    "/opt/vocmedia/bin/ffprobe",
                    "/opt/vocmedia/share/licenses/ffmpeg/COPYING.GPLv2",
                    "/opt/vocmedia/share/licenses/x264/COPYING",
                    "/opt/vocmedia/share/licenses/BUILD-SOURCE.txt",
                ],
                "1a4d394ae63d190a526cd052eb4415c156b5c5e2df37efab41a7de0b8fde2433",
            ),
            (
                "db",
                [
                    "/opt/postgresql/bin/postgres",
                    "/opt/postgresql/bin/pg_restore",
                    "/usr/share/licenses/postgresql/COPYRIGHT",
                    "/usr/share/doc/postgresql/BUILD-SOURCE.txt",
                ],
                "9d5cd8633043b75740d5d59749c6b7365e6aeb53c47098b1a5e80bb18f87881a",
            ),
        ):
            current = "closure-license-" + service
            stage(current)
            raw = (
                run(
                    [
                        "docker",
                        "run",
                        "--rm",
                        "--network",
                        "none",
                        "--entrypoint",
                        "sha256sum",
                        images[service]["tag"],
                    ]
                    + paths0
                )
                .decode()
                .splitlines()
            )
            req(len(raw) == len(paths0))
            actual = {}
            for line, p0 in zip(raw, paths0):
                digest, name = line.split(maxsplit=1)
                req(HEX.fullmatch(digest) and name == p0)
                actual[p0] = digest
            note = run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    "--entrypoint",
                    "cat",
                    images[service]["tag"],
                    paths0[-1],
                ]
            ).decode()
            req(marker in note)
            native_evidence[service] = actual
        current = "closure-web-assets"
        stage(current)
        webassets = {
            p.relative_to(work / "actual-web").as_posix(): filehash(p)[0]
            for p in (work / "actual-web").rglob("*")
            if p.is_file() and not p.is_symlink()
        }
        req(
            "index.html" in webassets
            and any(x.endswith(".js") for x in webassets)
            and any(x.endswith(".css") for x in webassets)
        )
        closure = {
            "sourceCommit": S,
            "sourceTree": TREE,
            "images": {k: v["id"] for k, v in images.items()},
            "native": native,
            "maven": expected["maven"],
            "npm": npm,
            "nativeVersions": native_versions,
            "nativeSourceBuildEvidence": native_evidence,
            "nativeConfigureSHA256": {
                "ffmpeg": hashlib.sha256(ffconf.encode()).hexdigest(),
                "postgresql": hashlib.sha256(pgconf.encode()).hexdigest(),
            },
            "webActualAssets": webassets,
            "appJarSHA256": filehash(jar)[0],
            "scannerAuxiliary": scanner,
            "mavenBuild": maven_build,
            "nativeOriginsRebound": 43,
            "mavenEmbeddedRebound": 56,
            "npmRuntimeDependencyClosure": 24,
            "sourceBuiltComponentsRebound": ["FFmpeg 9.1", "PostgreSQL 16.16"],
            "version": VERSION,
        }
        current = "official-db"
        stage(current)
        req(shutil.disk_usage(work).free >= 6 * 1024**3)
        cache = work / "trivy"
        cache.mkdir()
        db_receipts = {k: obtain_db(cache, k) for k in DBS}
        req(DIGEST.fullmatch(TRIVY) and TRIVY == graph["targets"][scanner_identity.RUNTIME]["imageID"])
        collection = StaticScanCollection()
        scans = {}
        current = "source-scan"
        stage(current)
        scans["source"] = collection.collect("source", lambda: scan(cache, work, "source", srcdir))
        for n in SERVICES:
            current = n + "-scan"
            stage(current)
            archive = work / (n + ".tar")
            run(["docker", "image", "save", "--output", str(archive), images[n]["tag"]])
            identities.update(archive_identity(archive, [images[n]]))
            scans[n] = collection.collect(n, lambda: scan(cache, work, n, archive, images[n]["tag"]))
            req(scans[n]["imageID"] == images[n]["id"])
            archive.unlink()
        current = "base-images"
        stage(current)
        inputs = audit_inputs(source, cache, work)
        current = "aux-images"
        stage(current)
        auxiliary = audit_aux_images(source, cache, work)
        current = "toolchains"
        stage(current)
        tools = audit_toolchains(source, cache, work, closure, graph, collection)
        current = "static-scan-gate"
        stage(current)
        collection.require_clean({"source", *SERVICES, *(name for names in TOOL_STAGES.values() for name in names)})
        current = "input-review"
        stage(current)
        consumer_map, input_review = review_inputs(source, work, inputs, auxiliary, scans, tools)
        # All independent originals have been collected, but neither an unresolved
        # derived scan nor an untreated original input permits running the business.
        input_dispositions.validate(consumer_map, inputs, auxiliary, dict(scans)|dict(tools), input_review)
        current = "browser-setup"
        stage(current)
        run(["sudo", "apt-get", "update"], output=work / "apt-update.log")
        run(
            ["sudo", "apt-get", "install", "-y", "--no-install-recommends", "ffmpeg"],
            output=work / "ffmpeg-install.log",
        )
        web = source / "web"
        run(
            ["sh", "install-locked.sh", "glibc"],
            cwd=web,
            output=work / "browser-install-locked.log",
        )
        run(
            [
                "node",
                "node_modules/playwright/cli.js",
                "install",
                "--with-deps",
                "--only-shell",
                "chromium",
            ],
            cwd=web,
            output=work / "browser-install.log",
        )
        fixture = work / "synthetic-silent.mp4"
        run(
            [
                "ffmpeg",
                "-nostdin",
                "-v",
                "error",
                "-f",
                "lavfi",
                "-i",
                "color=c=green:s=320x240:r=10:d=28",
                "-f",
                "lavfi",
                "-i",
                "anullsrc=r=48000:cl=stereo:d=28",
                "-c:v",
                "mpeg4",
                "-c:a",
                "aac",
                "-threads",
                "1",
                "-pix_fmt",
                "yuv420p",
                str(fixture),
            ]
        )
        current = "fresh-stack"
        stage(current)
        c(
            PROJECT,
            ["up", "-d", "--no-build", "--pull", "never", "--wait"],
            output=work / "compose-up.log",
        )
        req(http(18174) is not None)
        current = "browser"
        stage(current)
        be = env.copy()
        be.update(
            VOC_E2E_ISOLATED="true",
            VOC_E2E_ADMIN_USERNAME=user,
            VOC_E2E_ADMIN_PASSWORD=admin,
            VOC_E2E_MEDIA_FIXTURE=str(fixture),
        )
        report = work / "browser-result.json"
        run(
            ["node", "node_modules/playwright/cli.js", "test", "--reporter=json"],
            cwd=web,
            env=be,
            output=report,
        )
        raw = report.read_text()
        from verify_results import browser

        result = json.loads(raw)
        browser(result)
        stats = result["stats"]
        req(
            stats["expected"] == 2
            and stats["unexpected"] == stats["skipped"] == stats["flaky"] == 0
        )
        catalog_data = http(18174)
        req(isinstance(catalog_data, list) and catalog_data)
        catalog = hashlib.sha256(js(catalog_data)).hexdigest()
        preview_rows = published_media(PROJECT)
        preview_count = preview_readback(18174, preview_rows)
        current = "backup"
        stage(current)
        c(PROJECT, ["stop", "web", "api"])
        first = fingerprint(PROJECT)
        dump = work / "synthetic-db.dump"
        db(
            PROJECT,
            ["pg_dump", "-Fc", "-h", "/tmp", "-U", "voc_admin", "-d", "vocschool"],
            output=dump,
        )
        media = work / "synthetic-media.tar"
        media_tar(PROJECT, media)
        mf = media_inventory(media)
        rows = list(
            csv.reader(
                io.StringIO(
                    sql(
                        PROJECT,
                        "COPY (SELECT id,full_format,full_sha256,full_bytes,preview_sha256,preview_bytes FROM media_asset ORDER BY id) TO STDOUT WITH CSV",
                    ).decode()
                )
            )
        )
        compare_media_db(mf, rows)
        current = "restore"
        stage(current)
        c(
            RESTORE,
            ["up", "-d", "--no-build", "--pull", "never", "--wait", "db"],
            output=work / "restore-db.log",
        )
        db(
            RESTORE,
            [
                "pg_restore",
                "--exit-on-error",
                "-h",
                "/tmp",
                "-U",
                "voc_admin",
                "-d",
                "vocschool",
            ],
            inputfile=dump,
        )
        req(fingerprint(RESTORE) == first)
        # Compose creates its own new media volume and copies the image-owned directory.
        c(RESTORE, ["create", "--no-build", "api"])
        run(
            [
                "docker",
                "run",
                "--rm",
                "-i",
                "--network",
                "none",
                "--mount",
                f"type=volume,source={RESTORE}_media-data,target=/var/lib/vocschool/media",
                "--entrypoint",
                "tar",
                PROJECT + "-api:latest",
                "-C",
                "/var/lib/vocschool/media",
                "-xf",
                "-",
            ],
            inputfile=media,
        )
        restored = work / "restored-media.tar"
        media_tar(RESTORE, restored)
        req(media_inventory(restored) == mf)
        current = "readback"
        stage(current)
        c(
            RESTORE,
            ["up", "-d", "--no-build", "--pull", "never", "--wait"],
            output=work / "restore-up.log",
        )
        req(
            hashlib.sha256(js(http(18175))).hexdigest() == catalog
            and fingerprint(RESTORE) == first
            and published_media(RESTORE) == preview_rows
            and preview_readback(18175, preview_rows) == preview_count
        )
        current = "cleanup"
        stage(current)
        c(RESTORE, ["down", "-v", "--remove-orphans"])
        c(PROJECT, ["down", "-v", "--remove-orphans"])
        cleanup_ok = True
        current = "input-gate"
        stage(current)
        input_dispositions.validate(consumer_map, inputs, auxiliary, dict(scans)|dict(tools), input_review)
        current = "artifact"
        stage(current)
        req({n: inspect_image(n) for n in SERVICES} == images)
        delivery.mkdir(mode=0o700)
        tar = work / "all-images.tar"
        run(
            ["docker", "image", "save", "--output", str(tar)]
            + [images[n]["tag"] for n in SERVICES]
        )
        req(archive_identity(tar, list(images.values())) == identities)
        final = delivery / "validated-images.tar.gz"
        with tar.open("rb") as src, final.open("xb") as raw, gzip.GzipFile(
            fileobj=raw, mode="wb", compresslevel=6, mtime=0
        ) as dst:
            shutil.copyfileobj(src, dst, 1024 * 1024)
        req(archive_identity(final, list(images.values())) == identities)
        closure["images"] = {
            n: identities[images[n]["tag"]]["configSHA256"] for n in SERVICES
        }
        receipt = {
            "sourceCommit": S,
            "sourceTree": TREE,
            "trackedFiles": tracked_count,
            "controlCommit": S,
            "controlTree": TREE,
            "runId": os.environ["GITHUB_RUN_ID"],
            "images": images,
            "archiveIdentity": identities,
            "baseImages": inputs,
            "auxiliaryImages": auxiliary,
            "inputConsumerMap": consumer_map,
            "inputReview": input_review,
            "buildGraph": graph,
            "scannerAuxiliary": scanner,
            "mavenBuild": maven_build,
            "toolchains": tools,
            "fullScans": scans,
            "trivyDB": db_receipts,
            "browser": {"passed": 2, "failed": 0, "skipped": 0},
            "restore": {
                "tables": 40,
                "migrations": 13,
                "databaseFingerprint": hashlib.sha256(js(first)).hexdigest(),
                "mediaFiles": len(mf),
                "mediaFingerprint": hashlib.sha256(js(mf)).hexdigest(),
                "catalogReadback": True,
                "publicPreviewByteRangeReadback": preview_count,
                "unauthorizedFullMediaRejected": preview_count,
            },
            "sourceClosure": {"nativeOrigins": 43, "maven": 56, "npm": 24},
            "cleanup": True,
            "publishing": False,
            "candidateArchiveSHA256": filehash(final)[0],
        }
        for name, obj in (
            ("candidate-receipt.json", receipt),
            ("actual-closure.json", closure),
        ):
            b = js(obj) + b"\n"
            clean_public(b)
            (delivery / name).write_bytes(b)
        checks = "".join(
            filehash(delivery / n)[0] + "  " + n + "\n"
            for n in (
                "validated-images.tar.gz",
                "candidate-receipt.json",
                "actual-closure.json",
            )
        )
        (delivery / "SHA256SUMS").write_text(checks)
        req(
            {x.name for x in delivery.iterdir()}
            == {
                "validated-images.tar.gz",
                "candidate-receipt.json",
                "actual-closure.json",
                "SHA256SUMS",
            }
        )
        print("CANDIDATE_ALL_GATES_PASS NON_PUBLISHING", flush=True)
    except Exception:
        print("CANDIDATE_BLOCKED", current, flush=True)
        raise Blocked() from None
    finally:
        if not cleanup_ok:
            for project in (RESTORE, PROJECT):
                try:
                    c(project, ["down", "-v", "--remove-orphans"])
                except Exception:
                    print("CLEANUP_FAILED", project, flush=True)


if __name__ == "__main__":
    try:
        req(len(sys.argv) == 2)
        if sys.argv[1] == "preflight":
            preflight()
        elif sys.argv[1] == "candidate":
            candidate()
        else:
            raise Blocked()
    except Exception:
        print("CANDIDATE_FAILED_NO_ARTIFACT", flush=True)
        sys.exit(1)
