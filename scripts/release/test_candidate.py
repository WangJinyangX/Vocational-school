import gzip, hashlib, importlib.util, io, json, os, pathlib, tarfile, tempfile, unittest, subprocess

from unittest.mock import patch, MagicMock
from contextlib import redirect_stdout

P = pathlib.Path(__file__).parent
sp = importlib.util.spec_from_file_location("candidate", P / "candidate.py")
c = importlib.util.module_from_spec(sp)
sp.loader.exec_module(c)


class Contracts(unittest.TestCase):
    def test_stage_enumeration_covers_actual_source_and_rejects_unknown(self):
        # Audit the actual candidate's own call sites, including each concrete
        # dynamically named service stage. An unrecognized dynamic form must
        # itself fail the contract, not silently escape a coverage check.
        import ast
        tree=ast.parse((P/"candidate.py").read_text(encoding="utf-8"))
        candidate,= [n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="candidate"]
        parents={child:parent for parent in ast.walk(candidate) for child in ast.iter_child_nodes(parent)}
        required=set()
        def values(assignment,var):
            parent=parents.get(assignment)
            while parent is not None:
                if isinstance(parent,ast.For):
                    target=parent.target
                    names=([target.id] if isinstance(target,ast.Name) else
                           [n.id for n in target.elts if isinstance(n,ast.Name)] if isinstance(target,ast.Tuple) else [])
                    if var in names:
                        if isinstance(target,ast.Name) and isinstance(parent.iter,ast.Name) and parent.iter.id=="SERVICES":
                            domain=tuple(c.SERVICES)
                        else:
                            self.assertIsInstance(target,ast.Tuple)
                            self.assertEqual(len(names),len(target.elts))
                            self.assertIsInstance(parent.iter,(ast.Tuple,ast.List))
                            i=names.index(var);domain=[]
                            for row in parent.iter.elts:
                                self.assertIsInstance(row,(ast.Tuple,ast.List))
                                self.assertEqual(len(row.elts),len(names))
                                self.assertIsInstance(row.elts[i],ast.Constant)
                                domain.append(row.elts[i].value)
                        self.assertTrue(domain and all(isinstance(v,str) and v for v in domain))
                        self.assertEqual(len(domain),len(set(domain)))
                        return domain
                parent=parents.get(parent)
            self.fail("dynamic candidate stage lacks a concrete enclosing service domain")
        assignments=[n for n in ast.walk(candidate) if isinstance(n,ast.Assign) and
                     any(isinstance(t,ast.Name) and t.id=="current" for t in n.targets)]
        self.assertTrue(assignments)
        for assignment in assignments:
            v=assignment.value
            if isinstance(v,ast.Constant):
                self.assertIsInstance(v.value,str);required.add(v.value)
                continue
            self.assertIsInstance(v,ast.BinOp)
            self.assertIsInstance(v.op,ast.Add)
            if isinstance(v.left,ast.Constant) and isinstance(v.right,ast.Name):
                self.assertIsInstance(v.left.value,str)
                required.update(v.left.value+n for n in values(assignment,v.right.id))
            elif isinstance(v.left,ast.Name) and isinstance(v.right,ast.Constant):
                self.assertIsInstance(v.right.value,str)
                required.update(n+v.right.value for n in values(assignment,v.left.id))
            else:self.fail("unrecognized dynamic candidate stage expression")
        for call in ast.walk(candidate):
            if not (isinstance(call,ast.Call) and isinstance(call.func,ast.Name) and call.func.id=="stage"):continue
            self.assertEqual(len(call.args),1);self.assertFalse(call.keywords)
            arg=call.args[0]
            if isinstance(arg,ast.Constant):
                self.assertIsInstance(arg.value,str);required.add(arg.value)
            else:
                self.assertIsInstance(arg,ast.Name);self.assertEqual(arg.id,"current")
                expr=parents[call];parent=parents[expr]
                preceding=None
                for _,field in ast.iter_fields(parent):
                    if isinstance(field,list) and expr in field:
                        idx=field.index(expr)
                        if idx>0:preceding=field[idx-1]
                        break
                self.assertIn(preceding,assignments,"stage(current) must follow its actual assignment")
        self.assertIn("static-scan-gate",required)
        self.assertEqual(required-c.STAGES,set(),"unregistered candidate stages")
        out=io.StringIO()
        with redirect_stdout(out):
            for name in sorted(required):c.stage(name)
            with self.assertRaises(c.Blocked):c.stage("synthetic-unknown-stage")
        self.assertEqual(out.getvalue().splitlines(),["CANDIDATE_STAGE "+name for name in sorted(required)])

    def test_scope_exact_owner_and_attempt(self):
        env = {
            "GITHUB_ACTIONS": "true",
            "RUNNER_OS": "Linux",
            "RUNNER_ARCH": "X64",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": c.REPO,
            "GITHUB_REPOSITORY_ID": "1510230919",
            "GITHUB_ACTOR": c.OWNER,
            "GITHUB_TRIGGERING_ACTOR": c.OWNER,
            "GITHUB_REF": c.BRANCH,
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
        }
        self.assertTrue(c.scope_allowed(env))
        for key in env:
            bad = env | {key: "not-authorized"}
            self.assertFalse(c.scope_allowed(bad))

    def test_api_copy_inputs_require_exact_private_context_allowlist(self):
        recipe = (c.ROOT / "Dockerfile").read_text(encoding="utf-8")
        ignore = (c.ROOT / ".dockerignore").read_text(encoding="utf-8")
        c.api_context_contract(recipe, ignore)
        for bad in (ignore.replace("!scripts/maven-classrealm.sh\n", ""),
                    ignore.replace("!scripts/maven-classrealm.sh", "!scripts/**"),
                    ignore + "!.local/**\n", ignore + "!.env\n", ignore.replace("*\n", "", 1)):
            with self.subTest(ignore=bad), self.assertRaises(c.Blocked):
                c.api_context_contract(recipe, bad)
        for bad in (recipe.replace("COPY scripts/maven-classrealm.sh /opt/maven-classrealm.sh", "COPY scripts/other.sh /opt/maven-classrealm.sh"),
                    recipe + "\nCOPY .local/private.txt /opt/private.txt\n"):
            with self.assertRaises(c.Blocked):
                c.api_context_contract(bad, ignore)

    def test_maven_material_export_fixed_root_contract(self):
        recipe = (c.ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertNotIn('&& cd "$repo"', recipe)
        self.assertIn('&& find "$repo" -type f', recipe)
        self.assertIn('rel=${f#"$root"/}; test "$rel" != "$f" || exit 1;', recipe)
        self.assertIn('sh "$repo" /opt/vocschool-maven-resolved {} +', recipe)
        for suffix in ("jar", "pom"):
            self.assertIn(f'test -n "$(find /opt/vocschool-maven-resolved -type f -name \'*.{suffix}\' -print)"', recipe)

    @unittest.skipUnless(os.name == "posix", "execute the exact shell export on Linux Verify")
    def test_maven_material_export_same_relative_bytes_and_fail_closed(self):
        recipe = (c.ROOT / "Dockerfile").read_text(encoding="utf-8")
        lines = recipe.splitlines()
        start = next(i for i, line in enumerate(lines) if line.strip().startswith('&& find "$repo" -type f'))
        end = start + 3
        command = "\n".join(lines[start:end]).lstrip().removeprefix("&&").strip()
        # Only substitute the one Docker-local output root with our isolated test path.
        command = command.replace("/opt/vocschool-maven-resolved", '"$dest"')
        with tempfile.TemporaryDirectory() as root:
            root = pathlib.Path(root)
            repo, dest = root / "actual cache", root / "export target"
            repo.mkdir()
            dest.mkdir()
            expected = {"a/b/1/a-1.jar": b"synthetic jar", "a/b/1/a-1.pom": b"synthetic pom",
                        "another/space name/2/c-2-tests.jar": b"classifier bytes"}
            for name, data in expected.items():
                p = repo / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
            (repo / "ignored.sha1").write_bytes(b"not a material")
            (repo / "linked.jar").symlink_to(repo / "a/b/1/a-1.jar")
            env = os.environ | {"repo": str(repo), "dest": str(dest)}
            result = subprocess.run(["sh", "-ec", command], env=env, cwd=root, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            actual = {p.relative_to(dest).as_posix(): p.read_bytes() for p in dest.rglob("*") if p.is_file()}
            self.assertEqual(actual, expected)
            # Empty resolver and a destination path blocked by an ordinary file
            # cannot satisfy the real export gate; no production cache is used.
            empty, unused = root / "empty", root / "unused"
            empty.mkdir()
            unused.mkdir()
            self.assertNotEqual(subprocess.run(["sh", "-ec", command], env=env | {"repo": str(empty), "dest": str(unused)}, cwd=root, capture_output=True).returncode, 0)
            blocked = root / "blocked"
            blocked.mkdir()
            (blocked / "a").write_bytes(b"ordinary file")
            self.assertNotEqual(subprocess.run(["sh", "-ec", command], env=env | {"dest": str(blocked)}, cwd=root, capture_output=True).returncode, 0)

    def test_scanner_runtime_healthcheck_is_only_configured_executable_probe(self):
        expected = {"Test": ["CMD", "/usr/local/bin/trivy", "--version"], "Interval": 30_000_000_000,
                    "Timeout": 10_000_000_000, "Retries": 2}
        c.scanner_runtime_executable_probe(expected)
        for bad in (None, {}, expected | {"Test": ["NONE"]}, expected | {"Test": ["CMD", "true"]},
                    expected | {"Timeout": 1}, expected | {"Retries": 0}):
            with self.subTest(config=bad), self.assertRaises(c.Blocked):
                c.scanner_runtime_executable_probe(bad)
        recipe = (c.ROOT / "deploy/docker/trivy/Dockerfile").read_text(encoding="utf-8")
        self.assertIn('HEALTHCHECK --interval=30s --timeout=10s --retries=2 CMD ["/usr/local/bin/trivy", "--version"]', recipe)

    def test_scan_strict_all_levels(self):
        os_record = {"Target": "Alpine", "Class": "os-pkgs"}
        jar = {"Target": "Java", "Class": "lang-pkgs", "Type": "jar"}
        good = {"Results": [os_record, jar]}
        self.assertEqual(c.scan_count(good, 0, "api")["resultRecords"], 2)
        self.assertRaises(c.Blocked, c.scan_count, {"Results": [os_record]}, 0, "api")
        self.assertRaises(c.Blocked, c.scan_count, good, 0, "source")
        src = [{"Target": t, "Class": "lang-pkgs"} for t in ["pom.xml","web/package-lock.json"]]
        c.scan_count({"Results": src}, 0, "source")
        for key in ["Vulnerabilities","Secrets","Misconfigurations"]:
            flagged = os_record | {key: [{"Status": "FAIL"}]}
            self.assertRaises(c.Blocked, c.scan_count, {"Results": [flagged]}, 0, "db")
        for report, code in (
            ({}, 0),
            ({"Results": []}, 0),
            ({"Results": [{}]}, 0), (good, 1),
            ({"Results": [{"Vulnerabilities": [{}]}]}, 0),
            ({"Results": [{"Secrets": [{}]}]}, 0),
            ({"Results": [{"Misconfigurations": [{"Status": "FAIL"}]}]}, 0),
        ):
            with self.assertRaises(c.Blocked):
                c.scan_count(report, code, "api")

    def test_stage_outputs_must_match_delivered_contents(self):
        sha = "b" * 64
        scanner=dict(identity=c.scanner_identity.ORIGINAL,goVersion="go1.27.5",binarySHA256=sha,
                     selectedModules=400,compiledModules=380,compiledPackages=1200,testPackages=20,testModules=3,advisoryCoordinateCount=402,advisoryCoordinatesSHA256=sha,compiledCoordinatesSHA256=sha,moduleAdvisories=dict(endpoint="https://api.osv.dev/v1/querybatch",coordinates=402,coordinateSHA256=sha,knownFindings=0,rawSHA256=sha,responsePages=5,checkedAt="2026-01-01T00:00:00+00:00"),
                     files={n:sha for n in c.scanner_identity.PROVENANCE})
        scanner["fixedModuleInputs"]={n:{"version":v,"sum":h} for n,(v,h) in sorted(c.scanner_identity.PATCHED.items())}
        scanner["moduleRolesSHA256"]=sha
        scanner["removedUnusedIndirect"]=c.scanner_identity.REMOVED_UNUSED_INDIRECT
        scanner["moduleAdvisories"].update(outOfExecutionScopeFindings=[],outOfAffectedVersionRangeFindings=[],officialVersionRangeProof=None,unresolvedFindings=0,unresolvedFindingCoordinates=[],scopeRoleSHA256=sha)
        scanner["files"]["original-go.mod"]=c.scanner_identity.ORIGINAL_MOD_SHA
        scanner["files"]["LICENSE"]=c.scanner_identity.LICENSE_SHA
        expected = c.build_outputs({
            "scannerAuxiliary": scanner,"mavenBuild":{"pomSHA256":sha,"classRealm":{"sha256":sha}},
            "appJarSHA256": sha,
            "webActualAssets": {"index.html": sha, "50x.html": "c" * 64},
            "nativeSourceBuildEvidence": {
                "api": {"/opt/vocmedia/bin/ffmpeg": sha},
                "db": {"/opt/postgresql/bin/postgres": sha},
            },
        })
        for name, path in (
            ("java-tools", "/work/target/vocschool.jar"),
            ("web-tools", "/work/dist/index.html"),
            ("media-tools", "/opt/vocmedia/bin/ffmpeg"),
            ("postgres-tools", "/opt/postgresql/bin/postgres"),
        ):
            self.assertEqual(expected[name][path],sha)
            actual=[digest+"  "+name for name,digest in expected[name].items()]
            c.verify_outputs(expected[name],actual)
            for lines in ([], ["a" * 64 + "  " + path], [sha + "  wrong"], actual[:-1]):
                self.assertRaises(c.Blocked, c.verify_outputs, expected[name], lines)
        self.assertRaises(c.Blocked, c.verify_outputs, {}, [])

    def test_rejected_target_still_collects_remaining_reports_and_blocks_delivery(self):
        names = ["java-tools", "media-tools", "postgres-tools", "web-tools", c.scanner_identity.BUILD, c.scanner_identity.RUNTIME]
        outputs = {name: {"/compiled": "a" * 64} for name in names}
        graph={"targets": {name: {"imageID": name+"-config"} for name in names}}
        inspected, executed = [], []
        def docker(args, **kwargs):
            if args[1:3] == ["image", "save"]:
                pathlib.Path(args[4]).touch()
            if args[1] == "run":
                executed.append(args[-2])
                return ("a" * 64 + "  /compiled").encode()
        def check(cache, work, name, archive, tag, tool_evidence=None):
            self.assertTrue(archive.is_file())
            inspected.append(name)
            summary = {"imageID": name+"-config", "vulnerabilities": 0, "secrets": 0, "failedMisconfigurations": 0}
            if name == "java-tools":
                raise c.KnownStaticFindings(summary | {"vulnerabilities": 1})
            if name == c.scanner_identity.BUILD:
                raise c.KnownStaticFindings(summary | {"secrets": 1, "goToolVendorAdvisories": {"knownFindings":1,"unresolvedFindings":1}})
            return summary
        with tempfile.TemporaryDirectory() as folder, patch.object(c, "run", docker), \
                patch.object(c, "scan", check), patch.object(c, "build_outputs", return_value=outputs), patch.object(c,"capture_go_tool_materials",return_value=({},{})):
            collection = c.StaticScanCollection()
            work = pathlib.Path(folder)
            result = c.audit_toolchains(c.ROOT, None, work, {}, graph, collection)
            self.assertCountEqual(inspected, names)
            self.assertEqual(len(executed),len(names)-2)
            self.assertNotIn("outputs",result[c.scanner_identity.BUILD])
            self.assertIn("outputs",result[c.scanner_identity.RUNTIME])
            self.assertNotIn("outputs",result["java-tools"])
            self.assertRaises(c.Blocked, collection.require_clean, names)
            self.assertEqual(list(work.iterdir()), [])
        # Unlike an identified ordinary finding, an executor/identity/unknown
        # Blocked must not be swallowed to continue collecting other reports.
        inspected.clear()
        def unknown(*args):
            inspected.append(args[2])
            raise c.Blocked("incomplete actual evidence")
        with tempfile.TemporaryDirectory() as folder, patch.object(c,"run",docker), \
                patch.object(c,"scan",unknown), patch.object(c,"build_outputs",return_value=outputs):
            self.assertRaises(c.Blocked,c.audit_toolchains,c.ROOT,None,pathlib.Path(folder),{},graph,c.StaticScanCollection())
            self.assertEqual(inspected,["java-tools"])

    def test_tool_material_collection_reads_only_exact_public_hash_and_vendor_inputs(self):
        from test_scanner_identity import test_fixture
        from test_scanner_tool_materials import material_fixture, vendor_response
        import base64
        tm=c.tool_materials;raw=test_fixture();image="sha256:"+"a"*64
        graph={"sourceCommit":"a"*40,"definitionSHA256":"a"*64,"metadataSHA256":"b"*64,"targets":{k:{"imageID":image} for k in tm.ABSENT|{c.scanner_identity.BUILD}}}
        tree_payload={}
        for name in tm.TREE_COMMITMENTS:
            prefix="/opt/go/"+name+"/"
            files={p.removeprefix(prefix):sha for p,sha in tm.OFFICIAL_BINARY_PATHS.items() if p.startswith(prefix)}
            if not files:files={"modules.txt":"a"*64,"fixture.go":"b"*64}
            tree_payload[name]=("\0".join(x for row in [(".","dir","755","0","")]+[(p,"file","644","42",sha) for p,sha in files.items()] for x in row)+"\0").encode()
        trees={k:tm.canonical_tree(v)[0] for k,v in tree_payload.items()}
        with patch.dict(tm.TREE_COMMITMENTS,trees,clear=True):
            material,pins,rows=material_fixture(graph,raw)
        calls=[]
        by_path={tm.FIXTURE:material["fixture"],tm.TEST:material["testSource"]}
        manifests={v[0]:base64.b64decode(material["vendorManifests"][k]) for k,v in pins.items()}
        def fake_run(args,**kw):
            self.assertIn("--read-only",args);self.assertEqual(args[args.index("--network")+1],"none");self.assertIn("--pull",args)
            program=args[args.index("--entrypoint")+1];tail=args[args.index("--entrypoint")+3:];calls.append((program,tail))
            if program=="/bin/sh":
                if tail[1]==c.GO_TREE_SCRIPT:return tree_payload[tail[-1].removeprefix("/opt/go/")]
                path=tail[-1];info=by_path[path];return (str(info["bytes"])+"\n"+info["sha256"]+"  "+path+"\n").encode()
            if program=="cat":
                self.assertIn(tail[0],manifests);return manifests[tail[0]]
            if program=="/opt/go/bin/go" and tail==["version"]:return b"go version go1.27.5 linux/amd64\n"
            if program=="/opt/go/bin/go" and tail[0]=="list":return "\n".join(k+"|"+",".join(v) for k,v in sorted(material["toolGraphs"].items())).encode()
            raise AssertionError("Unexpected command")
        def fake_osv(actual,ecosystem,path):
            self.assertEqual(actual,rows);self.assertEqual(ecosystem,"Go");path.write_bytes(vendor_response(rows,True))
        with tempfile.TemporaryDirectory() as folder,patch.dict(tm.VENDORS,pins,clear=True),patch.dict(tm.TREE_COMMITMENTS,trees,clear=True),patch.object(c,"runtime_absence",return_value=material["absentIn"]["api"]),patch.object(c,"run",fake_run),patch.object(c.scanner_module_audit,"collect_coordinates",fake_osv):
            work=pathlib.Path(folder)
            for name,b in raw.items():(work/("scanner-provenance-"+name)).write_bytes(b)
            # The older toy one-alert source graph is deliberately NOT the
            # reviewed nineteen-record Go tool identity. Material and original
            # advisory evidence must still be preserved, and the final gate must
            # reject it rather than manufacture a new accepted risk.
            for n in c.tool_scope.FORMAL:
                (work/(n+"-scan.json")).write_text("{}")
                (work/(n+"-scan-receipt.json")).write_text("{}")
            (work/"scanner-identity.json").write_text("{}")
            with self.assertRaises((ValueError,KeyError)):
                c.capture_go_tool_materials(graph,work)
            vendor=tm.vendor_advisory(rows,(work/"scanner-tool-vendor-advisories.json").read_bytes())
            self.assertEqual(vendor["knownFindings"],vendor["unresolvedFindings"]);self.assertEqual(vendor["knownFindings"],1)
            self.assertEqual((work/"scanner-tool-materials.json").read_bytes(),tm.encode(material))
            self.assertFalse(any(cmd=="cat" and tm.FIXTURE in args for cmd,args in calls))

    def test_tool_subgate_never_emits_exception_text_or_unknown_label(self):
        out=io.StringIO()
        with redirect_stdout(out):
            with self.assertRaises(ValueError):
                with c.tool_check("core-fixture"):raise ValueError("SYNTHETIC PRIVATE TEXT")
            with self.assertRaises(c.Blocked):
                with c.tool_check("unexpected-private-label"):pass
        self.assertEqual(out.getvalue().splitlines(),["CANDIDATE_TOOL_CHECK core-fixture begin","CANDIDATE_TOOL_CHECK core-fixture blocked validation"])
        self.assertNotIn("SYNTHETIC PRIVATE TEXT",out.getvalue())

    def test_source_review_physical_error_never_prints_arbitrary_exception(self):
        import check_scanner_build as review
        with patch.object(review.c,"scanner_tool_shell_contract",side_effect=ValueError("SYNTHETIC PRIVATE MESSAGE")),patch.object(review.c,"capture_go_tool_core") as next_step:
            with self.assertRaises(SystemExit) as caught:review.physical_review({},None)
            self.assertEqual(str(caught.exception),"SCANNER_PHYSICAL_REVIEW_BLOCKED")
            self.assertIsNone(caught.exception.__cause__)
            self.assertTrue(caught.exception.__suppress_context__)
            next_step.assert_not_called()

    def test_real_shell_contract_requires_setup_positive_bytes_and_actual_link_rejection(self):
        tm=c.tool_materials;image="sha256:"+"a"*64
        graph={"targets":{c.scanner_identity.BUILD:{"imageID":image}}}
        rows=[(".","dir","755","0",""),("sub","dir","755","0",""),("modules.txt","file","644","19",tm.digest(b"synthetic manifest\n")),("sub/sample.go","file","644","18",tm.digest(b"package synthetic\n"))]
        raw=("\0".join(v for row in rows for v in row)+"\0").encode()
        def invoke(mode):
            history=[]
            def mock(args,**kwargs):
                history.append(args[-1]);self.assertIn("--read-only",args);self.assertIn("--rm",args)
                self.assertEqual(args[args.index("--network")+1],"none")
                self.assertEqual(args[args.index("--entrypoint")+2],image)
                self.assertEqual(args[-2],c.GO_TREE_SCRIPT)
                if args[-1]=="positive":return subprocess.CompletedProcess(args,0,raw if mode!="wrong_positive" else b"",b"")
                if mode=="daemon_failure":return subprocess.CompletedProcess(args,125,b"",b"")
                if mode=="setup_failure":return subprocess.CompletedProcess(args,1,b"",b"")
                if mode=="link_accepted":return subprocess.CompletedProcess(args,0,raw,b"SYNTHETIC_LINK_READY\n")
                return subprocess.CompletedProcess(args,1,b"",b"SYNTHETIC_LINK_READY\n")
            with patch.object(c.subprocess,"run",mock):
                if mode=="good":c.scanner_tool_shell_contract(graph);self.assertEqual(history,["positive","hardlink","symlink"])
                else:
                    with self.assertRaises((c.Blocked,ValueError)):c.scanner_tool_shell_contract(graph)
        for mode in ("good","wrong_positive","daemon_failure","setup_failure","link_accepted"):invoke(mode)

    def test_runtime_absence_export_never_starts_and_checks_exact_scope(self):
        image="sha256:"+"a"*64;cid="b"*64
        def exercise(volumes,identity,rc,archive_state="full"):
            history=[]
            def fake_run(args,**kwargs):
                history.append(args)
                if args[:3]==["docker","image","inspect"]:return json.dumps(volumes).encode()
                if args[:2]==["docker","create"]:return cid.encode()
                if args[:2]==["docker","inspect"]:return identity.encode()
                if args[:2]==["docker","rm"]:return cid.encode()
                raise AssertionError("unexpected container command")
            data=io.BytesIO()
            with tarfile.open(fileobj=data,mode="w") as t:
                member=tarfile.TarInfo("opt");member.type=tarfile.DIRTYPE;t.addfile(member)
            if archive_state=="truncated":data=io.BytesIO(data.getvalue()[:1024])
            if archive_state=="extra":data=io.BytesIO(data.getvalue()+b"not a zero trailer".ljust(512,b" "))
            data.seek(0)
            process=MagicMock();process.__enter__.return_value=process;process.stdout=data;process.wait.return_value=rc
            with patch.object(c,"run",fake_run),patch.object(c.subprocess,"Popen",return_value=process) as launch:
                if volumes or identity!=image+"|created|[]" or rc or archive_state!="full":
                    with self.assertRaises(c.Blocked):c.runtime_absence(image)
                else:
                    proof=c.runtime_absence(image);self.assertTrue(proof["absent"]);self.assertEqual(proof["imageID"],image)
                self.assertFalse(any("start" in x or "run" in x for x in history))
                if volumes:
                    self.assertEqual(len(history),1);launch.assert_not_called()
                else:
                    self.assertEqual(history[-1],["docker","rm","-v",cid])
                    if identity!=image+"|created|[]":launch.assert_not_called()
                    else:self.assertEqual(launch.call_args.args[0],["docker","export",cid])
        exercise(None,image+"|created|[]",0)
        exercise({"/opt":{}},image+"|created|[]",0)
        exercise(None,image+"|created|[{}]",0)
        exercise(None,"sha256:"+"c"*64+"|created|[]",0)
        exercise(None,image+"|running|[]",0)
        exercise(None,image+"|created|[]",1)
        exercise(None,image+"|created|[]",0,"truncated")
        exercise(None,image+"|created|[]",0,"extra")

    def test_public_go_fixture_raw_one_is_preserved_and_other_secret_fails_closed(self):
        from test_scanner_identity import test_fixture, scanner_report_fixture
        from test_scanner_tool_materials import material_fixture
        tm=c.tool_materials;raw=test_fixture();image="sha256:"+"a"*64
        graph={"sourceCommit":"a"*40,"definitionSHA256":"a"*64,"metadataSHA256":"b"*64,"targets":{k:{"imageID":image} for k in tm.ABSENT|{c.scanner_identity.BUILD}}}
        material,_,_=material_fixture(graph,raw)
        report=scanner_report_fixture(raw,c.scanner_identity.BUILD)
        report.update(Metadata={"ImageID":image},SchemaVersion=2,Trivy={"Version":"0.77.0"},ArtifactType="container_image")
        report["Results"].append({"Target":tm.FIXTURE,"Class":"secret","Secrets":[{"RuleID":"private-key","Category":"AsymmetricPrivateKey","Severity":"HIGH"}]})
        summary=c.scan_count(report,1,c.scanner_identity.BUILD,material)
        self.assertEqual(summary["secrets"],1)
        self.assertEqual(summary["publicTestFixtureDisposition"]["unresolvedSecrets"],0)
        for proof in (None,dict(material,fixture={**material["fixture"],"sha256":"f"*64})):
            with self.assertRaises(c.Blocked) as failed:c.scan_count(report,1,c.scanner_identity.BUILD,proof)
            self.assertNotIsInstance(failed.exception,c.KnownStaticFindings)
        report["Results"][-1]["Secrets"].append({"RuleID":"unrelated"})
        with self.assertRaises(c.Blocked) as failed:c.scan_count(report,1,c.scanner_identity.BUILD,material)
        self.assertNotIsInstance(failed.exception,c.KnownStaticFindings)

    def test_only_identified_static_report_is_deferrable_and_complete_clean_set_required(self):
        good={"vulnerabilities":0,"secrets":0,"failedMisconfigurations":0}
        c.static_scan_log_completed(b"2026-01-01T00:00Z INFO ordinary findings")
        for unknown in (b"2026-01-01T00:00Z FATAL scan transport interrupted", b"ERROR invalid input"):
            with self.assertRaises(c.Blocked) as failed:
                c.static_scan_log_completed(unknown)
            self.assertNotIsInstance(failed.exception,c.KnownStaticFindings)
        recipe=(c.ROOT/"scripts/release/candidate.py").read_text(encoding="utf-8")
        self.assertLess(recipe.index("collection.require_clean({"),recipe.index('current = "browser-setup"'))
        self.assertLess(recipe.index("input_dispositions.validate(consumer_map,"),recipe.index('current = "browser-setup"'))
        collection=c.StaticScanCollection()
        collection.collect("source",lambda:good)
        self.assertRaises(c.Blocked,collection.require_clean,{"source","api"})
        collection.collect("api",lambda:good)
        collection.require_clean({"source","api"})
        self.assertRaises(c.Blocked,collection.collect,"api",lambda:good)
        source=[{"Target": t,"Class":"lang-pkgs"} for t in ("pom.xml","web/package-lock.json")]
        report={"SchemaVersion":2,"Trivy":{"Version":"0.77.0"},"ArtifactType":"filesystem",
                "Results":source+[{"Target":"Dockerfile","Class":"config","Misconfigurations":[{"ID":"DS-SYNTHETIC","Severity":"LOW","Status":"FAIL"}]}]}
        with self.assertRaises(c.KnownStaticFindings):c.scan_count(report,1,"source")
        for bad,status in ((report,0),(report,2),(report|{"ArtifactType":"container_image"},1),
                           (report|{"Results":source[:1]+report["Results"][-1:]},1),
                           (report|{"Results":source+[{"Target":"Dockerfile","Class":"config","Secrets":[{"RuleID":"synthetic"}]}]},1),
                           (report|{"Results":source+[{"Target":"Dockerfile","Class":"config","Misconfigurations":[{"Status":"FAIL"}]}]},1)):
            with self.assertRaises(c.Blocked) as error:c.scan_count(bad,status,"source")
            self.assertNotIsInstance(error.exception,c.KnownStaticFindings)
        collection=c.StaticScanCollection()
        collection.collect("source",lambda:c.scan_count(report,1,"source"))
        collection.collect("api",lambda:good)
        self.assertRaises(c.Blocked,collection.require_clean,{"source","api"})

    def test_graph_links_all_exported_stages_to_exact_final_consumers(self):
        config = {"services": {svc: {"build": {"context": str(c.ROOT / context),
                   "dockerfile": "Dockerfile", "args": {"SOURCE_REVISION": "a"*40}}}
                   for svc, (context, _) in c.graph_layout().items()}}
        graph = c.graph_definition(config, c.ROOT, "a"*40, "synthetic-review")
        self.assertEqual(len(graph["target"]), 9)
        self.assertEqual(graph["target"][c.scanner_identity.RUNTIME]["contexts"], {c.scanner_identity.BUILD: "target:"+c.scanner_identity.BUILD})
        self.assertEqual(graph["target"][c.scanner_identity.RUNTIME]["target"], c.scanner_identity.RUNTIME)
        origins=c.input_dispositions.consumers(c.ROOT,c.full_graph_layout())
        self.assertTrue(any({c.scanner_identity.BUILD,c.scanner_identity.RUNTIME} <= set(names) for names in origins.values()))
        self.assertEqual(c.auxiliary_images(c.ROOT),[c.VERIFY_POSTGRES])
        self.assertEqual(graph["target"]["api"]["contexts"], {"java-tools": "target:java-tools", "media-tools": "target:media-tools"})
        for svc, (_, stages) in c.graph_layout().items():
            for stage in stages:
                self.assertEqual(graph["target"][stage]["target"], stage)
                self.assertEqual(graph["target"][stage]["context"], graph["target"][svc]["context"])
                self.assertEqual(graph["target"][stage]["args"], graph["target"][svc]["args"])
                self.assertEqual(graph["target"][stage]["platforms"], ["linux/amd64"])
        config["services"]["api"]["build"]["args"]["UNEXPECTED"] = "change"
        self.assertRaises(c.Blocked, c.graph_definition, config, c.ROOT, "a"*40, "synthetic-review")

    def test_actual_scanner_requires_real_go_binary_inventory(self):
        data={"Results":[{"Target":"Alpine","Class":"os-pkgs"}]}
        with self.assertRaises(c.Blocked): c.scan_count(data,0,c.scanner_identity.RUNTIME)
        data["Results"].append({"Target":"usr/local/bin/trivy","Class":"lang-pkgs","Type":"gobinary","Packages":[{"Name":"stdlib","Version":"v1.27.5"}]})
        with self.assertRaises(c.Blocked):c.scan_count(data,0,c.scanner_identity.RUNTIME)
        from test_scanner_identity import test_fixture,scanner_report_fixture
        data=scanner_report_fixture(test_fixture(),c.scanner_identity.RUNTIME)
        self.assertEqual(c.scan_count(data,0,c.scanner_identity.RUNTIME)["vulnerabilities"],0)
        data["Results"][1]["Vulnerabilities"]=[{"VulnerabilityID":"SYNTHETIC"}]
        with self.assertRaises(c.Blocked): c.scan_count(data,1,c.scanner_identity.RUNTIME)

    def test_failed_report_omits_match_and_path(self):
        report = {"Results": [{
            "Target": "/usr/lib/jvm/synthetic-file",
            "Secrets": [{"RuleID": "synthetic-rule", "Match": "private fixture"}],
        }]}
        evidence, = c.report_summary(report)
        self.assertEqual(evidence, {
            "component": "usr/lib/jvm/", "rule": "synthetic-rule",
            "pathSHA256": hashlib.sha256(b"usr/lib/jvm/synthetic-file").hexdigest(),
        })

    def test_base_inventory_keeps_findings_distinct_from_runtime(self):
        ref = "example:3@sha256:" + "b" * 64
        images, stages = c.recipe_images([f"FROM {ref} AS tools", "FROM tools AS build", f"FROM {ref}"])
        self.assertEqual(images, {ref})
        self.assertEqual(stages, {"tools", "build"})
        for bad in (["FROM typo"], ["FROM example:latest"], ["FROM future", f"FROM {ref} AS future"]):
            self.assertRaises(c.Blocked, c.recipe_images, bad)
        self.assertTrue(c.base_images(c.ROOT))
        item = dict(VulnerabilityID="example", PkgName="busybox", InstalledVersion="1", Severity="LOW")
        data = {"Results": [{"Class": "os-pkgs", "Target": "Alpine", "Vulnerabilities": [item]}]}
        self.assertEqual(c.scan_count(data, 1, "base-0")["findings"], [item])
        for code, name in [(0, "base-0"), (1, "db"), (0, "web")]:
            self.assertRaises(c.Blocked, c.scan_count, data, code, name)

    def test_image_archive_config_order_and_actual_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "candidate.tar.gz"
            raw = os.urandom(2 * 1024 * 1024)
            comp = gzip.compress(raw, mtime=0)
            small = b"small-layer"
            layers = [
                "sha256:" + hashlib.sha256(raw).hexdigest(),
                "sha256:" + hashlib.sha256(small).hexdigest(),
            ]
            config = c.js(
                {
                    "rootfs": {"diff_ids": layers},
                    "architecture": "amd64",
                    "os": "linux",
                    "config": {
                        "User": "10001:10001",
                        "Labels": {
                            "org.opencontainers.image.revision": c.S,
                            "org.opencontainers.image.version": c.VERSION,
                        },
                    },
                }
            )
            tag = "candidate-api:latest"
            info = {
                "tag": tag,
                "id": "sha256:" + hashlib.sha256(config).hexdigest(),
                "layers": layers,
                "user": "10001:10001",
                "revision": c.S,
                "version": c.VERSION,
            }

            def write(data=comp, order=None):
                with tarfile.open(p, "w:gz") as tf:
                    entries = {
                        "manifest.json": c.js(
                            [
                                {
                                    "Config": "config.json",
                                    "RepoTags": [tag],
                                    "Layers": order or ["layer0", "layer1"],
                                }
                            ]
                        ),
                        "config.json": config,
                        "layer0": data,
                        "layer1": small,
                    }
                    for name, b in entries.items():
                        i = tarfile.TarInfo(name)
                        i.size = len(b)
                        tf.addfile(i, io.BytesIO(b))

            write()
            c.archive_identity(p, [info])
            write(order=["layer1", "layer0"])
            self.assertRaises(c.Blocked, c.archive_identity, p, [info])
            write(data=gzip.compress(b"other", mtime=0))
            self.assertRaises(c.Blocked, c.archive_identity, p, [info])
            write()
            self.assertRaises(
                c.Blocked, c.archive_identity, p, [info | {"id": "sha256:" + "0" * 64}]
            )

    def test_oci_exact_manifest_config_and_stored_layers(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "oci.tar"
            raw = b"public-synthetic-layer"
            compressed = gzip.compress(raw, mtime=0)
            diff = "sha256:" + hashlib.sha256(raw).hexdigest()
            tag = "candidate-db:latest"
            config = c.js(
                {
                    "architecture": "amd64",
                    "os": "linux",
                    "rootfs": {"diff_ids": [diff]},
                    "config": {
                        "User": "70:70",
                        "Labels": {
                            "org.opencontainers.image.revision": c.S,
                            "org.opencontainers.image.version": c.VERSION,
                        },
                    },
                }
            )
            config_sha = "sha256:" + hashlib.sha256(config).hexdigest()
            layer_sha = "sha256:" + hashlib.sha256(compressed).hexdigest()
            m = c.js(
                {
                    "schemaVersion": 2,
                    "config": {"digest": config_sha, "size": len(config)},
                    "layers": [{"digest": layer_sha, "size": len(compressed)}],
                }
            )
            manifest_sha = "sha256:" + hashlib.sha256(m).hexdigest()

            def blob(d):
                return "blobs/sha256/" + d.split(":")[1]

            def write(variant=None):
                idx = {
                    "schemaVersion": 2,
                    "manifests": [
                        {
                            "mediaType": "application/vnd.oci.image.manifest.v1+json",
                            "digest": manifest_sha,
                            "size": len(m),
                            "annotations": {"io.containerd.image.name": tag},
                        }
                    ],
                }
                if variant == "wrong-tag":
                    idx["manifests"][0]["annotations"][
                        "io.containerd.image.name"
                    ] = "another:latest"
                if variant == "wrong-size":
                    idx["manifests"][0]["size"] += 1
                entries = {
                    "manifest.json": c.js(
                        [
                            {
                                "Config": blob(config_sha),
                                "RepoTags": [tag],
                                "Layers": [blob(layer_sha)],
                            }
                        ]
                    ),
                    "index.json": c.js(idx),
                    "oci-layout": c.js({"imageLayoutVersion": "1.0.0"}),
                    blob(config_sha): config,
                    blob(layer_sha): compressed,
                    blob(manifest_sha): m if variant != "bad-manifest" else m + b" ",
                }
                with tarfile.open(p, "w") as tf:
                    for name, b in entries.items():
                        i = tarfile.TarInfo(name)
                        i.size = len(b)
                        tf.addfile(i, io.BytesIO(b))

            info = {
                "tag": tag,
                "id": manifest_sha,
                "layers": [diff],
                "user": "70:70",
                "revision": c.S,
                "version": c.VERSION,
            }
            write()
            i = c.archive_identity(p, [info])[tag]
            self.assertEqual(i["configSHA256"], config_sha)
            self.assertEqual(i["manifestSHA256"], manifest_sha)
            self.assertEqual(i["storedLayerSHA256"], [layer_sha])
            self.assertEqual(
                c.archive_identity(p, [info | {"id": config_sha}])[tag]["engineId"],
                config_sha,
            )
            for bad in ("wrong-tag", "wrong-size", "bad-manifest"):
                write(bad)
                self.assertRaises(c.Blocked, c.archive_identity, p, [info])
            write()
            self.assertRaises(
                c.Blocked, c.archive_identity, p, [info | {"id": "sha256:" + "0" * 64}]
            )

    def test_media_fingerprint_and_exact_db_relationships(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "media.tar"
            ident = "12345678-1234-1234-1234-123456789abc"
            full = b"synthetic full"
            preview = b"preview"
            rows = [
                [
                    ident,
                    "MP4",
                    hashlib.sha256(full).hexdigest(),
                    str(len(full)),
                    hashlib.sha256(preview).hexdigest(),
                    str(len(preview)),
                ]
            ]
            with tarfile.open(p, "w") as tf:
                for name, b in (
                    (ident + "/complete.mp4", full),
                    (ident + "/preview.mp4", preview),
                ):
                    i = tarfile.TarInfo("./" + name)
                    i.size = len(b)
                    i.uid = i.gid = 10001
                    i.mode = 0o644
                    tf.addfile(i, io.BytesIO(b))
            data = c.media_inventory(p)
            c.compare_media_db(data, rows)
            self.assertRaises(c.Blocked, c.compare_media_db, data, [])
            bad = [list(rows[0])]
            bad[0][3] = "1"
            self.assertRaises(c.Blocked, c.compare_media_db, data, bad)
            bad = dict(data)
            bad[ident + "/other"] = {"bytes": 1}
            self.assertRaises(c.Blocked, c.compare_media_db, bad, rows)

    def test_privacy_and_metadata_expiry(self):
        c.clean_public(b'{"sha":"abc"}')
        self.assertRaises(c.Blocked, c.clean_public, b"X:/users/fixture")
        self.assertRaises(c.Blocked, c.clean_public, b"/home/runner/work/private")
        self.assertRaises(
            c.Blocked,
            c.metadata_ok,
            {"UpdatedAt": "2020-01-01T00:00:00Z", "NextUpdate": "2020-01-02T00:00:00Z"},
        )

    def test_precise_official_nginx_no_aports_commit(self):
        raw = b"P:nginx\nV:1.30.9-r1\no:nginx\nL:2-clause BSD-like license\n\n"
        expected = {
            "image": "web",
            "package": "nginx",
            "version": "1.30.9-r1",
            "origin": "nginx",
            "commit": None,
            "license": "2-clause BSD-like license",
        }
        self.assertEqual(c.apk_inventory(raw, "web"), [expected])
        for bad, image in (
            (raw, "api"),
            (raw.replace(b"1.30.9-r1", b"1.30.9-r2"), "web"),
            (raw.replace(b"P:nginx", b"P:other"), "web"),
            (raw.replace(b"o:nginx", b"o:other"), "web"),
            (raw.replace(b"2-clause BSD-like license", b"MIT"), "web"),
        ):
            self.assertRaises(c.Blocked, c.apk_inventory, bad, image)
        regular = b"P:ordinary\nV:1.2-r0\no:ordinary\nc:abcdef\nL:MIT\n\n"
        self.assertEqual(c.apk_inventory(regular, "api")[0]["commit"], "abcdef")
        self.assertRaises(
            c.Blocked, c.apk_inventory, regular.replace(b"c:abcdef\n", b""), "api"
        )

    def test_exact_shell_quoted_native_configuration(self):
        flags = sorted(c.FF_FLAGS)
        quoted = [
            x.replace("libx264,aac", "'libx264,aac'").replace(
                "file,pipe", "'file,pipe'"
            )
            for x in flags
        ]
        # FFmpeg normal quoted configuration output and multiline display.
        banner = "configuration: " + " ".join(quoted) + "\n"
        display = "  configuration:\n" + "\n".join("    " + x for x in quoted)
        self.assertEqual(c.ffmpeg_config_tokens(banner + display), c.FF_FLAGS)
        self.assertEqual(c.ffmpeg_config_tokens(display), c.FF_FLAGS)
        for bad in (
            banner.replace("'libx264,aac'", "'libx264'"),
            banner.replace("--disable-network", "--enable-network"),
            banner.replace("--enable-gpl", ""),
            banner + "\n    --enable-network",
            banner.replace("'file,pipe'", "'file,http'"),
        ):
            self.assertRaises(c.Blocked, c.ffmpeg_config_tokens, bad)
        pconf = " ".join("'" + x + "'" for x in sorted(c.PG_FLAGS))
        self.assertEqual(c.postgres_config_tokens(pconf), c.PG_FLAGS)
        self.assertRaises(
            c.Blocked,
            c.postgres_config_tokens,
            pconf.replace("--with-icu", "--without-icu"),
        )
        self.assertRaises(c.Blocked, c.postgres_config_tokens, pconf + " --without-ssl")

    def test_native_maintenance_pairs_match_each_actual_docker_stage_and_public_closure(self):
        root = P.parents[1]
        for name, version, stages in (("Dockerfile", "1.2.6-r9", 3),
                                       ("deploy/docker/postgres/Dockerfile", "1.2.6-r9", 2),
                                       ("deploy/docker/trivy/Dockerfile", "1.2.6-r9", 2),
                                       ("web/Dockerfile", "1.2.6-r5", 2)):
            source = (root / name).read_text()
            from re import split, MULTILINE
            sections = split(r"^FROM ", source, flags=MULTILINE)[1:]
            self.assertEqual(len(sections), stages)
            for section in sections:
                self.assertEqual(section.count("musl=" + version), 1)
                self.assertEqual(section.count("musl-utils=" + version), 1)
        native = json.loads((P / "dependencies.json").read_text())["native"]
        expected = {"api": ("1.2.6-r9", "f38c79623bcab99467ca6e99bc76a85f6bdd0ba7"),
                    "db": ("1.2.6-r9", "f38c79623bcab99467ca6e99bc76a85f6bdd0ba7"),
                    "web": ("1.2.6-r5", "440576dfec0247bbf8648a7403ee55780f5d821d")}
        for image, lock in expected.items():
            rows = [x for x in native if x["image"] == image and x["origin"] == "musl"]
            self.assertEqual({x["package"] for x in rows}, {"musl", "musl-utils"})
            self.assertEqual({(x["version"], x["commit"]) for x in rows}, {lock})

    def test_native_difference_only_known_public_package_identity_and_no_private_text(self):
        original = {"image": "api", "package": "musl", "version": "1.2.6-r7",
                    "origin": "musl", "commit": "a"*40, "license": "MIT"}
        drift = original | {"version": "1.2.6-r9", "commit": "b"*40}
        result = c.native_delta([drift], [original])
        self.assertEqual(result["knownChanges"], [{"image": "api", "package": "musl", "changed": ["version", "commit"],
                                                  "actualVersion": "1.2.6-r9", "actualCommit": "b"*40}])
        injection = original | {"version": "1.2-private-text-r9", "commit": "private-path", "license": "/home/private/license",
                                "origin": "private-origin"}
        unknown = original | {"package": "private-package"}
        result = c.native_delta([injection, unknown, injection], [original])
        self.assertEqual(result["unknownPackages"], 1); self.assertEqual(result["duplicatePackages"], 1)
        self.assertEqual(result["actualSHA256"], hashlib.sha256(c.js([injection, unknown, injection])).hexdigest())
        self.assertNotIn("private", json.dumps(result)); self.assertNotIn("actualVersion", result["knownChanges"][0])
        self.assertEqual(c.native_delta([], [original])["missingPackages"], 1)

    def test_expected_closure(self):
        j = json.loads((P / "dependencies.json").read_text())
        self.assertEqual(set(j), {"native", "maven", "npm"})
        self.assertEqual(len(j["native"]), 80)
        self.assertEqual(len({(x["origin"], x["commit"]) for x in j["native"]}), 43)
        self.assertEqual(len(j["maven"]), 56)
        self.assertEqual(len(j["npm"]), 24)
        c.clean_public(c.js(j))


if __name__ == "__main__":
    unittest.main()
