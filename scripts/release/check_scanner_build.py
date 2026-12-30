"""Ordinary source-review proof: build the exact linked scanner targets, never publish or scan private data."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import shutil
import tempfile

import candidate as c


def physical_review(graph,work):
    # The actual source job already owns these two immutable images. Report only
    # fixed physical review stages/counts, never an arbitrary exception message.
    try:
        c.scanner_tool_shell_contract(graph)
        core=c.capture_go_tool_core(graph,work)
        absence=c.runtime_absence(graph["targets"][c.scanner_identity.RUNTIME]["imageID"],"review-runtime")
        print("SCANNER_PHYSICAL_REVIEW",len(core["toolTreeCommitments"]),len(core["toolBinarySHA256"]),len(core["roles"]),absence["rootfsEntries"],flush=True)
    except Exception:
        raise SystemExit("SCANNER_PHYSICAL_REVIEW_BLOCKED") from None


def main():
    source=subprocess.check_output(["git","rev-parse","HEAD"],cwd=c.ROOT,text=True).strip()
    if source!=os.environ.get("GITHUB_SHA") or os.environ.get("GITHUB_REPOSITORY_ID")!="1510230919" or os.environ.get("GITHUB_EVENT_NAME") not in {"pull_request","push"}:
        raise SystemExit("unexpected independent verification context")
    run=os.environ["GITHUB_RUN_ID"]
    if not re.fullmatch(r"[0-9]+",run): raise SystemExit("invalid run identity")
    targets=c.scanner_graph_targets(source,"vocschool-scanner-review-"+run)
    definition={"group":{"default":{"targets":sorted(targets)}},"target":targets}
    with tempfile.TemporaryDirectory(prefix="vocschool-scanner-review-",dir=os.environ["RUNNER_TEMP"]) as folder:
        work=Path(folder); raw=json.dumps(definition,sort_keys=True,separators=(",", ":")).encode()
        path=work/"bake.json";path.write_bytes(raw);meta=work/"meta.json"
        # The official source/build-module output is public, no private credentials are used here.
        with path.open("rb") as stream:
            subprocess.run(["docker","buildx","bake","--file","-","--load","--progress=plain","--metadata-file",str(meta),"default"],cwd=c.ROOT,stdin=stream,check=True)
        data=json.loads(meta.read_bytes());c.req(set(data)==set(targets))
        graph={"targets":{}}
        for name,value in targets.items():
            tag=value["tags"][0]
            inspected,=json.loads(subprocess.check_output(["docker","image","inspect",tag]))
            binding=c.oci_export.bind_export(tag,data[name],inspected)
            graph["targets"][name]={"imageID":inspected["Id"],"exportBinding":binding}
        # An ordinary PR can preserve the raw official public-module OSV result even on failure.
        # It contains only upstream public coordinate queries and the public API responses: no source scan,
        # build logs, secret matches, user data, credentials or private paths are uploaded here.
        try:
            result=c.capture_scanner(graph,work)
            # Reuse this exact already-built scanner pair. No additional image/pull,
            # raw upload, candidate, business service or paid call is needed.
            physical_review(graph,work)
        finally:
            report=work/"scanner-module-advisories.json"
            if report.is_file():
                destination=Path(os.environ["RUNNER_TEMP"])/"vocschool-public-scanner-advisories"
                destination.mkdir(mode=0o700,exist_ok=False)
                with report.open("rb") as src,(destination/"scanner-module-advisories.json").open("xb") as dst:shutil.copyfileobj(src,dst)
                roles=work/"scanner-module-roles.json"
                if roles.is_file():
                    with roles.open("rb") as src,(destination/"scanner-module-roles.json").open("xb") as dst:shutil.copyfileobj(src,dst)
                # These are public upstream Go release metadata only; any absolute paths are
                # fixed container /mods, /work and /opt paths, not developer/user files.
                # Retain actual compiler/test input originals separately from derived roles.
                provenance=Path(os.environ["RUNNER_TEMP"])/"vocschool-public-scanner-provenance"
                provenance.mkdir(mode=0o700,exist_ok=False)
                names=["scanner-provenance-"+n for n in c.scanner_identity.PROVENANCE]+["scanner-identity.json"]
                for name in names:
                    item=work/name
                    if item.is_file():
                        with item.open("rb") as src,(provenance/name).open("xb") as dst:shutil.copyfileobj(src,dst)
        print("SCANNER_SOURCE_REVIEW",json.dumps({"source":source,"run":run,"definitionSHA256":hashlib.sha256(raw).hexdigest(),"metadataSHA256":c.filehash(meta)[0],"targets":graph["targets"],"actualTool":result},sort_keys=True),flush=True)
        # The actual final candidate performs the image, tool, full dependency and original-input scans.
        # This source review intentionally does not claim a clean full-stage scan.


if __name__=="__main__":main()
