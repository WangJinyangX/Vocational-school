"""Ordinary source-review proof: build the exact linked scanner targets, never publish or scan private data."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

import candidate as c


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
            expected=data[name]["containerimage.config.digest"]
            actual=subprocess.check_output(["docker","image","inspect","--format","{{.Id}}",value["tags"][0]],text=True).strip()
            c.req(c.DIGEST.fullmatch(expected) and actual==expected)
            graph["targets"][name]={"imageID":actual}
        result=c.capture_scanner(graph,work)
        print("SCANNER_SOURCE_REVIEW",json.dumps({"source":source,"run":run,"definitionSHA256":hashlib.sha256(raw).hexdigest(),"metadataSHA256":c.filehash(meta)[0],"targets":graph["targets"],"actualTool":result},sort_keys=True),flush=True)
        # The actual final candidate performs the image, tool, full dependency and original-input scans.
        # This source review intentionally does not claim a clean full-stage scan.


if __name__=="__main__":main()
