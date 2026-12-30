"""Keep exact candidate scan reports available to the local reviewer, never as public plaintext."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile
import input_dispositions
import scanner_identity
import scanner_module_audit
import scanner_tool_materials
import scanner_tool_vendor_scope
import oci_export
import maven_stage_identity

NAME = re.compile(r"^[a-z][a-z0-9-]{0,60}-scan(?:-receipt)?\.json$")
SHA = re.compile(r"^[a-f0-9]{40}$")
RUN = re.compile(r"^[0-9]{1,24}$")
FILE_LIMIT = 64 * 1024 * 1024
TOTAL_LIMIT = 512 * 1024 * 1024
GRAPH_FILES = {"build-graph.json", "build-definition.json", "build-metadata.json", "build-graph.log", "input-review.json", "scanner-identity.json", "scanner-module-advisories.json", "scanner-module-roles.json", "scanner-tool-materials.json", "scanner-tool-vendor-advisories.json"} | {"scanner-provenance-"+n for n in scanner_identity.PROVENANCE} | set(maven_stage_identity.RAW_FILES) | {"maven-stage-identity.json"}


def allowed_name(name):
    return bool(NAME.fullmatch(name)) or name in GRAPH_FILES


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source_identity(source, run):
    require(SHA.fullmatch(source) and RUN.fullmatch(run), "invalid candidate identity")


def openssl(args, *, input_data=None):
    # Do not repeat cryptographic errors or raw input in public runner logs.
    result = subprocess.run(["openssl", *map(str, args)], input=input_data,
                            stdin=subprocess.DEVNULL if input_data is None else None,
                            capture_output=True, check=False, timeout=90)
    require(result.returncode == 0, "OpenSSL operation failed")
    return result.stdout


def recipient(encoded, destination):
    """Dispatch input is the owner's *public* DER certificate; no private key reaches a runner."""
    require(0 < len(encoded) <= 12000 and encoded.strip() == encoded, "invalid recipient length")
    raw = base64.b64decode(encoded, validate=True)
    require(base64.b64encode(raw).decode("ascii") == encoded and len(raw) <= 9000, "noncanonical certificate")
    require(not destination.exists(), "recipient already prepared")
    with tempfile.TemporaryDirectory(prefix="recipient-", dir=destination.parent) as tmp:
        der = Path(tmp) / "public.der"
        der.write_bytes(raw)
        openssl(["x509", "-inform", "DER", "-in", der, "-outform", "PEM", "-out", destination])
        require(destination.read_bytes().startswith(b"-----BEGIN CERTIFICATE-----"), "not a certificate")
        openssl(["x509", "-in", destination, "-noout", "-checkend", "3600"])
        key = Path(tmp) / "public.pem"
        openssl(["x509", "-in", destination, "-pubkey", "-noout", "-out", key])
        details = openssl(["pkey", "-pubin", "-in", key, "-text", "-noout"])
    bits = re.search(rb"Public-Key: \(([0-9]+) bit\)", details)
    require(bits and int(bits[1]) >= 3072 and b"Modulus:" in details, "recipient must be RSA 3072 or stronger")
    return digest(raw)


def seal(work, certificate, sealed, source, run):
    source_identity(source, run)
    require(work.is_dir() and not work.is_symlink() and certificate.is_file(), "missing private candidate directory or public certificate")
    require(not sealed.exists(), "sealed result already exists")
    names = sorted(p.name for p in work.iterdir() if allowed_name(p.name))
    require(len(names) <= 80, "too many report files")
    entries = []
    total = 0
    with tempfile.TemporaryDirectory(prefix="private-scan-seal-", dir=work) as temporary:
        archive = Path(temporary) / "reports.zip"
        with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as bundle:
            for name in names:
                path = work / name
                require(path.is_file() and not path.is_symlink(), "nonregular scan file")
                size = path.stat().st_size
                total += size
                require(0 < size <= FILE_LIMIT and total <= TOTAL_LIMIT, "report size limit")
                data = path.read_bytes()
                require(len(data) == size, "report changed while sealing")
                entries.append({"name": name, "bytes": len(data), "sha256": digest(data)})
                bundle.writestr(name, data)
            bundle.writestr("manifest.json", json.dumps({"version": 1, "source": source, "run": run,
                            "entries": entries}, sort_keys=True).encode())
        pending = Path(temporary) / "reports.cms"
        openssl(["cms", "-encrypt", "-binary", "-aes-256-gcm", "-in", archive, "-outform", "DER",
                 "-out", pending, "-recip", certificate, "-keyopt", "rsa_padding_mode:oaep"])
        sealed.parent.mkdir(mode=0o700, exist_ok=True)
        # Move only authenticated-encrypted bytes to the upload directory.
        pending.rename(sealed)
    return {"files": len(entries), "sealedSHA256": digest(sealed.read_bytes())}


def verified_members(archive, source, run, receipt):
    source_identity(source, run)
    with zipfile.ZipFile(archive) as bundle:
        files = bundle.infolist()
        require(1 <= len(files) <= 81 and len({entry.filename for entry in files}) == len(files), "invalid report bundle")
        require(sum(entry.file_size for entry in files) <= TOTAL_LIMIT + 65536, "invalid report bundle size")
        require(all(entry.filename == "manifest.json" or allowed_name(entry.filename) for entry in files), "unexpected archive member")
        payloads = {entry.filename: bundle.read(entry) for entry in files}
    manifest = json.loads(payloads.pop("manifest.json"))
    require(manifest.get("version") == 1 and manifest.get("source") == source and manifest.get("run") == run, "wrong source or run")
    entries = manifest.get("entries")
    require(isinstance(entries, list) and len(entries) == len(payloads) and len({r["name"] for r in entries}) == len(entries), "missing or repeated report")
    for entry in entries:
        data = payloads.get(entry["name"])
        require(data is not None and 0 < len(data) <= FILE_LIMIT and len(data) == entry["bytes"] and digest(data) == entry["sha256"], "report member identity mismatch")
    if receipt is not None:
        require(receipt.get("sourceCommit") == source and str(receipt.get("runId")) == run, "candidate receipt mismatch")
        scans = receipt["fullScans"]
        tools = receipt["toolchains"]
        bases = receipt["baseImages"]
        auxiliary = receipt["auxiliaryImages"]
        graph = receipt["buildGraph"]
        scanner = receipt["scannerAuxiliary"]
        require(json.loads(payloads["scanner-identity.json"]) == scanner,"scanner provenance summary differs")
        provenance = {n: payloads["scanner-provenance-"+n] for n in scanner_identity.PROVENANCE}
        actual_scanner=scanner_identity.validate_raw(provenance,scanner["binarySHA256"],scanner["binarySHA256"])
        actual_scanner["moduleAdvisories"]=scanner_module_audit.validate(provenance,payloads["scanner-module-advisories.json"])
        require(scanner_identity.module_roles_bytes(provenance)==payloads["scanner-module-roles.json"],"actual module role and graph inventory differs")
        scanner_identity.validate_summary(actual_scanner)
        require(actual_scanner==scanner,"actual scanner provenance or module advisory coverage differs")
        maven=receipt["mavenBuild"];require(json.loads(payloads["maven-stage-identity.json"])==maven,"Maven stage identity differs")
        actual=maven_stage_identity.summarize(*(payloads[n] for n in maven_stage_identity.RAW_FILES),maven["pomSHA256"],maven["appJarSHA256"],maven["stage"],maven["stageImageID"])
        maven_stage_identity.validate_summary(actual);require(actual==maven and actual["stageImageID"]==graph["targets"]["java-tools"]["imageID"],"actual Maven raw material/advisory proof differs")
        mapping, decision = receipt["inputConsumerMap"], receipt["inputReview"]
        require(json.loads(payloads["input-review.json"]) == {"consumerMap": mapping, "decision": decision}, "input treatment receipt mismatch")
        input_dispositions.validate(mapping, bases, auxiliary, dict(scans)|dict(tools), decision)
        raw = {name.removesuffix("-scan.json"): json.loads(data) for name, data in payloads.items() if name.endswith("-scan.json")}
        for kind in (scanner_identity.BUILD, scanner_identity.RUNTIME):
            require(scanner_identity.validate_binary_inventory(raw[kind],kind,provenance)==tools[kind]["binaryInventory"],"exact scanner inventory differs")
        require(json.loads(payloads["build-graph.json"]) == graph, "build graph receipt mismatch")
        require(digest(payloads["build-definition.json"]) == graph["definitionSHA256"], "build definition mismatch")
        require(digest(payloads["build-metadata.json"]) == graph["metadataSHA256"], "build result metadata mismatch")
        metadata=json.loads(payloads["build-metadata.json"]);require(set(metadata)==set(graph["targets"]),"build output target mismatch")
        for kind,target in graph["targets"].items(): oci_export.validate_export(metadata[kind],target["exportBinding"],target["imageID"])
        require(set(scans) == {"source", "api", "web", "db"} and
                set(tools) == {"java-tools", "media-tools", "postgres-tools", "web-tools", scanner_identity.BUILD, scanner_identity.RUNTIME}
                and bool(bases), "incomplete candidate coverage")
        material=json.loads(payloads["scanner-tool-materials.json"])
        rows=scanner_tool_materials.validate_materials(material,graph,provenance)
        formal={n:(payloads[n+"-scan.json"],payloads[n+"-scan-receipt.json"]) for n in scanner_tool_vendor_scope.FORMAL}
        vendor=scanner_tool_vendor_scope.review(material,graph,provenance,actual_scanner,payloads["scanner-tool-vendor-advisories.json"],formal)
        tool=tools[scanner_identity.BUILD];raw_tool=json.loads(payloads[scanner_identity.BUILD+"-scan.json"])
        scanner_tool_materials.verify_tool_binary_scan(raw_tool)
        disposition=scanner_tool_materials.fixture_disposition(raw_tool,material)
        require(payloads["scanner-tool-materials.json"]==scanner_tool_materials.encode(material) and tool["goToolMaterialSHA256"]==digest(payloads["scanner-tool-materials.json"]) and tool["goToolVendorAdvisories"]==vendor and tool.get("publicTestFixtureDisposition")==disposition and tool["secrets"]==sum(len(r.get("Secrets") or []) for r in raw_tool["Results"]),"actual same-stage Go vendor or public test fixture report differs")
        scanner_tool_vendor_scope.validate_delivery(vendor,graph,scans,tools)
        input_dispositions.validate_raw(mapping, decision, raw, bases, auxiliary,
            records=dict(scans)|dict(tools), scanner_material=material,
            scanner_report_bytes=payloads[scanner_identity.BUILD+"-scan.json"])
        expected = dict(scans) | dict(tools)
        for name, report in expected.items():
            require(scanner_tool_materials.clean_summary(name,report),"candidate full scan gate not clean")
            require(name + "-scan.json" in payloads, "candidate report absent")
            require(digest(payloads[name+"-scan.json"]) == report["reportSHA256"], "candidate report hash differs")
            event = json.loads(payloads[name+"-scan-receipt.json"])
            require(event.get("target") == name, "wrong scan target")
            for field in ("reportSHA256", "checkedAt", "imageID", "archiveSHA256"):
                if field in report:
                    require(event.get(field) == report[field], "scan event identity differs")
        for group, prefix in ((bases, "base"), (auxiliary, "aux")):
            actual_images = {}
            for n in payloads:
                if re.fullmatch(prefix+r"-[0-9]+-scan\.json", n):
                    event = json.loads(payloads[n.replace("-scan.json", "-scan-receipt.json")])
                    require(event.get("target")+"-scan.json" == n, "upstream target mismatch")
                    require(event["reportSHA256"] == digest(payloads[n]), "upstream report mismatch")
                    key = (event.get("imageID"), event.get("archiveSHA256"), event.get("reportSHA256"))
                    require(key not in actual_images, "duplicate image report")
                    actual_images[key] = event.get("checkedAt")
            expected_images = {(report["imageID"], report["archiveSHA256"], report["reportSHA256"]): report["checkedAt"]
                               for report in group.values()}
            require(actual_images == expected_images, "upstream or auxiliary report coverage differs")
    payloads["manifest.json"] = json.dumps(manifest, sort_keys=True).encode()
    return payloads


def unseal(sealed, certificate, key, destination, source, run, receipt=None):
    require(not destination.exists() and destination.parent.is_dir(), "destination must be new")
    with tempfile.TemporaryDirectory(prefix="private-scan-open-", dir=destination.parent) as temporary:
        archive = Path(temporary) / "reports.zip"
        openssl(["cms", "-decrypt", "-binary", "-inform", "DER", "-in", sealed, "-recip", certificate,
                 "-inkey", key, "-out", archive])
        payloads = verified_members(archive, source, run, receipt)
        destination.mkdir(mode=0o700)
        for name, data in payloads.items():
            with (destination/name).open("xb") as handle:
                handle.write(data)
    return {"files": len(payloads) - 1, "candidateCoverageVerified": receipt is not None}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=["prepare", "seal", "open"])
    parser.add_argument("--sealed", type=Path)
    parser.add_argument("--certificate", type=Path)
    parser.add_argument("--key", type=Path)
    parser.add_argument("--destination", type=Path)
    parser.add_argument("--source")
    parser.add_argument("--run")
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    if args.operation in ("prepare", "seal"):
        root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        certificate = root / "vocschool-scan-recipient.pem"
        if args.operation == "prepare":
            result = {"recipientSHA256": recipient(os.environ["SCAN_RECIPIENT_CERT_DER"], certificate)}
        else:
            result = seal(root/"vocschool-candidate-private", certificate,
                          root/"vocschool-sealed-scans"/"reports.cms", os.environ["GITHUB_SHA"], os.environ["GITHUB_RUN_ID"])
    else:
        local = Path(__file__).resolve().parents[2] / ".local"
        for path in (args.sealed, args.certificate, args.key, args.destination, args.receipt):
            if path is not None:
                require(path.resolve().is_relative_to(local.resolve()), "open only within this repository's private .local directory")
        receipt = json.loads(args.receipt.read_bytes()) if args.receipt else None
        result = unseal(args.sealed, args.certificate, args.key, args.destination, args.source, args.run, receipt)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Sealed scan evidence blocked; no raw content emitted") from None
