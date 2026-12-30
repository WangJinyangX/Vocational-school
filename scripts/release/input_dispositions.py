"""All original-base and independently-running auxiliary findings require explicit treatment.

Only a same-candidate Alpine package upgrade with an exact fixed-version comparison,
original and installed package identities, and a clean full consumer scan is
automatically recognized. Anything else is retained as an unresolved finding.
"""
import json
from pathlib import Path
import re
import scanner_identity
import scanner_tool_materials

VERSION = re.compile(r"^[A-Za-z0-9+_.:~-]{1,120}$")
FINDING_KEYS = ("VulnerabilityID", "PkgName", "InstalledVersion", "Severity")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def consumers(source, layout):
    targets = {}
    for service, (context, stages) in layout.items():
        previous = {}
        for line in (source / context / "Dockerfile").read_text().splitlines():
            words = line.split()
            if not words or words[0].upper() != "FROM":
                continue
            require(len(words) in (2, 4), "unexpected stage definition")
            ref = words[1]
            if ref in previous:
                origin = previous[ref]
            else:
                require(re.fullmatch(r"[^\s]+@sha256:[a-f0-9]{64}", ref), "unbound stage base")
                origin = ref
            name = words[3] if len(words) == 4 else service
            require(name in {service, *stages} and name not in previous, "unexpected stage identity")
            previous[name] = origin
            targets.setdefault(origin, []).append(name)
        require(set(previous) == {service, *stages}, "incomplete stage origin coverage")
    return {ref: sorted(names) for ref, names in sorted(targets.items())}


def raw_findings(report):
    return [(result, item) for result in report.get("Results", []) for item in result.get("Vulnerabilities", []) or []]


def identity(item):
    return {key: item[key] for key in FINDING_KEYS}


def versions(report, package):
    values = set()
    for result in report.get("Results", []):
        if result.get("Class") != "os-pkgs" or result.get("Type") != "alpine":
            continue
        for item in result.get("Packages", []) or []:
            if item.get("Name") != package:
                continue
            v = item.get("Version")
            if not isinstance(v, str):
                continue
            release = item.get("Release")
            if release and not v.endswith("-" + str(release)):
                v += "-" + str(release)
            epoch = item.get("Epoch")
            if epoch not in (None, 0, "0") and not v.startswith(str(epoch)+":"):
                v = str(epoch)+":"+v
            if VERSION.fullmatch(v):
                values.add(v)
    return values


def fixed_candidates(item):
    raw = item.get("FixedVersion", "")
    if not isinstance(raw, str):
        return []
    return [p.strip() for p in raw.split(",") if VERSION.fullmatch(p.strip())]


def clean(report):
    return bool(report.get("Results")) and not any(
        row.get("Vulnerabilities") or row.get("Secrets") or
        any(a.get("Status") == "FAIL" for a in row.get("Misconfigurations", []) or [])
        for row in report["Results"]
    )


def clean_consumer(name, report, record=None, *, scanner_material=None, scanner_report_bytes=None):
    """Keep ordinary/auxiliary reports strict. The scanner builder's one reviewed
    public upstream fixture requires its exact raw report and physical proof, not
    a count-only exception or a changed severity threshold.
    """
    if name != scanner_identity.BUILD:
        return clean(report)
    tm = scanner_tool_materials
    try:
        if not isinstance(scanner_report_bytes, bytes) or json.loads(scanner_report_bytes) != report:
            return False
        if (record["reportSHA256"] != tm.digest(scanner_report_bytes) or
                record["imageID"] != report.get("Metadata", {}).get("ImageID") or
                record["imageID"] != scanner_material["builderImageID"] or
                record["goToolMaterialSHA256"] != tm.digest(tm.encode(scanner_material)) or
                not tm.clean_summary(name, record)):
            return False
        rows = report["Results"]
        if not isinstance(rows, list) or not rows:
            return False
        counts = {"vulnerabilities": sum(len(row.get("Vulnerabilities") or []) for row in rows),
                  "secrets": sum(len(row.get("Secrets") or []) for row in rows),
                  "failedMisconfigurations": sum(item.get("Status") == "FAIL" for row in rows
                    for item in row.get("Misconfigurations") or [])}
        if any(type(record[key]) is not int or record[key] != value for key, value in counts.items()):
            return False
        disposition = tm.fixture_disposition(report, scanner_material)
        return record.get("publicTestFixtureDisposition") == disposition
    except (ValueError, KeyError, TypeError, AttributeError):
        return False


def review(origin_map, bases, auxiliary, reports, image_records, compare, *,
           scanner_material=None, scanner_report_bytes=None):
    require(set(origin_map) == set(bases), "base image coverage differs")
    resolved, unresolved = [], []
    for ref, meta in auxiliary.items():
        for index, finding in enumerate(meta["findings"]):
            unresolved.append({"kind": "auxiliary", "source": ref, "index": index,
                               "finding": finding, "reason": "independent auxiliary image has an open finding"})
    # A complete candidate contains exactly one scanner builder. Evaluate the
    # same raw/summary/material identity once, before any version comparisons.
    scanner_clean = (clean_consumer(scanner_identity.BUILD, reports[scanner_identity.BUILD],
                     image_records[scanner_identity.BUILD], scanner_material=scanner_material,
                     scanner_report_bytes=scanner_report_bytes)
                     if scanner_identity.BUILD in reports else False)
    for index_of_base, (ref, target_names) in enumerate(origin_map.items()):
        report = reports[f"base-{index_of_base}"]
        base_findings = raw_findings(report)
        require([identity(item) for _, item in base_findings] == bases[ref]["findings"], "raw base finding identity differs")
        for index, (section, item) in enumerate(base_findings):
            finding = identity(item)
            original, package = item["InstalledVersion"], item["PkgName"]
            fixed = fixed_candidates(item)
            proof = []
            for target in target_names:
                derived = reports[target]
                current = versions(derived, package)
                if (section.get("Class") != "os-pkgs" or section.get("Type") != "alpine"
                        or versions(report, package) != {original} or not fixed
                        or len(current) != 1 or original in current or not (
                            scanner_clean if target == scanner_identity.BUILD else clean(derived))):
                    unresolved.append({"kind": "base", "source": ref, "index": index, "finding": finding,
                                       "target": target, "reason": "no exact clean installed-package upgrade"})
                    continue
                installed, = current
                approved = next((v for v in fixed if compare(target, original, v) == "<"
                                and compare(target, installed, v) in (">", "=")), None)
                if approved is None:
                    unresolved.append({"kind": "base", "source": ref, "index": index, "finding": finding,
                                       "target": target, "reason": "installed version does not meet official fixed version"})
                    continue
                proof.append({"target": target, "package": package, "originalVersion": original,
                              "installedVersion": installed, "fixedVersion": approved,
                              "imageID": image_records[target]["imageID"],
                              "reportSHA256": image_records[target]["reportSHA256"],
                              "comparisonBefore": compare(target, original, approved),
                              "comparisonAfter": compare(target, installed, approved),
                              "comparison": "apk-original<fixed<=installed"})
            if len(proof) == len(target_names):
                resolved.append({"source": ref, "index": index, "finding": finding,
                                 "baseReportSHA256": bases[ref]["reportSHA256"], "proofs": proof})
    return {"resolved": resolved, "unresolved": unresolved}


def validate(origin_map, bases, auxiliary, records, decision):
    """Promotion independently requires complete disposition and exact consumer identity."""
    require(set(origin_map) == set(bases), "base image coverage differs")
    require(not decision["unresolved"], "unresolved input findings")
    require(all(not value["findings"] for value in auxiliary.values()), "auxiliary findings are not repaired by final images")
    expected = {(ref, i): value for ref, meta in bases.items() for i, value in enumerate(meta["findings"])}
    actual = {}
    for resolution in decision["resolved"]:
        ref, index = resolution["source"], resolution["index"]
        key = (ref, index)
        require(key in expected and key not in actual and resolution["finding"] == expected[key], "incorrect original finding disposition")
        require(resolution["baseReportSHA256"] == bases[ref]["reportSHA256"], "base raw identity mismatch")
        targets = [proof["target"] for proof in resolution["proofs"]]
        require(len(targets) == len(set(targets)) and set(targets) == set(origin_map[ref]), "not every real consumer has treatment")
        for proof in resolution["proofs"]:
            record = records[proof["target"]]
            require(proof["package"] == expected[key]["PkgName"] and proof["originalVersion"] == expected[key]["InstalledVersion"], "package identity mismatch")
            require(all(VERSION.fullmatch(proof[name]) for name in ("originalVersion", "installedVersion", "fixedVersion"))
                    and proof["installedVersion"] != proof["originalVersion"], "no concrete version upgrade")
            require(proof["comparison"] == "apk-original<fixed<=installed" and
                    proof["comparisonBefore"] == "<" and proof["comparisonAfter"] in ("=",">") and
                    proof["imageID"] == record["imageID"] and proof["reportSHA256"] == record["reportSHA256"], "consumer proof identity mismatch")
            require(scanner_tool_materials.clean_summary(proof["target"],record), "consumer scan not clean")
        actual[key] = resolution
    require(actual.keys() == expected.keys(), "some base findings lack complete disposition")


def validate_raw(origin_map, decision, reports, bases=None, auxiliary=None, *,
                 records=None, scanner_material=None, scanner_report_bytes=None):
    """The owner who decrypted the originals can independently match all input and installed package evidence."""
    if bases is not None:
        for number, ref in enumerate(origin_map):
            report = reports[f"base-{number}"]
            require([identity(item) for _, item in raw_findings(report)] == bases[ref]["findings"], "original raw base findings differ")
    if auxiliary is not None:
        for number, ref in enumerate(sorted(auxiliary)):
            report = reports[f"aux-{number}"]
            require(clean(report) and not auxiliary[ref]["findings"], "independent auxiliary raw report not clean")
    scanner_clean = (clean_consumer(scanner_identity.BUILD, reports[scanner_identity.BUILD],
                     (records or {}).get(scanner_identity.BUILD), scanner_material=scanner_material,
                     scanner_report_bytes=scanner_report_bytes)
                     if scanner_identity.BUILD in reports else False)
    for resolution in decision["resolved"]:
        ref, index = resolution["source"], resolution["index"]
        baseline = reports["base-"+str(list(origin_map).index(ref))]
        section, item = raw_findings(baseline)[index]
        require(identity(item) == resolution["finding"] and section["Type"] == "alpine", "original raw finding differs")
        for proof in resolution["proofs"]:
            package = proof["package"]
            require(proof["fixedVersion"] in fixed_candidates(item) and versions(baseline, package) == {proof["originalVersion"]}, "original package evidence differs")
            consumer = reports[proof["target"]]
            consumer_clean = scanner_clean if proof["target"] == scanner_identity.BUILD else clean(consumer)
            require(consumer_clean and versions(consumer, package) == {proof["installedVersion"]}, "actual installed raw inventory differs")
