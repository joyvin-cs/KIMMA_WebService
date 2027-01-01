#!/usr/bin/env python3
"""Build a deterministic CycloneDX 1.6 SBOM from the JARs in a source tree.

Maven coordinates are resolved from, in order:
  1. META-INF/maven/**/pom.properties inside the JAR
  2. MANIFEST.MF (Implementation-Version) + reviewed artifact->group map
  3. filename (artifact-version.jar) + reviewed artifact->group map

JARs whose group or version cannot be determined are NOT put into the SBOM
(so they are never silently matched against a partial coordinate); they are
written to sbom_unresolved.json and become deterministic gate findings.

Runs inside the Devbox sandbox (stdlib only).
"""
import argparse
import datetime
import hashlib
import json
import re
import zipfile
from pathlib import Path

JAR_RE = re.compile(r"^(?P<artifact>.+?)-(?P<version>\d[0-9A-Za-z._+\-]*?)\.jar$", re.IGNORECASE)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_manifest(text):
    headers = {}
    cur = None
    for raw in text.splitlines():
        line = raw.rstrip("\r")
        if line.startswith(" ") and cur:
            headers[cur] += line[1:]
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            cur = k.strip()
            headers[cur] = v.strip()
    return headers


def maven_from_jar(path):
    """Return (coords, info) where coords is a list of (group, artifact, version, source)."""
    coords = []
    filename = path.name
    stem = filename[:-4] if filename.lower().endswith(".jar") else filename
    filename_artifact = stem
    filename_version = ""
    m = JAR_RE.match(filename)
    if m:
        filename_artifact = m.group("artifact")
        filename_version = m.group("version")
        if filename_version.endswith("-bin"):
            filename_version = filename_version[:-4]

    manifest = {}
    try:
        with zipfile.ZipFile(path) as zf:
            try:
                manifest = parse_manifest(zf.read("META-INF/MANIFEST.MF").decode("utf-8", "replace"))
            except KeyError:
                manifest = {}
            for name in zf.namelist():
                if name.startswith("META-INF/maven/") and name.endswith("pom.properties"):
                    txt = zf.read(name).decode("utf-8", "replace")
                    props = {}
                    for line in txt.splitlines():
                        if "=" in line and not line.startswith("#"):
                            k, v = line.split("=", 1)
                            props[k.strip()] = v.strip()
                    g, a, v = props.get("groupId"), props.get("artifactId"), props.get("version")
                    if g and a and v:
                        coords.append((g, a, v, "pom.properties"))
    except Exception:
        pass
    return coords, {"manifest": manifest, "artifact": filename_artifact,
                    "version": filename_version, "stem": stem}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--group-map", required=True)
    ap.add_argument("--repo-name", default="")
    args = ap.parse_args()
    repo_dir = Path(args.repo_dir)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    group_map = {}
    try:
        group_map = json.loads(Path(args.group_map).read_text(encoding="utf-8")).get("groups") or {}
    except Exception:
        group_map = {}

    jars = sorted(p for p in repo_dir.rglob("*.jar") if p.is_file())
    components = {}
    unresolved = []
    for jar in jars:
        rel = jar.relative_to(repo_dir).as_posix()
        digest = sha256_file(jar)
        pom_coords, info = maven_from_jar(jar)
        manifest = info["manifest"]
        artifact = info["artifact"]
        version = info["version"]
        manifest_version = manifest.get("Implementation-Version") or manifest.get("Bundle-Version") or ""
        if manifest_version:
            version = manifest_version
        coords = list(pom_coords)
        if not coords:
            group = ""
            if artifact:
                group = group_map.get(artifact) or group_map.get(info["stem"]) or ""
            if group and artifact and version:
                source = "manifest+group-map" if manifest_version else "filename+group-map"
                coords.append((group, artifact, version, source))
            else:
                unresolved.append({
                    "jarPath": rel, "artifact": artifact or info["stem"], "version": version,
                    "group": group,
                    "reason": "missing version" if not version else "missing Maven group",
                })
                continue
        for (g, a, v, source) in coords:
            purl = f"pkg:maven/{g}/{a}@{v}"
            if purl not in components:
                components[purl] = {
                    "type": "library",
                    "bom-ref": f"jar:{digest[:16]}:{a}",
                    "name": a,
                    "group": g,
                    "version": v,
                    "purl": purl,
                    "hashes": [{"alg": "SHA-256", "content": digest}],
                    "properties": [
                        {"name": "security-gate:jarPaths", "value": rel},
                        {"name": "security-gate:metadataSource", "value": source},
                    ],
                }
            else:
                comp = components[purl]
                props = {p["name"]: p for p in comp["properties"]}
                paths = props.get("security-gate:jarPaths", {"value": ""})["value"]
                if rel not in paths.split(";"):
                    props["security-gate:jarPaths"]["value"] = (paths + ";" + rel).strip(";")
        # duplicate paths of the same jar would be recorded per purl already

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "component": {
                "type": "application",
                "bom-ref": "root",
                "name": args.repo_name or "repository",
            },
        },
        "components": sorted(components.values(), key=lambda c: c["purl"]),
    }
    (out_dir / "sbom.cdx.json").write_text(json.dumps(sbom, ensure_ascii=False, indent=2))
    (out_dir / "sbom_unresolved.json").write_text(json.dumps({
        "schema": "security-gate/sbom-unresolved/v1",
        "jars_total": len(jars),
        "components": len(sbom["components"]),
        "unresolved": unresolved,
    }, ensure_ascii=False, indent=2))
    print(f"sbom: {len(sbom['components'])} components from {len(jars)} jars; "
          f"{len(unresolved)} unresolved")


if __name__ == "__main__":
    main()