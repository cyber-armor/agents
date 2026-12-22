#!/usr/bin/env python3
"""Private component-release signature and exact file membership verification.

No network retrieval, key bootstrap, native signing, publication or DB mutation.
The operator must independently provision trusted key and tool identities.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import tempfile
from datetime import datetime

COSIGN_VERSION = "v3.1.3"
COSIGN_SHA = {
    ("Linux", "x86_64"): "4629c757b7618056f8ddd7e2625ae9fdd94c0372a65049520bc7d9df9efc7f71",
    ("Darwin", "x86_64"): "2347488e5d5b25336644024dfeca5601b190e91197a71a917bda44744aff106c",
    ("Darwin", "arm64"): "5cf948c2f4dfe59687bdd0b8523709067383e03982cc543475c8a7dc70e92a76",
}
HEX = r"[0-9a-f]{64}"
SEMVER = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
NAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
MANIFEST = "component-release.json"
BUNDLE = "component-release.sigstore.json"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def match(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def closed(value, keys):
    need(isinstance(value, dict) and set(value) == set(keys.split()), "unexpected or missing manifest fields")


def pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def regular(path):
    path = Path(path)
    need(stat.S_ISREG(path.lstat().st_mode), "not a regular, non-symlink file")
    return path


def small(path, limit=1024 * 1024):
    with regular(path).open("rb") as f:
        raw = f.read(limit + 1)
    need(0 < len(raw) <= limit, "invalid metadata size")
    return raw


def decode(raw):
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid JSON number")))


def sha(path):
    h = hashlib.sha256()
    with regular(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def pinned_cosign(path):
    path = regular(Path(path).absolute())
    expected = COSIGN_SHA.get((platform.system(), platform.machine()))
    need(expected is not None and sha(path) == expected, "unapproved Cosign platform or binary digest")
    need(os.access(path, os.X_OK), "Cosign not executable")
    return path


def run_cosign(tool, args, cwd, signing=False):
    # No inherited CI tokens, proxy, Sigstore service overrides or password.
    # The isolated operator signs interactively with a protected local key.
    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd), "LANG": "C"}
    subprocess.run([str(tool), *args], cwd=cwd, env=env, check=True,
                   timeout=120, stdin=None if signing else subprocess.DEVNULL)


def trusted_public_key(path, expected):
    raw = small(Path(path).absolute(), 16384)
    need(match(expected, HEX) and hashlib.sha256(raw).hexdigest() == expected,
         "public key differs from independently approved trust")
    need(raw.startswith(b"-----BEGIN PUBLIC KEY-----\n"), "expected public PEM, not private key")
    return raw


def inspect(root):
    root = Path(root).absolute()
    need(root.is_dir() and not root.is_symlink(), "invalid release directory")
    raw = small(root / MANIFEST)
    m = decode(raw)
    closed(m, "manifest_schema component_kind component_family component_version source_repository source_commit source_release_tag released_at distribution_scope maturity compatibility artifacts files")
    need(m["manifest_schema"] == "cyberarmor.component-release-manifest.v1", "manifest schema")
    need(m["component_kind"] == "agent" and match(m["component_family"], r"[a-z][a-z0-9_]{2,63}"), "unsupported component identity")
    need(match(m["component_version"], SEMVER), "component version")
    need(m["source_repository"] == "cyber-armor/wlan-fabric" and match(m["source_commit"], r"[0-9a-f]{40}"), "source identity")
    need(match(m["source_release_tag"], r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}") and ".." not in m["source_release_tag"], "release tag")
    need(isinstance(m["released_at"], str) and match(m["released_at"], r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"), "release time")
    datetime.strptime(m["released_at"], "%Y-%m-%dT%H:%M:%SZ")
    need(m["distribution_scope"] == "internal_private" and m["maturity"] == "experimental_candidate", "only reviewed private experimental candidates supported")
    compat = m["compatibility"]
    closed(compat, "agent_protocol_versions adapters qualification")
    need(compat["agent_protocol_versions"] == [1] and type(compat["agent_protocol_versions"][0]) is int, "unsupported protocol declaration")
    adapters = compat["adapters"]
    need(isinstance(adapters, list) and 1 <= len(adapters) <= 32, "adapter count")
    seen = set()
    for a in adapters:
        closed(a, "adapter_key adapter_version adapter_contract_version manifest_file")
        need(match(a["adapter_key"], r"[a-z][a-z0-9_]{2,63}") and match(a["adapter_version"], SEMVER), "adapter identity")
        need(type(a["adapter_contract_version"]) is int and a["adapter_contract_version"] == 1, "adapter contract")
        need(a["adapter_key"] not in seen, "duplicate adapter identity")
        seen.add(a["adapter_key"])
    q = compat["qualification"]
    closed(q, "qualification_id permitted_usage review_file")
    need(match(q["qualification_id"], r"[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}") and q["permitted_usage"] == "qualification_only", "experimental qualification only")
    files = m["files"]
    need(isinstance(files, list) and 1 <= len(files) <= 128, "file count")
    indexed = {}
    for item in files:
        closed(item, "path sha256 size role")
        n = item["path"]
        need(match(n, NAME) and n not in indexed and n not in (MANIFEST, BUNDLE), "invalid or duplicate artifact name")
        need(match(item["sha256"], HEX) and type(item["size"]) is int and 0 < item["size"] <= 4 * 1024**3, "artifact identity")
        need(item["role"] in ("package", "binary", "sbom", "provenance", "qualification", "adapter_manifest", "native_signature_evidence", "repository_index", "other_evidence"), "artifact role")
        file = regular(root / n)
        need(file.stat().st_size == item["size"] and sha(file) == item["sha256"], "artifact bytes differ: " + n)
        indexed[n] = item
    roles = {i["role"] for i in files}
    need(bool(roles & {"package", "binary"}) and {"sbom", "provenance", "qualification", "adapter_manifest"} <= roles, "required release evidence absent")
    if "package" in roles:
        need("native_signature_evidence" in roles, "native package trust evidence absent")
    artifacts = m["artifacts"]
    need(isinstance(artifacts, list) and 1 <= len(artifacts) <= 32, "artifact target count")
    targets = set()
    for a in artifacts:
        closed(a, "path target_os architecture abi package_format artifact_version sbom_file provenance_file native_signature_evidence_file")
        name = a["path"]
        role = indexed.get(name, {}).get("role")
        need(role in ("package", "binary") and name not in targets, "artifact target identity")
        targets.add(name)
        for field in ("target_os", "architecture", "abi", "package_format", "artifact_version"):
            need(match(a[field], NAME), "artifact target metadata")
        need(indexed.get(a["sbom_file"], {}).get("role") == "sbom" and
             indexed.get(a["provenance_file"], {}).get("role") == "provenance", "artifact-specific evidence absent")
        native = a["native_signature_evidence_file"]
        if role == "package" or native is not None:
            need(indexed.get(native, {}).get("role") == "native_signature_evidence", "artifact-specific native evidence absent")
    need(targets == {n for n, item in indexed.items() if item["role"] in ("package", "binary")}, "unmapped distributable")
    for a in adapters:
        need(indexed.get(a["manifest_file"], {}).get("role") == "adapter_manifest", "adapter manifest not a signed member")
        a_manifest = decode(small(root / a["manifest_file"]))
        for field in ("adapter_key", "adapter_version", "adapter_contract_version"):
            need(a_manifest.get(field) == a[field], "adapter manifest identity mismatch")
    need(indexed.get(q["review_file"], {}).get("role") == "qualification", "qualification evidence not a signed member")
    return raw, m


def verify(root, tool, pub, expected_key, expected_manifest):
    raw, m = inspect(root)
    digest = hashlib.sha256(raw).hexdigest()
    need(match(expected_manifest, HEX) and digest == expected_manifest, "unexpected manifest digest")
    key = trusted_public_key(pub, expected_key)
    bundle = small(Path(root) / BUNDLE)
    # Snapshot metadata in an operator-private directory; verify exact bytes.
    with tempfile.TemporaryDirectory(prefix="cyberarmor-release-verify-") as td:
        tmp = Path(td)
        (tmp / MANIFEST).write_bytes(raw)
        (tmp / BUNDLE).write_bytes(bundle)
        (tmp / "trust.pub").write_bytes(key)
        run_cosign(pinned_cosign(tool), ["verify-blob", "--key", "trust.pub", "--offline",
                   "--insecure-ignore-tlog", "--bundle", BUNDLE, MANIFEST], tmp)
    print("COMPONENT_RELEASE_VERIFY=PASS manifest_sha256=" + digest)
    return m


def sign(root, tool, key, pub, expected_key, expected_manifest):
    root = Path(root).absolute()
    raw, _ = inspect(root)
    need(hashlib.sha256(raw).hexdigest() == expected_manifest, "unexpected manifest digest")
    public = trusted_public_key(pub, expected_key)
    private = regular(Path(key).absolute())
    need(private.stat().st_mode & 0o077 == 0, "private key permissions")
    need(not (root / BUNDLE).exists() and not (root / BUNDLE).is_symlink(), "signature already exists")
    with tempfile.TemporaryDirectory(prefix="cyberarmor-release-sign-") as td:
        tmp = Path(td)
        (tmp / MANIFEST).write_bytes(raw)
        (tmp / "trust.pub").write_bytes(public)
        executable = pinned_cosign(tool)
        run_cosign(executable, ["sign-blob", "--key", str(private), "--use-signing-config=false",
                   "--tlog-upload=false", "--bundle", BUNDLE, MANIFEST], tmp, signing=True)
        run_cosign(executable, ["verify-blob", "--key", "trust.pub", "--offline",
                   "--insecure-ignore-tlog", "--bundle", BUNDLE, MANIFEST], tmp)
        need(small(root / MANIFEST) == raw, "manifest changed during signing")
        with (root / BUNDLE).open("xb") as f:
            f.write(small(tmp / BUNDLE))
    print("COMPONENT_RELEASE_SIGN=PASS manifest_sha256=" + expected_manifest)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("sign", "verify"))
    p.add_argument("--release-dir", type=Path, required=True)
    p.add_argument("--cosign", type=Path, required=True)
    p.add_argument("--public-key", type=Path, required=True)
    p.add_argument("--expected-key-sha256", required=True)
    p.add_argument("--expected-manifest-sha256", required=True)
    p.add_argument("--private-key", type=Path)
    a = p.parse_args()
    try:
        if a.mode == "sign":
            need(a.private_key is not None, "sign requires isolated private key")
            sign(a.release_dir, a.cosign, a.private_key, a.public_key,
                 a.expected_key_sha256, a.expected_manifest_sha256)
        else:
            need(a.private_key is None, "verify must not receive private key")
            verify(a.release_dir, a.cosign, a.public_key,
                   a.expected_key_sha256, a.expected_manifest_sha256)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as e:
        p.exit(1, "COMPONENT_RELEASE=REJECTED " + str(e) + "\n")


if __name__ == "__main__":
    main()
