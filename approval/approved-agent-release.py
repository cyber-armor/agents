#!/usr/bin/env python3
"""Approved Agent releases (ADR-0074): candidate description, manifest v2, signed index.

Offline: no download, build, publication or database access. The approval workflow
of the public distribution repository downloads the published files, runs this tool
on them and publishes what it writes. Shared rules come from component-release.py:
closed JSON fields, duplicate-key refusal, regular files only, exact digests and the
pinned Cosign binary. Manifest v1 and its importer are not changed.

Contract: docs/spec/approved-agent-releases.md.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

_spec = importlib.util.spec_from_file_location("component_release", Path(__file__).with_name("component-release.py"))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
need, match, closed, regular, small, decode, sha = (
    base.need, base.match, base.closed, base.regular, base.small, base.decode, base.sha)

CANDIDATE = "release-candidate.json"
MANIFEST = base.MANIFEST                     # component-release.json
BUNDLE = base.BUNDLE                         # component-release.sigstore.json
INDEX = "agent-release-index.json"
INDEX_BUNDLE = "agent-release-index.sigstore.json"
SUMS = "SHA256SUMS"
RESERVED = {CANDIDATE, MANIFEST, BUNDLE, INDEX, INDEX_BUNDLE, SUMS}

CANDIDATE_SCHEMA = "cyberarmor.agent-release-candidate.v1"
MANIFEST_SCHEMA = "cyberarmor.component-release-manifest.v2"
INDEX_SCHEMA = "cyberarmor.agent-release-index.v1"
KEY_SET_SCHEMA = "cyberarmor.agent-release-key-set.v1"
SUITES_SCHEMA = "cyberarmor.agent-release-suites.v1"
STATE_SCHEMA = "cyberarmor.agent-release-index-state.v1"

HEX = base.HEX
VERSION = base.SEMVER + r"(?:-[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?"
FAMILY = r"[a-z][a-z0-9_]{2,31}"
NAME = base.NAME
REPOSITORY = r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}"
WORKFLOW = r"[a-z0-9][a-z0-9-]{0,62}\.ya?ml"
TIME = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"
REASON = r"[ -~]{1,200}"
SUITE = r"[a-z][a-z0-9-]{2,63}"
KEY_REF = r"azurekms://[a-z0-9-]{3,24}\.vault\.azure\.net/[A-Za-z0-9-]{1,127}/[0-9a-f]{32}"
CHANNELS = ("development", "production")
ROLES = ("binary", "package", "sbom", "provenance", "vulnerability_report", "license",
         "native_signature", "evidence")
DISTRIBUTABLE = ("binary", "package")
VULNERABILITY = ("NO_KNOWN_FINDINGS_IN_SCANNED_LOCKFILE", "REVIEWED_ACCEPTED")
STATUSES = ("approved", "withdrawn", "revoked")
MAX_RELEASES = 1000

BODY = ("component_kind component_family component_version release_tag channel source_repository "
        "source_commit ci files artifacts vulnerability_disposition compatibility suite")


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def timestamp(value):
    need(match(value, TIME), "invalid time")
    datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    return value


def canonical(value):
    """The exact bytes that are signed: sorted keys, no spaces, ASCII, one newline."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode() + b"\n"


def release_url(repository, tag, name):
    return "https://github.com/%s/releases/download/%s/%s" % (repository, tag, name)


def body(d, with_urls=None):
    """Fields shared by the candidate description and the manifest."""
    need(d["component_kind"] == "agent", "component kind")
    need(match(d["component_family"], FAMILY) and match(d["component_version"], VERSION), "component identity")
    need(d["release_tag"] == "%s-agent-%s" % (d["component_family"], d["component_version"]), "release tag")
    need(d["channel"] in CHANNELS, "channel")
    need(match(d["source_repository"], REPOSITORY) and match(d["source_commit"], r"[0-9a-f]{40}"), "source identity")
    ci = d["ci"]
    closed(ci, "workflow run_id run_attempt")
    need(match(ci["workflow"], WORKFLOW) and integer(ci["run_id"], 1, 2**53) and integer(ci["run_attempt"], 1, 1000),
         "CI provenance")
    files = d["files"]
    need(isinstance(files, list) and 1 <= len(files) <= 128, "file count")
    roles = {}
    for item in files:
        closed(item, "name size sha256 role" + (" url" if with_urls else ""))
        name = item["name"]
        need(match(name, NAME) and name not in RESERVED and name not in roles, "invalid or duplicate file name")
        need(match(item["sha256"], HEX) and integer(item["size"], 1, 4 * 1024**3), "file identity")
        need(item["role"] in ROLES, "file role")
        if with_urls:
            need(item["url"] == release_url(with_urls, d["release_tag"], name), "file URL")
        roles[name] = item["role"]
    artifacts = d["artifacts"]
    need(isinstance(artifacts, list) and 1 <= len(artifacts) <= 32, "artifact count")
    mapped = set()
    for a in artifacts:
        closed(a, "file target_os architecture artifact_type sbom_file provenance_file native_signature_file")
        need(roles.get(a["file"]) in DISTRIBUTABLE and a["file"] not in mapped, "artifact file")
        mapped.add(a["file"])
        need(match(a["target_os"], r"[a-z][a-z0-9_]{1,31}") and match(a["architecture"], r"[a-z0-9_]{2,31}")
             and match(a["artifact_type"], r"[a-z][a-z0-9-]{1,31}"), "artifact target")
        need(roles.get(a["sbom_file"]) == "sbom" and roles.get(a["provenance_file"]) == "provenance",
             "artifact SBOM or provenance")
        native = a["native_signature_file"]
        need(native is None or roles.get(native) == "native_signature", "artifact native signature")
        if roles[a["file"]] == "package":
            need(native is not None, "package without native signature")
    need(mapped == {n for n, r in roles.items() if r in DISTRIBUTABLE}, "unmapped distributable")
    # A package installs exactly one executable of its target, which the release names as that target's binary
    # (ADR-0074 step 4: the Windows MSI and the PE inside it).
    for a in artifacts:
        if roles[a["file"]] == "package":
            need(sum(1 for b in artifacts if roles[b["file"]] == "binary" and b["target_os"] == a["target_os"]
                     and b["architecture"] == a["architecture"]) == 1, "package payload")
    v = d["vulnerability_disposition"]
    closed(v, "status report_file")
    need(v["status"] in VULNERABILITY and roles.get(v["report_file"]) == "vulnerability_report",
         "vulnerability disposition")
    c = d["compatibility"]
    closed(c, "agent_protocol_versions adapters trust_profiles")
    protocols = c["agent_protocol_versions"]
    need(isinstance(protocols, list) and 1 <= len(protocols) <= 8 and all(integer(p, 1, 65535) for p in protocols)
         and protocols == sorted(set(protocols)), "protocol versions")
    adapters = c["adapters"]
    need(isinstance(adapters, list) and 1 <= len(adapters) <= 32, "adapter count")
    keys = set()
    for a in adapters:
        closed(a, "adapter_key adapter_version adapter_contract_version")
        need(match(a["adapter_key"], r"[a-z][a-z0-9_]{2,63}") and match(a["adapter_version"], VERSION)
             and integer(a["adapter_contract_version"], 1, 65535) and a["adapter_key"] not in keys, "adapter identity")
        keys.add(a["adapter_key"])
    trust = c["trust_profiles"]
    need(isinstance(trust, list) and 1 <= len(trust) <= 8 and all(match(t, r"[a-z][a-z0-9-]{1,63}") for t in trust)
         and len(set(trust)) == len(trust), "trust profiles")
    s = d["suite"]
    closed(s, "name result evidence_sha256")
    need(match(s["name"], SUITE) and s["result"] == "PASS" and match(s["evidence_sha256"], HEX), "suite result")


def check_candidate_doc(c):
    closed(c, "candidate_schema " + BODY)
    need(c["candidate_schema"] == CANDIDATE_SCHEMA, "candidate schema")
    body(c)
    return c


def check_manifest_doc(m):
    closed(m, "manifest_schema candidate_sha256 distribution " + BODY)
    need(m["manifest_schema"] == MANIFEST_SCHEMA, "manifest schema")
    need(match(m["candidate_sha256"], HEX), "candidate digest")
    dist = m["distribution"]
    closed(dist, "repository")
    need(match(dist["repository"], REPOSITORY), "distribution repository")
    body(m, with_urls=dist["repository"])
    return m


def load_candidate(raw, expected_sha256):
    """The digest the owner pasted at dispatch is the only link to the private build."""
    need(match(expected_sha256, HEX), "candidate digest input must be 64 lowercase hex characters")
    need(hashlib.sha256(raw).hexdigest() == expected_sha256,
         "candidate description digest differs from the approved input")
    return check_candidate_doc(decode(raw))


def load_suites(path):
    doc = decode(small(path))
    closed(doc, "suites_schema suites")
    need(doc["suites_schema"] == SUITES_SCHEMA, "suite allowlist schema")
    suites = doc["suites"]
    need(isinstance(suites, list) and 1 <= len(suites) <= 64, "suite allowlist size")
    result = {}
    for s in suites:
        closed(s, "name component_family test_only channels")
        need(match(s["name"], SUITE) and match(s["component_family"], FAMILY) and type(s["test_only"]) is bool
             and s["name"] not in result, "suite allowlist entry")
        ch = s["channels"]
        need(isinstance(ch, list) and 1 <= len(ch) <= len(CHANNELS) and len(set(ch)) == len(ch)
             and all(c in CHANNELS for c in ch), "suite allowlist channels")
        # ADR-0074 point 5: production approval is a separate gate, not defined yet.
        need("production" not in ch, "the production channel has no approval gate yet")
        result[s["name"]] = s
    return result


def suite_decision(candidate, suites):
    """Refuse a suite not allowlisted for this family and channel; report test-only suites."""
    entry = suites.get(candidate["suite"]["name"])
    need(entry is not None, "suite is not on the allowlist: " + candidate["suite"]["name"])
    need(entry["component_family"] == candidate["component_family"], "suite is not allowlisted for this family")
    need(candidate["channel"] != "production", "the production channel has no approval gate yet")
    need(candidate["channel"] in entry["channels"], "suite is not allowlisted for this channel")
    return "test_only" if entry["test_only"] else "approvable"


def check_files(root, doc, assets):
    """Published bytes match the description, and the release holds nothing else."""
    root = Path(root).absolute()
    need(root.is_dir() and not root.is_symlink(), "invalid release directory")
    for item in doc["files"]:
        f = regular(root / item["name"])
        need(f.stat().st_size == item["size"] and sha(f) == item["sha256"], "published bytes differ: " + item["name"])
    need(isinstance(assets, list) and all(isinstance(a, str) for a in assets) and len(set(assets)) == len(assets),
         "release asset list")
    expected = {i["name"] for i in doc["files"]} | {CANDIDATE, SUMS}
    present = set(assets)
    approval = present & {MANIFEST, BUNDLE}
    need(approval in (set(), {MANIFEST, BUNDLE}), "release holds only part of an earlier approval")
    need(present - approval == expected, "release assets differ from the candidate description")


def prepare(root, expected_sha256, release_tag, assets, suites, repository):
    """Check a downloaded candidate; return (candidate, decision, manifest bytes or None)."""
    root = Path(root).absolute()
    candidate = load_candidate(small(root / CANDIDATE), expected_sha256)
    need(candidate["release_tag"] == release_tag, "candidate release tag differs from the dispatched tag")
    check_files(root, candidate, assets)
    decision = suite_decision(candidate, suites)
    if decision != "approvable":
        return candidate, decision, None
    need(match(repository, REPOSITORY), "distribution repository")
    m = {k: v for k, v in candidate.items() if k != "candidate_schema"}
    m.update(manifest_schema=MANIFEST_SCHEMA, candidate_sha256=expected_sha256,
             distribution={"repository": repository},
             files=[dict(f, url=release_url(repository, candidate["release_tag"], f["name"])) for f in candidate["files"]])
    raw = canonical(m)
    check_manifest_doc(decode(raw))
    return candidate, decision, raw


# Keys and signatures ----------------------------------------------------------

def load_key_set(path):
    """One current key and at most one next key, each pinned by its PEM SHA-256."""
    path = Path(path).absolute()
    doc = decode(small(path))
    closed(doc, "key_set_schema keys")
    need(doc["key_set_schema"] == KEY_SET_SCHEMA, "key set schema")
    keys = doc["keys"]
    need(isinstance(keys, list) and 1 <= len(keys) <= 2, "key set holds one current and at most one next key")
    result, ids = [], set()
    for k in keys:
        closed(k, "key_id role public_key_file public_key_sha256")
        need(match(k["key_id"], r"[a-z0-9][a-z0-9-]{2,63}") and k["key_id"] not in ids, "key id")
        need(k["role"] in ("current", "next") and match(k["public_key_file"], NAME), "key entry")
        ids.add(k["key_id"])
        result.append((k["key_id"], k["role"], base.trusted_public_key(path.parent / k["public_key_file"],
                                                                      k["public_key_sha256"])))
    need([r for _, r, _ in result].count("current") == 1, "key set needs exactly one current key")
    return result


def cosign(tool, args, cwd, extra_env=None):
    # No inherited tokens, proxies or Sigstore overrides; the caller adds only
    # the three Azure workload-identity variables when it signs.
    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd), "LANG": "C", **(extra_env or {})}
    return subprocess.run([str(tool), *args], cwd=cwd, env=env, timeout=180,
                          stdin=subprocess.DEVNULL, capture_output=True, text=True)


def verify_blob(tool, raw, bundle, keys):
    """Return the id of the pinned key that signed these exact bytes."""
    tool = base.pinned_cosign(tool)
    with tempfile.TemporaryDirectory(prefix="cyberarmor-approved-verify-") as td:
        tmp = Path(td)
        (tmp / "blob").write_bytes(raw)
        (tmp / "blob.sigstore.json").write_bytes(bundle)
        for key_id, _, pem in keys:
            (tmp / "key.pub").write_bytes(pem)
            done = cosign(tool, ["verify-blob", "--key", "key.pub", "--offline", "--insecure-ignore-tlog",
                                 "--bundle", "blob.sigstore.json", "blob"], tmp)
            if done.returncode == 0:
                return key_id
    raise ValueError("signature does not verify with any pinned key")


def sign_blob(tool, blob, bundle_out, key_ref, keys, extra_env):
    """Sign exact bytes with the given key reference; keep it only if the current key verifies it."""
    tool = base.pinned_cosign(tool)
    blob = regular(Path(blob).absolute())
    raw = blob.read_bytes()
    bundle_out = Path(bundle_out).absolute()
    need(not bundle_out.exists() and not bundle_out.is_symlink(), "signature already exists")
    with tempfile.TemporaryDirectory(prefix="cyberarmor-approved-sign-") as td:
        tmp = Path(td)
        (tmp / "blob").write_bytes(raw)
        done = cosign(tool, ["sign-blob", "--yes", "--key", key_ref, "--use-signing-config=false",
                             "--tlog-upload=false", "--bundle", "blob.sigstore.json", "blob"], tmp, extra_env)
        need(done.returncode == 0, "signing failed: " + done.stderr.strip()[-400:])
        signed = small(tmp / "blob.sigstore.json")
        current = [k for k in keys if k[1] == "current"]
        need(verify_blob(tool, raw, signed, current) == current[0][0], "signature is not from the current key")
        need(blob.read_bytes() == raw, "signed file changed during signing")
        with bundle_out.open("xb") as f:
            f.write(signed)
    return hashlib.sha256(raw).hexdigest()


def kms_environment():
    env = {}
    for name in ("AZURE_TENANT_ID", "AZURE_CLIENT_ID"):
        value = os.environ.get(name, "")
        need(match(value, r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"), name + " missing or invalid")
        env[name] = value
    token = Path(os.environ.get("AZURE_FEDERATED_TOKEN_FILE", "")).absolute()
    regular(token)
    env["AZURE_FEDERATED_TOKEN_FILE"] = str(token)
    return env


def verify_release(tool, manifest_raw, bundle, keys, expected_sha256=None, root=None):
    """Signature first, then the closed manifest, then (optionally) the file bytes."""
    if expected_sha256 is not None:
        need(match(expected_sha256, HEX) and hashlib.sha256(manifest_raw).hexdigest() == expected_sha256,
             "unexpected manifest digest")
    key_id = verify_blob(tool, manifest_raw, bundle, keys)
    m = check_manifest_doc(decode(manifest_raw))
    if root is not None:
        root = Path(root).absolute()
        for item in m["files"]:
            f = regular(root / item["name"])
            need(f.stat().st_size == item["size"] and sha(f) == item["sha256"], "release bytes differ: " + item["name"])
    return m, key_id


# Index -------------------------------------------------------------------------

def check_index_doc(d):
    closed(d, "index_schema sequence published_at distribution_repository releases")
    need(d["index_schema"] == INDEX_SCHEMA, "index schema")
    need(integer(d["sequence"], 1, 2**53), "index sequence")
    timestamp(d["published_at"])
    repo = d["distribution_repository"]
    need(match(repo, REPOSITORY), "distribution repository")
    releases = d["releases"]
    need(isinstance(releases, list) and len(releases) <= MAX_RELEASES, "index release count")
    seen = set()
    for r in releases:
        closed(r, "component_family component_version channel release_tag manifest_url manifest_sha256 bundle_url "
                  "status approved_at status_changed_at reason")
        need(match(r["component_family"], FAMILY) and match(r["component_version"], VERSION), "release identity")
        need(r["release_tag"] == "%s-agent-%s" % (r["component_family"], r["component_version"]), "release tag")
        need(r["release_tag"] not in seen, "duplicate release")
        seen.add(r["release_tag"])
        need(r["channel"] in CHANNELS and match(r["manifest_sha256"], HEX), "release entry")
        need(r["manifest_url"] == release_url(repo, r["release_tag"], MANIFEST)
             and r["bundle_url"] == release_url(repo, r["release_tag"], BUNDLE), "release URLs")
        need(r["status"] in STATUSES, "release status")
        timestamp(r["approved_at"])
        if r["status"] == "approved":
            need(r["status_changed_at"] is None and r["reason"] is None, "approved release with a status change")
        else:
            need(timestamp(r["status_changed_at"]) >= r["approved_at"] and match(r["reason"], REASON),
                 "withdrawn or revoked release needs a time and a reason")
        need(r["approved_at"] <= d["published_at"] and (r["status_changed_at"] or "") <= d["published_at"],
             "release time after publication")
    return d


def load_state(path):
    if path is None:
        return None
    s = decode(small(path))
    closed(s, "state_schema sequence sha256")
    need(s["state_schema"] == STATE_SCHEMA and integer(s["sequence"], 1, 2**53) and match(s["sha256"], HEX),
         "index state")
    return s


def verify_index(tool, raw, bundle, keys, state=None):
    """Signature first. Then a lower sequence, or the same one with other bytes, is refused."""
    verify_blob(tool, raw, bundle, keys)
    d = check_index_doc(decode(raw))
    digest = hashlib.sha256(raw).hexdigest()
    new_state = {"state_schema": STATE_SCHEMA, "sequence": d["sequence"], "sha256": digest}
    if state is None:
        return "ACCEPTED", d, new_state
    need(d["sequence"] >= state["sequence"], "index sequence lower than the accepted one")
    if d["sequence"] == state["sequence"]:
        need(digest == state["sha256"], "same index sequence with different contents")
        return "UNCHANGED", d, new_state
    return "ACCEPTED", d, new_state


def verify_listed(tool, index, listed_dir, keys):
    """Every release the index lists has a signed manifest whose bytes and identity match."""
    listed_dir = Path(listed_dir).absolute()
    for r in index["releases"]:
        folder = listed_dir / r["release_tag"]
        raw = small(folder / MANIFEST)
        m, _ = verify_release(tool, raw, small(folder / BUNDLE), keys, r["manifest_sha256"])
        need(all(m[k] == r[k] for k in ("component_family", "component_version", "channel", "release_tag"))
             and m["distribution"]["repository"] == index["distribution_repository"],
             "listed manifest identity differs: " + r["release_tag"])


def next_index(tool, keys, action, release_tag, listed_dir, repository, now, current=None, reason=None):
    """Build the next index from the current verified one; verify every listed release first."""
    timestamp(now)
    need(action in ("approve", "withdraw", "revoke"), "action")
    need(match(release_tag, NAME), "release tag")
    if current is None:
        need(action == "approve", "the first index can only approve a release")
        need(match(repository, REPOSITORY), "distribution repository")
        releases, sequence = [], 1
    else:
        need(current["distribution_repository"] == repository, "distribution repository changed")
        need(now >= current["published_at"], "time before the current index")
        releases = [dict(r) for r in current["releases"]]
        sequence = current["sequence"] + 1
    entry = next((r for r in releases if r["release_tag"] == release_tag), None)
    if action == "approve":
        need(reason is None, "approval takes no reason")
        need(entry is None, "release already in the index")
        need(len(releases) < MAX_RELEASES, "index full")
        folder = Path(listed_dir).absolute() / release_tag
        raw = small(folder / MANIFEST)
        m, _ = verify_release(tool, raw, small(folder / BUNDLE), keys)
        need(m["release_tag"] == release_tag and m["distribution"]["repository"] == repository,
             "manifest is not for this release")
        releases.append({"component_family": m["component_family"], "component_version": m["component_version"],
                         "channel": m["channel"], "release_tag": release_tag,
                         "manifest_url": release_url(repository, release_tag, MANIFEST),
                         "manifest_sha256": hashlib.sha256(raw).hexdigest(),
                         "bundle_url": release_url(repository, release_tag, BUNDLE),
                         "status": "approved", "approved_at": now, "status_changed_at": None, "reason": None})
    else:
        need(match(reason, REASON), "withdraw and revoke need a reason (printable ASCII, 1-200 characters)")
        need(entry is not None, "release not in the index")
        allowed = ("approved",) if action == "withdraw" else ("approved", "withdrawn")
        need(entry["status"] in allowed, "release is already " + entry["status"])
        entry.update(status="withdrawn" if action == "withdraw" else "revoked", status_changed_at=now, reason=reason)
    d = {"index_schema": INDEX_SCHEMA, "sequence": sequence, "published_at": now,
         "distribution_repository": repository, "releases": releases}
    raw = canonical(d)
    check_index_doc(decode(raw))
    verify_listed(tool, d, listed_dir, keys)
    return raw


# Command line ------------------------------------------------------------------

def emit(line):
    print(line, flush=True)


def summary(lines):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="mode", required=True)
    s = sub.add_parser("candidate-files", help="check the description digest; print the file names to download")
    s.add_argument("--candidate", type=Path, required=True)
    s.add_argument("--expected-sha256", required=True)
    s = sub.add_parser("prepare", help="check the downloaded release and write the manifest")
    s.add_argument("--release-dir", type=Path, required=True)
    s.add_argument("--expected-sha256", required=True)
    s.add_argument("--release-tag", required=True)
    s.add_argument("--release-assets", type=Path, required=True, help="JSON list of the release's asset names")
    s.add_argument("--suites", type=Path, required=True)
    s.add_argument("--distribution-repository", required=True)
    s.add_argument("--out", type=Path, required=True)
    s = sub.add_parser("sign", help="sign with the Azure Key Vault key (approval job only)")
    s.add_argument("--blob", type=Path, required=True)
    s.add_argument("--bundle-out", type=Path, required=True)
    s.add_argument("--key-ref", required=True)
    s.add_argument("--key-set", type=Path, required=True)
    s.add_argument("--cosign", type=Path, required=True)
    s = sub.add_parser("verify-release", help="verify a signed manifest, and the files when given")
    s.add_argument("--manifest", type=Path, required=True)
    s.add_argument("--bundle", type=Path, required=True)
    s.add_argument("--key-set", type=Path, required=True)
    s.add_argument("--cosign", type=Path, required=True)
    s.add_argument("--expected-manifest-sha256")
    s.add_argument("--release-dir", type=Path)
    s = sub.add_parser("listed", help="verify an index; print tag, manifest URL and bundle URL per release")
    for name in ("--index", "--bundle", "--key-set", "--cosign"):
        s.add_argument(name, type=Path, required=True)
    s = sub.add_parser("next-index", help="write the next index after verifying every listed release")
    s.add_argument("--action", choices=("approve", "withdraw", "revoke"), required=True)
    s.add_argument("--release-tag", required=True)
    s.add_argument("--listed-dir", type=Path, required=True)
    s.add_argument("--distribution-repository", required=True)
    s.add_argument("--key-set", type=Path, required=True)
    s.add_argument("--cosign", type=Path, required=True)
    s.add_argument("--current-index", type=Path)
    s.add_argument("--current-bundle", type=Path)
    s.add_argument("--reason")
    s.add_argument("--now")
    s.add_argument("--out", type=Path, required=True)
    s = sub.add_parser("verify-index", help="verify an index against the last accepted state")
    for name in ("--index", "--bundle", "--key-set", "--cosign"):
        s.add_argument(name, type=Path, required=True)
    s.add_argument("--state", type=Path)
    s.add_argument("--write-state", type=Path)
    a = p.parse_args(argv)
    try:
        if a.mode == "candidate-files":
            c = load_candidate(small(a.candidate), a.expected_sha256)
            for item in c["files"]:
                print(item["name"])
        elif a.mode == "prepare":
            need(not a.out.exists() and not a.out.is_symlink(), "output exists")
            assets = decode(small(a.release_assets))
            c, decision, raw = prepare(a.release_dir, a.expected_sha256, a.release_tag, assets, load_suites(a.suites),
                                       a.distribution_repository)
            emit("CANDIDATE_SHA256=" + a.expected_sha256)
            emit("CANDIDATE_FILES=PASS files=%d family=%s version=%s source_commit=%s suite=%s"
                 % (len(c["files"]), c["component_family"], c["component_version"], c["source_commit"],
                    c["suite"]["name"]))
            lines = ["### Candidate `%s`" % c["release_tag"], "",
                     "- Description SHA-256 (as dispatched): `%s`" % a.expected_sha256,
                     "- Source: `%s` at `%s`, %s run %d attempt %d" % (c["source_repository"], c["source_commit"],
                         c["ci"]["workflow"], c["ci"]["run_id"], c["ci"]["run_attempt"]),
                     "- Channel: `%s`; suite: `%s` (%s)" % (c["channel"], c["suite"]["name"], decision),
                     "- Published files checked: %d" % len(c["files"])]
            for f in c["files"]:
                lines.append("  - `%s` %s, %d bytes, `%s`" % (f["name"], f["role"], f["size"], f["sha256"]))
            if raw is None:
                summary(lines + ["", "**Refused:** suite `%s` is test-only. No real release can be approved with it."
                                 % c["suite"]["name"]])
                raise ValueError("suite %s is test-only: approval refused" % c["suite"]["name"])
            with a.out.open("xb") as f:
                f.write(raw)
            digest = hashlib.sha256(raw).hexdigest()
            summary(lines + ["- Manifest SHA-256: `%s`" % digest])
            emit("APPROVED_RELEASE_MANIFEST=PREPARED sha256=" + digest)
        elif a.mode == "sign":
            need(match(a.key_ref, KEY_REF), "key reference must be azurekms://<vault>.vault.azure.net/<key>/<version>")
            digest = sign_blob(a.cosign, a.blob, a.bundle_out, a.key_ref, load_key_set(a.key_set), kms_environment())
            emit("APPROVED_RELEASE_SIGN=PASS sha256=" + digest)
        elif a.mode == "verify-release":
            raw = small(a.manifest)
            m, key_id = verify_release(a.cosign, raw, small(a.bundle), load_key_set(a.key_set),
                                       a.expected_manifest_sha256, a.release_dir)
            emit("APPROVED_RELEASE_VERIFY=PASS tag=%s key=%s sha256=%s"
                 % (m["release_tag"], key_id, hashlib.sha256(raw).hexdigest()))
        elif a.mode == "listed":
            _, d, _ = verify_index(a.cosign, small(a.index), small(a.bundle), load_key_set(a.key_set))
            for r in d["releases"]:
                print("%s\t%s\t%s" % (r["release_tag"], r["manifest_url"], r["bundle_url"]))
        elif a.mode == "next-index":
            need(not a.out.exists() and not a.out.is_symlink(), "output exists")
            keys = load_key_set(a.key_set)
            current = None
            if a.current_index is not None or a.current_bundle is not None:
                need(a.current_index is not None and a.current_bundle is not None, "index and bundle go together")
                _, current, _ = verify_index(a.cosign, small(a.current_index), small(a.current_bundle), keys)
            now = a.now or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            raw = next_index(a.cosign, keys, a.action, a.release_tag, a.listed_dir, a.distribution_repository, now,
                             current, a.reason)
            with a.out.open("xb") as f:
                f.write(raw)
            d = decode(raw)
            emit("AGENT_RELEASE_INDEX=PREPARED sequence=%d releases=%d sha256=%s"
                 % (d["sequence"], len(d["releases"]), hashlib.sha256(raw).hexdigest()))
        elif a.mode == "verify-index":
            result, d, state = verify_index(a.cosign, small(a.index), small(a.bundle), load_key_set(a.key_set),
                                            load_state(a.state))
            if a.write_state is not None:
                with a.write_state.open("xb") as f:
                    f.write(canonical(state))
            emit("AGENT_RELEASE_INDEX=%s sequence=%d sha256=%s" % (result, d["sequence"], state["sha256"]))
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as e:
        p.exit(1, "APPROVED_AGENT_RELEASE=REFUSED " + str(e) + "\n")


if __name__ == "__main__":
    main(sys.argv[1:])
