#!/usr/bin/env bash
# Steps of the approval workflow (ADR-0074). Run from the repository root by
# .github/workflows/approve-agent-release.yml; one subcommand per step.
# Builds nothing and never reads the private source repository: it downloads
# what is published here and lets approved-agent-release.py check it.
#
# Inputs (environment): ACTION, TAG, CANDIDATE_SHA256, REASON, WORK, and the
# GitHub variables GITHUB_REPOSITORY, GITHUB_REF, GITHUB_STEP_SUMMARY, GH_TOKEN.
set -euo pipefail
# Byte ranges in the input checks below must not depend on the runner's locale.
export LC_ALL=C

TOOL=approval/approved-agent-release.py
SUITES=approval/release-suites.json
KEYS=approval/release-keys/key-set.json
BRANCH=release-index
INDEX=agent-release-index.json
INDEX_BUNDLE=agent-release-index.sigstore.json
COSIGN_URL=https://github.com/sigstore/cosign/releases/download/v3.1.3/cosign-linux-amd64
COSIGN_SHA256=4629c757b7618056f8ddd7e2625ae9fdd94c0372a65049520bc7d9df9efc7f71

fail() { echo "APPROVAL=REFUSED $*" >&2; exit 1; }
tool() { python3 -I "$TOOL" "$@"; }
remote() { printf 'https://github.com/%s.git' "$GITHUB_REPOSITORY"; }
download() { curl -fsSL --proto '=https' --tlsv1.2 --retry 4 --retry-delay 3 --max-time 600 -o "$2" "$1"; }
asset_url() { printf 'https://github.com/%s/releases/download/%s/%s' "$GITHUB_REPOSITORY" "$TAG" "$1"; }
need_keys() { [[ -s "$KEYS" ]] || fail "no approval key is pinned yet ($KEYS): see README.md, one-time setup"; }

inputs() {
  [[ "$GITHUB_REF" == refs/heads/main ]] || fail "run from main only"
  [[ "$TAG" =~ ^[a-z][a-z0-9_]{2,31}-agent-[0-9A-Za-z.-]{5,100}$ ]] || fail "invalid release tag"
  case "$ACTION" in
    approve)
      # Exact comparison later; no trimming or case folding of the pasted value.
      [[ "$CANDIDATE_SHA256" =~ ^[0-9a-f]{64}$ ]] ||
        fail "candidate_sha256 must be exactly the 64 lowercase hex characters shown in the private run summary"
      [[ -z "$REASON" ]] || fail "approve takes no reason" ;;
    withdraw|revoke)
      [[ -z "$CANDIDATE_SHA256" ]] || fail "$ACTION takes no candidate_sha256"
      [[ "$REASON" =~ ^[\ -~]{1,200}$ ]] || fail "$ACTION needs a reason: printable ASCII, 1-200 characters" ;;
    *) fail "unknown action" ;;
  esac
  mkdir -m 700 -p "$WORK"
  echo "APPROVAL_INPUTS=PASS action=$ACTION tag=$TAG"
}

cosign() {
  download "$COSIGN_URL" "$WORK/cosign"
  printf '%s  %s\n' "$COSIGN_SHA256" "$WORK/cosign" | sha256sum -c - >/dev/null
  chmod 0755 "$WORK/cosign"
  echo "COSIGN=PINNED v3.1.3"
}

# Download the published candidate and every file it lists, then check them.
candidate() {
  local dir="$WORK/release" name
  rm -rf "$dir" "$WORK/component-release.json" "$WORK/release.json" "$WORK/assets.json" "$WORK/files.txt"
  mkdir -m 700 "$dir"
  gh api "repos/$GITHUB_REPOSITORY/releases/tags/$TAG" > "$WORK/release.json" ||
    fail "no published release $TAG"
  python3 -I - "$WORK/release.json" "$TAG" "$WORK/assets.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
if r.get("draft") is not False or r.get("tag_name") != sys.argv[2]:
    sys.exit("APPROVAL=REFUSED release is not published under this tag")
json.dump([a["name"] for a in r.get("assets", [])], open(sys.argv[3], "x"))
PY
  download "$(asset_url release-candidate.json)" "$dir/release-candidate.json"
  tool candidate-files --candidate "$dir/release-candidate.json" --expected-sha256 "$CANDIDATE_SHA256" > "$WORK/files.txt"
  while IFS= read -r name; do
    download "$(asset_url "$name")" "$dir/$name"
  done < "$WORK/files.txt"
  tool prepare --release-dir "$dir" --expected-sha256 "$CANDIDATE_SHA256" --release-tag "$TAG" \
    --release-assets "$WORK/assets.json" --suites "$SUITES" --distribution-repository "$GITHUB_REPOSITORY" \
    --out "$WORK/component-release.json"
}

# Fetch the current index (if any) and every manifest it lists.
index() {
  local rc=0 tag manifest bundle
  rm -rf "$WORK/index" "$WORK/listed" "$WORK/state.json"
  mkdir -m 700 "$WORK/listed"
  git ls-remote --exit-code --heads "$(remote)" "$BRANCH" >/dev/null || rc=$?
  case "$rc" in
    0) ;;
    2) echo "AGENT_RELEASE_INDEX=NONE (the first approval writes sequence 1)"; return 0 ;;
    *) fail "cannot read branch $BRANCH" ;;
  esac
  need_keys
  git clone --quiet --depth 1 --single-branch --branch "$BRANCH" "$(remote)" "$WORK/index"
  tool verify-index --index "$WORK/index/$INDEX" --bundle "$WORK/index/$INDEX_BUNDLE" --key-set "$KEYS" \
    --cosign "$WORK/cosign" --write-state "$WORK/state.json"
  tool listed --index "$WORK/index/$INDEX" --bundle "$WORK/index/$INDEX_BUNDLE" --key-set "$KEYS" \
    --cosign "$WORK/cosign" > "$WORK/listed.tsv"
  while IFS=$'\t' read -r tag manifest bundle; do
    mkdir -m 700 "$WORK/listed/$tag"
    download "$manifest" "$WORK/listed/$tag/component-release.json"
    download "$bundle" "$WORK/listed/$tag/component-release.sigstore.json"
  done < "$WORK/listed.tsv"
}

current_args() {
  if [[ -d "$WORK/index" ]]; then
    printf '%s\n' --current-index "$WORK/index/$INDEX" --current-bundle "$WORK/index/$INDEX_BUNDLE"
  fi
}

# Verify job: show what would change; sign nothing.
plan() {
  local args=()
  if [[ "$ACTION" == approve ]]; then
    if [[ -f "$WORK/listed.tsv" ]] && cut -f1 "$WORK/listed.tsv" | grep -qxF "$TAG"; then
      fail "$TAG is already in the index"
    fi
    echo "AGENT_RELEASE_INDEX=PLAN approve $TAG"
    return 0
  fi
  [[ -d "$WORK/index" ]] || fail "there is no index yet"
  need_keys
  mapfile -t args < <(current_args)
  rm -f "$WORK/planned-index.json"
  tool next-index --action "$ACTION" --release-tag "$TAG" --reason "$REASON" --listed-dir "$WORK/listed" \
    --distribution-repository "$GITHUB_REPOSITORY" --key-set "$KEYS" --cosign "$WORK/cosign" \
    "${args[@]}" --out "$WORK/planned-index.json"
  printf '### %s `%s`\n\n- Reason: %s\n' "$ACTION" "$TAG" "$REASON" >> "$GITHUB_STEP_SUMMARY"
}

oidc_token() {
  # A fresh GitHub OIDC token for Azure workload identity, read by Cosign only.
  [[ -n "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ]] || fail "no OIDC token permission"
  (umask 077; curl -fsS --proto '=https' -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
    "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=api://AzureADTokenExchange" |
    python3 -I -c 'import json,sys; sys.stdout.write(json.load(sys.stdin)["value"])' > "$WORK/azure-oidc.tmp")
  mv -f "$WORK/azure-oidc.tmp" "$WORK/azure-oidc"
  export AZURE_FEDERATED_TOKEN_FILE="$WORK/azure-oidc"
}

sign() {
  oidc_token
  tool sign --blob "$1" --bundle-out "$2" --key-ref "$AGENT_RELEASE_KMS_KEY" --key-set "$KEYS" --cosign "$WORK/cosign"
}

# Approval job: sign the manifest once and attach it to the release.
manifest() {
  local digest published="$WORK/published"
  need_keys
  digest=$(sha256sum "$WORK/component-release.json" | cut -d' ' -f1)
  [[ "$digest" == "$EXPECTED_MANIFEST_SHA256" ]] || fail "manifest differs from the one the verify job showed"
  rm -rf "$published"
  mkdir -m 700 "$published"
  if python3 -I -c 'import json,sys; sys.exit(0 if "component-release.json" in json.load(open(sys.argv[1])) else 1)' \
      "$WORK/assets.json"; then
    # An earlier run signed and attached it: reuse it only if it is the same manifest.
    download "$(asset_url component-release.json)" "$published/component-release.json"
    cmp -s "$published/component-release.json" "$WORK/component-release.json" ||
      fail "the release already holds a different approved manifest"
    echo "APPROVED_RELEASE_MANIFEST=ALREADY_ATTACHED"
  else
    sign "$WORK/component-release.json" "$WORK/component-release.sigstore.json"
    gh release upload "$TAG" "$WORK/component-release.json" "$WORK/component-release.sigstore.json" \
      --repo "$GITHUB_REPOSITORY"
  fi
}

# Approval job: check the attached (published) manifest, then write, sign and push the next index.
publish() {
  local args=() next="$WORK/next" seq
  need_keys
  index
  if [[ "$ACTION" == approve ]]; then
    mkdir -m 700 "$WORK/listed/$TAG"
    download "$(asset_url component-release.json)" "$WORK/listed/$TAG/component-release.json"
    download "$(asset_url component-release.sigstore.json)" "$WORK/listed/$TAG/component-release.sigstore.json"
    tool verify-release --manifest "$WORK/listed/$TAG/component-release.json" \
      --bundle "$WORK/listed/$TAG/component-release.sigstore.json" --key-set "$KEYS" --cosign "$WORK/cosign" \
      --expected-manifest-sha256 "$EXPECTED_MANIFEST_SHA256" --release-dir "$WORK/release"
    args=(--release-tag "$TAG")
  else
    [[ -d "$WORK/index" ]] || fail "there is no index yet"
    args=(--release-tag "$TAG" --reason "$REASON")
  fi
  mapfile -t -O "${#args[@]}" args < <(current_args)
  rm -rf "$next"
  mkdir -m 700 "$next"
  tool next-index --action "$ACTION" "${args[@]}" --listed-dir "$WORK/listed" \
    --distribution-repository "$GITHUB_REPOSITORY" --key-set "$KEYS" --cosign "$WORK/cosign" --out "$next/$INDEX"
  sign "$next/$INDEX" "$next/$INDEX_BUNDLE"
  if [[ -f "$WORK/state.json" ]]; then
    tool verify-index --index "$next/$INDEX" --bundle "$next/$INDEX_BUNDLE" --key-set "$KEYS" \
      --cosign "$WORK/cosign" --state "$WORK/state.json"
  else
    tool verify-index --index "$next/$INDEX" --bundle "$next/$INDEX_BUNDLE" --key-set "$KEYS" --cosign "$WORK/cosign"
  fi
  if [[ ! -d "$WORK/index" ]]; then
    git init --quiet --initial-branch "$BRANCH" "$WORK/index"
    git -C "$WORK/index" remote add origin "$(remote)"
  fi
  cp "$next/$INDEX" "$next/$INDEX_BUNDLE" "$WORK/index/"
  seq=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["sequence"])' "$next/$INDEX")
  gh auth setup-git
  git -C "$WORK/index" add "$INDEX" "$INDEX_BUNDLE"
  git -C "$WORK/index" -c user.name="github-actions[bot]" \
    -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
    commit --quiet -m "Index $seq: $ACTION $TAG"
  # Never forced: if the branch moved since it was read, the push is refused.
  git -C "$WORK/index" push --quiet origin "HEAD:refs/heads/$BRANCH" ||
    fail "branch $BRANCH moved or is protected; nothing was published, start the run again"
  printf '### Index %s published\n\n- %s `%s`\n- Index SHA-256: `%s`\n' "$seq" "$ACTION" "$TAG" \
    "$(sha256sum "$next/$INDEX" | cut -d' ' -f1)" >> "$GITHUB_STEP_SUMMARY"
  echo "AGENT_RELEASE_INDEX=PUBLISHED sequence=$seq"
}

case "${1:-}" in
  inputs|cosign|candidate|index|plan|manifest|publish) "$1" ;;
  *) fail "usage: approve.sh inputs|cosign|candidate|index|plan|manifest|publish" ;;
esac
