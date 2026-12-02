#!/usr/bin/env bash
# Write only the pair of OCI indices assembled from this run's native proofs.
set -euo pipefail

mode=${1:?supply stage or promote}
plan=${2:?supply verified index directory}
registry=ghcr.io/concord-voice/buildkit
source_registry=ghcr.io/concord-voice/buildkit-source
release=v0.35.1-concord.1
[[ ${GITHUB_EVENT_NAME:-} == workflow_dispatch && ${GITHUB_REPOSITORY:-} == Concord-Voice/Self-Hosted ]]
[[ ${GITHUB_REF:-} == refs/heads/main && ${GITHUB_REF_PROTECTED:-} == true ]]
[[ ${GITHUB_RUN_ID:-} =~ ^[0-9]+$ && ${GITHUB_RUN_ATTEMPT:-} =~ ^[0-9]+$ ]]
[[ ${GITHUB_SHA:-} =~ ^[a-f0-9]{40}$ && ${EXPECTED_SHA:-} == "$GITHUB_SHA" ]]
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"

declare -A tags digests
tags[buildkit]=$release
tags[rootless]=$release-rootless
check_pair() {
  for variant in buildkit rootless; do
    digests[$variant]=sha256:$(sha256sum < "$plan/$variant.json" | cut -d' ' -f1)
    bash scripts/ci/check-oci-tag.sh "$registry:${tags[$variant]}" "${digests[$variant]}" >/dev/null
  done
}

assert_registry() {
  local ref=$1 expected=$2
  shift 2
  test "$(oras manifest fetch --descriptor "$@" "$ref" | jq -er '.digest')" = "$expected"
}

empty_config="$plan/anonymous.json"
printf '{"auths":{}}\n' > "$empty_config"

wait_for_public_ref() {
  local ref=$1 expected=$2 package=$3 response
  local deadline=$((SECONDS + 720))
  printf 'Anonymous acceptance expects %s at %s\n' "$expected" "$ref"
  printf 'For first publication, open Package settings for %s\n' \
    "https://github.com/orgs/Concord-Voice/packages/container/package/$package"
  while (( SECONDS < deadline )); do
    if response=$(timeout 10s oras manifest fetch --descriptor --registry-config "$empty_config" "$ref" 2>&1); then
      test "$(jq -er '.digest' <<<"$response")" = "$expected"
      return
    fi
    case "$response" in
      'Error response from registry: denied: requested access to the resource is denied') sleep 10 ;;
      *' 401 Unauthorized'*|*' 403 Forbidden'*|*"failed to find \"$ref\": $ref: not found") sleep 10 ;;
      *) printf '%s\n' "$response" >&2; return 1 ;;
    esac
  done
  printf 'Timed out waiting for public package %s at %s\n' "$package" "$expected" >&2
  return 1
}

publish_source() {
  local bundle=$1 source_layout="$plan/source-layout" ref="$source_registry:$release"
  local staging="$source_registry:run-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT-source"
  local digest created expected_blob readback
  created=$(git show -s --format=%cI "$GITHUB_SHA")
  (
    cd -- "$bundle"
    oras push --oci-layout "$source_layout:$release" \
      --artifact-type application/vnd.concord-voice.buildkit.sources.v1 \
      --annotation org.opencontainers.image.source=https://github.com/Concord-Voice/Self-Hosted \
      --annotation "org.opencontainers.image.revision=$GITHUB_SHA" \
      --annotation "org.opencontainers.image.created=$created" \
      buildkit-source.tar.gz:application/gzip SHA256SUMS:text/plain
  )
  digest=$(oras manifest fetch --oci-layout --descriptor "$source_layout:$release" | jq -er '.digest')
  [[ $digest =~ ^sha256:[a-f0-9]{64}$ ]]
  # A unique run tag creates a new private package before its stable-tag state
  # can be queried. This also leaves its candidate available for inspection.
  oras cp --from-oci-layout "$source_layout@$digest" "$staging"
  assert_registry "$staging" "$digest"
  if [[ $(bash scripts/ci/check-oci-tag.sh "$ref" "$digest") == absent ]]; then
    oras tag "$source_registry@$digest" "$release"
  fi
  assert_registry "$ref" "$digest"
  wait_for_public_ref "$ref" "$digest" buildkit-source
  expected_blob=sha256:$(sha256sum < "$bundle/buildkit-source.tar.gz" | cut -d' ' -f1)
  oras manifest fetch --registry-config "$empty_config" "$ref" | jq -e \
    --arg archive "$expected_blob" '.layers | any(.digest == $archive and .mediaType == "application/gzip")' >/dev/null
  readback="$plan/source-readback.tar.gz"
  oras blob fetch --registry-config "$empty_config" --output "$readback" "$source_registry@$expected_blob"
  test "sha256:$(sha256sum < "$readback" | cut -d' ' -f1)" = "$expected_blob"
  printf '%s@%s\n' "$ref" "$digest" > "$plan/source-ref"
  printf "Corresponding source: \`%s@%s\` (archive \`%s\`)\n" "$ref" "$digest" "$expected_blob" >> "$GITHUB_STEP_SUMMARY"
}

find_exact_sbom() {
  local subject=$1 media_type=$2 expected_blob=$3 referrers referrer matching
  referrers=$(oras discover --format json --depth 1 --artifact-type "$media_type" "$registry@$subject" |
    jq -r --arg subject "$subject" --arg media "$media_type" '
      if .digest == $subject and (.referrers | type == "array") then
        .referrers[] | select(.artifactType == $media)
        | if .digest | test("^sha256:[0-9a-f]{64}$") then .digest
          else error("invalid SBOM referrer digest") end
      else error("invalid SBOM discovery response") end
    ') || return 1
  while IFS= read -r referrer; do
    [[ -n $referrer ]] || continue
    matching=$(oras manifest fetch "$registry@$referrer" |
      jq -r --arg subject "$subject" --arg media "$media_type" --arg blob "$expected_blob" '
        if .schemaVersion == 2 and .subject.digest == $subject
          and .artifactType == $media and (.layers | type == "array") then
          ((.layers | length) == 1 and .layers[0].digest == $blob and .layers[0].mediaType == $media
            and .layers[0].annotations["org.opencontainers.image.title"] == "candidate.cdx.json")
        else error("invalid SBOM referrer manifest") end
      ') || return 1
    if [[ $matching == true ]]; then
      printf '%s\n' "$referrer"
      return
    fi
  done <<< "$referrers"
}

publish_sbom() {
  local subject=$1 folder=$2 created=$3
  local media_type=application/vnd.cyclonedx+json expected_blob referrer readback
  expected_blob=sha256:$(sha256sum < "$folder/candidate.cdx.json" | cut -d' ' -f1)
  referrer=$(find_exact_sbom "$subject" "$media_type" "$expected_blob")
  if [[ -z $referrer ]]; then
    # Retry with the same report yields the same referrer manifest digest.
    (
      cd -- "$folder"
      oras attach --artifact-type "$media_type" --annotation "org.opencontainers.image.created=$created" \
        "$registry@$subject" "candidate.cdx.json:$media_type"
    )
    referrer=$(find_exact_sbom "$subject" "$media_type" "$expected_blob")
  fi
  if [[ -z $referrer ]]; then
    printf 'Expected CycloneDX SBOM %s is not discoverable for %s\n' "$expected_blob" "$subject" >&2
    return 1
  fi
  readback=sha256:$(oras blob fetch --output - "$registry@$expected_blob" | sha256sum | cut -d' ' -f1)
  test "$readback" = "$expected_blob"
  printf 'Verified CycloneDX SBOM %s for %s (referrer %s)\n' "$expected_blob" "$subject" "$referrer"
}

case "$mode" in
  stage)
    artifacts=${3:?supply validated artifact directory}
    bundle=${4:?supply verified source bundle directory}
    publish_source "$bundle"
    source_ref=$(<"$plan/source-ref")
    for variant in buildkit rootless; do
      jq -c --arg source "$source_ref" \
        '.annotations["io.concordvoice.buildkit.corresponding-source"] = $source' \
        "$plan/$variant.json" > "$plan/$variant.source.json"
      mv -- "$plan/$variant.source.json" "$plan/$variant.json"
    done
    # Create the runtime package only after the matching source readback. The
    # unique staging tag also enables authenticated stable-tag preflight.
    first_ref="$registry:run-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT-buildkit-amd64"
    first_digest=$(jq -er '.manifests[] | select(.platform.architecture == "amd64") | .digest' "$plan/buildkit.json")
    oras cp --from-oci-layout "$artifacts/buildkit-native-$GITHUB_RUN_ATTEMPT-amd64/buildkit.tar@$first_digest" "$first_ref"
    assert_registry "$first_ref" "$first_digest"
    check_pair
    created=$(git show -s --format=%cI "$GITHUB_SHA")
    for variant in buildkit rootless; do
      for architecture in amd64 arm64; do
        folder="$artifacts/buildkit-native-$GITHUB_RUN_ATTEMPT-$architecture"
        digest=$(jq -er --arg arch "$architecture" \
          '.manifests[] | select(.platform.architecture == $arch) | .digest' "$plan/$variant.json")
        staged="$registry:run-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT-$variant-$architecture"
        if [[ $(bash scripts/ci/check-oci-tag.sh "$staged" "$digest") == absent ]]; then
          oras cp --from-oci-layout "$folder/$variant.tar@$digest" "$staged"
        fi
        assert_registry "$staged" "$digest"
        publish_sbom "$digest" "$folder/$variant" "$created"
      done
      index_digest=${digests[$variant]}
      oras manifest push "$registry@$index_digest" "$plan/$variant.json"
      assert_registry "$registry@$index_digest" "$index_digest"
      printf '%s=%s\n' "$variant" "$index_digest" >> "$GITHUB_OUTPUT"
      printf 'Staged %s index at %s@%s\n' "$variant" "$registry" "$index_digest"
    done
    wait_for_public_ref "$registry@${digests[buildkit]}" "${digests[buildkit]}" buildkit
    assert_registry "$registry@${digests[rootless]}" "${digests[rootless]}" --registry-config "$empty_config"
    ;;
  promote)
    check_pair
    source_ref=$(<"$plan/source-ref")
    assert_registry "${source_ref%@*}" "${source_ref##*@}" --registry-config "$empty_config"
    # A newly created runtime package may initially be private. Verify both
    # staged indices and all their leaves anonymously before either stable tag.
    for variant in buildkit rootless; do
      index_digest=${digests[$variant]}
      assert_registry "$registry@$index_digest" "$index_digest" --registry-config "$empty_config"
      mapfile -t leaves < <(jq -er '.manifests[].digest' "$plan/$variant.json")
      test "${#leaves[@]}" = 2
      for leaf in "${leaves[@]}"; do
        assert_registry "$registry@$leaf" "$leaf" --registry-config "$empty_config"
      done
    done
    for variant in buildkit rootless; do
      ref="$registry:${tags[$variant]}"
      index_digest=${digests[$variant]}
      if [[ $(bash scripts/ci/check-oci-tag.sh "$ref" "$index_digest") == absent ]]; then
        oras tag "$registry@$index_digest" "${tags[$variant]}"
      fi
      assert_registry "$ref" "$index_digest" --registry-config "$empty_config"
      printf -- "- \`%s@%s\`\n" "$ref" "$index_digest" >> "$GITHUB_STEP_SUMMARY"
      jq -r '.manifests[] | "  - `linux/\(.platform.architecture)` `\(.digest)`"' "$plan/$variant.json" >> "$GITHUB_STEP_SUMMARY"
    done
    ;;
  *)
    exit 2
    ;;
esac
