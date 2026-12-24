#!/usr/bin/env bash
set -euo pipefail

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
python3 -B "$test_dir/test_selfhost_release_admission.py"
python3 -B "$test_dir/test_selfhost_acceptance.py" AttestedBundleAcceptanceTests \
  UpgradeAcceptanceTests ReleaseUpgradeLaneTests
