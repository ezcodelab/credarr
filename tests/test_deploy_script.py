"""The apps pin travels as a branch PR, never as a push to protected main.

`make ship` once built and pushed an image and then failed at
`git push origin main` into homelab-applications, leaving the stack on the old
image while the driver reported a failure at the last step. These scans are
cheap and catch the obvious regression.

The pin is a branch PR merged by the apps gate. This script verifies it by
content on origin/main, so a squash or merge landing both count and no merge
token is needed.
"""

from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "deploy-gitea"
TEXT = SCRIPT.read_text(encoding="utf-8")


def test_pin_uses_a_branch_pr_and_not_a_push_to_main():
    assert "refs/heads/$topic" in TEXT
    assert "refs/for" not in TEXT
    assert "push origin main" not in TEXT
    assert "reset --hard" not in TEXT


def test_pin_is_verified_by_content_on_origin_main():
    # The local file alone is how a stale, unmerged pin commit read as success.
    assert "origin/main:compose/credarr/compose.yaml" in TEXT
    assert "origin/main:compose/credarr-agent/compose.yaml" in TEXT


def test_pin_pr_is_opened_with_gt():
    assert "gt pr create" in TEXT
    assert "--repo" in TEXT
    assert "--base main" in TEXT


def test_gate_owns_the_merge():
    # The base-controlled gate merges; the script must not, and needs no token.
    assert "merge_when_checks_succeed" not in TEXT
    assert "/merge" not in TEXT
    assert "GITEA_TOKEN" not in TEXT
