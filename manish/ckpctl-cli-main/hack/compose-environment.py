#!/usr/bin/env python3
"""Compose <name>.json with <name>.settings.json, exactly as cluster-deploy.yaml does.

The workflow reads the machine file, applies every key from the settings file over
the top, and hands the result to ckpctl. Settings win: <name>.json is generated
from whatever provisions the machines and is authoritative about them, while the
settings file is the hand-edited decision, and a decision that loses to a
generated file is not a decision.

This exists so running by hand cannot drift from the pipeline. The README used to
print a one-line python snippet instead, and that snippet did NOT implement the
machine-list refusal the workflow enforces — so a stale `masters` pasted into a
settings file was refused in CI and silently accepted by hand, which is the worse
way round. Reported in review.

    hack/compose-environment.py environments/dev.json environments/dev.settings.json out.json
    ckpctl deploy --cluster-config out.json
"""

import json
import os
import sys

# Kept in step with MACHINE_LIST in .github/workflows/cluster-deploy.yaml and
# with TestCommittedEnvironmentFilesComposeCleanly. Deliberately NOT vip or
# a decision, and the generator cannot produce it.
MACHINE_LIST = ("masters", "workers")


def strip_comments(value):
    """Drop _-prefixed keys at every level, not just the top."""
    if isinstance(value, dict):
        return {k: strip_comments(v) for k, v in value.items() if not k.startswith("_")}
    if isinstance(value, list):
        return [strip_comments(v) for v in value]
    return value


def resolve_addon_values(merged, machines_path):
    """Make every relative addon_values path absolute, against the committed file.

    A path in an environment file means "beside this file" — that is where the
    committed values live. Composing moves the config to a temporary directory,
    so a relative path composed as-is now points somewhere else entirely, and the
    add-on installs with catalog defaults instead of the site values. Nothing
    reports that; the cluster just comes up configured for the wrong site.
    Reported in review.
    """
    vals = merged.get("addon_values") or {}
    if not isinstance(vals, dict):
        return
    base = os.path.dirname(os.path.abspath(machines_path))
    for name, path in vals.items():
        if path and not os.path.isabs(path):
            vals[name] = os.path.join(base, path)


def compose(machines_path, settings_path):
    with open(machines_path) as f:
        merged = json.load(f)
    with open(settings_path) as f:
        settings = json.load(f)

    # CASE-INSENSITIVELY, because that is how the consumer matches. Go's
    # encoding/json maps object keys to struct fields without regard to case, so
    # a settings file naming "Masters" or "WORKERS" sailed past an exact-match
    # guard, was merged alongside the generated lowercase key, and could replace
    # the machine list ckpctl actually decodes — the precise outcome this guard
    # exists to prevent. Reported in review.
    lowered = {k.lower(): k for k in settings}
    bad = sorted(lowered[k] for k in MACHINE_LIST if k in lowered)
    if bad:
        raise SystemExit(
            "%s names %s, which is the MACHINE LIST.\n"
            "That comes from %s, generated from whatever provisions the machines.\n"
            "Remove it — a stale copy here would silently target the wrong hosts.\n"
            "Decisions about the cluster -- the Kubernetes version, the network, the VIP -- DO belong there."
            % (settings_path, ", ".join(bad), machines_path)
        )

    overridden = sorted(
        k for k in settings if not k.startswith("_") and k in merged and merged[k] != settings[k]
    )
    merged.update({k: v for k, v in settings.items() if not k.startswith("_")})

    # BOTH sides, at EVERY level. Only the settings file was filtered, so the
    # machine file's own _comment, _kube_vip_comment and _vip_comment reached the
    # composed config and were handed to ckpctl; filtering only the top level then
    # left a _comment inside a machine entry doing the same thing. Harmless today
    # because encoding/json ignores unknown fields, and exactly the kind of thing
    # that stops being harmless the first time something validates its input
    # strictly — which TestEveryCommittedEnvironmentKeyIsOneCkpctlReads now does.
    # Reported in review.
    merged = strip_comments(merged)
    resolve_addon_values(merged, machines_path)
    return merged, overridden


def main(argv):
    if len(argv) != 4:
        raise SystemExit("usage: compose-environment.py <name>.json <name>.settings.json <out>.json")
    merged, overridden = compose(argv[1], argv[2])
    with open(argv[3], "w") as f:
        json.dump(merged, f, indent=2)
        f.write("\n")
    if overridden:
        print("settings override: " + ", ".join(overridden))
    print("wrote " + argv[3])


if __name__ == "__main__":
    main(sys.argv)
