import os
import time
import hashlib
import json
import tempfile
import subprocess

from kubernetes import client, config, watch
from kubernetes.client.rest import ApiException


NAMESPACE = os.environ.get("WATCH_NAMESPACE", "kubernetes-tuning")
APP_LABEL = "kubernetes-tuning"


def log(message):
    print(f"[k8s-tuning-operator] {message}", flush=True)


def load_kubernetes():
    try:
        config.load_incluster_config()
        log("Using in-cluster Kubernetes configuration")
    except Exception:
        config.load_kube_config()
        log("Using kubeconfig configuration")


def get_sysctl(node_tuning):
    """
    Always return a dictionary.

    Important:
    Do NOT use truthiness checks on sysctl values.
    '0' is a valid value and must never be treated as false.
    """
    spec = node_tuning.get("spec", {})
    sysctl = spec.get("sysctl")

    if sysctl is None:
        return {}

    if not isinstance(sysctl, dict):
        log(f"WARNING: invalid sysctl value: {sysctl}")
        return {}

    result = {}

    for key, value in sysctl.items():
        if value is None:
            continue

        # Preserve zero exactly.
        result[str(key)] = str(value)

    return result


def config_hash(profile, sysctl):
    data = {
        "profile": str(profile),
        "sysctl": {
            str(k): str(v)
            for k, v in sorted(sysctl.items())
        },
    }

    encoded = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()

    return hashlib.sha256(encoded).hexdigest()[:16]


def find_matching_nodes(core_api, node_selector):
    nodes = core_api.list_node().items

    matches = []

    for node in nodes:
        labels = node.metadata.labels or {}

        matched = True

        for key, expected_value in node_selector.items():
            actual_value = labels.get(key)

            if expected_value == "":
                if key not in labels:
                    matched = False
                    break
            elif actual_value != expected_value:
                matched = False
                break

        if matched:
            matches.append(node.metadata.name)

    return matches


def generate_tuned_conf(profile, sysctl):
    lines = [
        "[main]",
        "summary=Kubernetes OS Tuning",
        "include=throughput-performance",
        "",
        "[cpu]",
        "governor=performance",
        "",
        "[sysctl]",
    ]

    # Important:
    # Do not do "if value:" here.
    # "0" must be written to tuned.conf.
    for key in sorted(sysctl):
        value = str(sysctl[key])
        lines.append(f"{key} = {value}")

    lines.append("")

    return "\n".join(lines)


def create_configmap(core_api, name, profile, sysctl):
    namespace = NAMESPACE
    cm_name = f"nodetuning-{name}"

    tuned_conf = generate_tuned_conf(profile, sysctl)

    body = client.V1ConfigMap(
        metadata=client.V1ObjectMeta(
            name=cm_name,
            namespace=namespace,
            labels={
                "app": APP_LABEL,
                "nodetuning": name,
            },
        ),
        data={
            "tuned.conf": tuned_conf,
            "profile": profile,
        },
    )

    try:
        core_api.create_namespaced_config_map(
            namespace=namespace,
            body=body,
        )
        log(f"Created ConfigMap {cm_name}")

    except ApiException as e:
        if e.status == 409:
            core_api.replace_namespaced_config_map(
                name=cm_name,
                namespace=namespace,
                body=body,
            )
            log(f"Updated ConfigMap {cm_name}")
        else:
            raise


def daemonset_body(name, profile, node_selector, sysctl, hash_value):
    ds_name = f"tuned-{name}"

    tuned_conf = generate_tuned_conf(profile, sysctl)

    container_command = [
        "/bin/bash",
        "-c",
        r"""
set -e

echo "[tuned-applier] Starting"
echo "[tuned-applier] Profile: ${PROFILE}"
echo "[tuned-applier] Config hash: ${CONFIG_HASH}"

HOST=/host

mkdir -p "${HOST}/etc/tuned/${PROFILE}"

cat > "${HOST}/etc/tuned/${PROFILE}/tuned.conf" <<'TUNED_EOF'
__TUNED_CONF__
TUNED_EOF

echo "[tuned-applier] TuneD profile created"

if chroot "${HOST}" systemctl is-enabled tuned >/dev/null 2>&1; then
    echo "[tuned-applier] tuned service already enabled"
else
    echo "[tuned-applier] Enabling tuned service"
    chroot "${HOST}" systemctl enable tuned || true
fi

echo "[tuned-applier] Restarting TuneD to load new profile"
chroot "${HOST}" systemctl restart tuned

echo "[tuned-applier] Applying profile"
chroot "${HOST}" tuned-adm profile "${PROFILE}"

echo "[tuned-applier] Active profile:"
chroot "${HOST}" tuned-adm active

echo "[tuned-applier] Checking ip_forward:"
chroot "${HOST}" sysctl net.ipv4.ip_forward || true

echo "[tuned-applier] Configuration applied"

# Keep the pod alive.
while true; do
    sleep 3600
done
""".replace("__TUNED_CONF__", tuned_conf),

    ]

    env = [
        client.V1EnvVar(
            name="PROFILE",
            value=profile,
        ),
        client.V1EnvVar(
            name="CONFIG_HASH",
            value=hash_value,
        ),
    ]

    volume_mounts = [
        client.V1VolumeMount(
            name="host-root",
            mount_path="/host",
        ),
    ]

    volumes = [
        client.V1Volume(
            name="host-root",
            host_path=client.V1HostPathVolumeSource(
                path="/",
            ),
        ),
    ]

    container = client.V1Container(
        name="tuned-applier",
        image="ubuntu:24.04",
        image_pull_policy="IfNotPresent",
        command=container_command,
        env=env,
        security_context=client.V1SecurityContext(
            privileged=True,
        ),
        volume_mounts=volume_mounts,
    )

    pod_spec = client.V1PodSpec(
        host_network=True,
        host_pid=True,
        host_ipc=True,
        containers=[container],
        volumes=volumes,
        tolerations=[
            client.V1Toleration(
                operator="Exists",
            )
        ],
        restart_policy="Always",
    )

    template = client.V1PodTemplateSpec(
        metadata=client.V1ObjectMeta(
            labels={
                "app": APP_LABEL,
                "nodetuning": name,
            },
            annotations={
                "tuning.ckp.local/config-hash": hash_value,
            },
        ),
        spec=pod_spec,
    )

    return client.V1DaemonSet(
        metadata=client.V1ObjectMeta(
            name=ds_name,
            namespace=NAMESPACE,
            labels={
                "app": APP_LABEL,
                "nodetuning": name,
            },
        ),
        spec=client.V1DaemonSetSpec(
            selector=client.V1LabelSelector(
                match_labels={
                    "app": APP_LABEL,
                    "nodetuning": name,
                }
            ),
            update_strategy=client.V1DaemonSetUpdateStrategy(
                type="RollingUpdate",
                rolling_update=client.V1RollingUpdateDaemonSet(
                    max_unavailable=1,
                ),
            ),
            template=template,
        ),
    )


def create_or_update_daemonset(
    apps_api,
    name,
    profile,
    node_selector,
    sysctl,
):
    ds_name = f"tuned-{name}"

    hash_value = config_hash(profile, sysctl)

    body = daemonset_body(
        name=name,
        profile=profile,
        node_selector=node_selector,
        sysctl=sysctl,
        hash_value=hash_value,
    )

    try:
        existing = apps_api.read_namespaced_daemon_set(
            name=ds_name,
            namespace=NAMESPACE,
        )

        existing_hash = (
            (existing.spec.template.metadata.annotations or {})
            .get("tuning.ckp.local/config-hash")
        )

        if existing_hash == hash_value:
            log(
                f"DaemonSet {ds_name} already current "
                f"hash={hash_value}"
            )
            return

        body.metadata.resource_version = existing.metadata.resource_version

        apps_api.replace_namespaced_daemon_set(
            name=ds_name,
            namespace=NAMESPACE,
            body=body,
        )

        log(
            f"Updated DaemonSet {ds_name} "
            f"hash={hash_value}"
        )

    except ApiException as e:
        if e.status == 404:
            apps_api.create_namespaced_daemon_set(
                namespace=NAMESPACE,
                body=body,
            )

            log(
                f"Created DaemonSet {ds_name} "
                f"hash={hash_value}"
            )
        else:
            raise


def process_nodetuning(custom_obj, core_api, apps_api):
    metadata = custom_obj.get("metadata", {})
    spec = custom_obj.get("spec", {})

    name = metadata.get("name")
    profile = spec.get("profile", "")
    node_selector = spec.get("nodeSelector", {}) or {}

    # IMPORTANT:
    # sysctl value "0" is preserved.
    sysctl = get_sysctl(custom_obj)

    log(
        f"Processing {name} "
        f"profile={profile} "
        f"nodeSelector={node_selector}"
    )

    log(f"sysctl={sysctl}")

    matching_nodes = find_matching_nodes(
        core_api,
        node_selector,
    )

    log(f"Matching nodes: {matching_nodes}")

    create_configmap(
        core_api,
        name,
        profile,
        sysctl,
    )

    create_or_update_daemonset(
        apps_api,
        name,
        profile,
        node_selector,
        sysctl,
    )


def main():
    load_kubernetes()

    core_api = client.CoreV1Api()
    apps_api = client.AppsV1Api()
    custom_api = client.CustomObjectsApi()

    group = "tuning.ckp.local"
    version = "v1alpha1"
    plural = "nodetunings"

    log("Starting...")
    log("Processing existing NodeTuning resources...")

    try:
        result = custom_api.list_cluster_custom_object(
            group=group,
            version=version,
            plural=plural,
        )

        for item in result.get("items", []):
            try:
                process_nodetuning(
                    item,
                    core_api,
                    apps_api,
                )
            except Exception as e:
                log(
                    f"Error processing "
                    f"{item.get('metadata', {}).get('name')}: {e}"
                )

    except Exception as e:
        log(f"Error listing NodeTuning resources: {e}")

    log("Watching NodeTuning resources...")

    while True:
        try:
            w = watch.Watch()

            stream = w.stream(
                custom_api.list_cluster_custom_object,
                group=group,
                version=version,
                plural=plural,
                timeout_seconds=300,
            )

            for event in stream:
                event_type = event.get("type")
                obj = event.get("object", {})

                name = (
                    obj.get("metadata", {})
                    .get("name", "unknown")
                )

                log(
                    f"event={event_type} "
                    f"name={name}"
                )

                if event_type in ("ADDED", "MODIFIED"):
                    try:
                        process_nodetuning(
                            obj,
                            core_api,
                            apps_api,
                        )
                    except Exception as e:
                        log(
                            f"Error processing "
                            f"{name}: {e}"
                        )

        except Exception as e:
            log(f"Watch error: {e}")
            time.sleep(5)


if __name__ == "__main__":
    main()
