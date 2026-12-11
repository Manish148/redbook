import os
import time
import json
import hashlib

from kubernetes import client, config, watch
from kubernetes.client.rest import ApiException


NAMESPACE = os.environ.get(
    "WATCH_NAMESPACE",
    "kubernetes-tuning"
)


def get_sysctl(spec):
    values = spec.get("sysctl", {})
    return {
        str(k): str(v)
        for k, v in values.items()
    }


def get_script(spec):
    return spec.get("script", "")


def generate_tuned_conf(profile, sysctl):
    lines = [
        "[main]",
        "summary=Kubernetes Node OS Tuning",
        "include=throughput-performance",
        "",
        "[cpu]",
        "governor=performance",
        "",
        "[vm]",
        "swappiness=0",
        "",
        "[sysctl]",
    ]

    for key, value in sysctl.items():
        lines.append(
            f"{key} = {value}"
        )

    return "\n".join(lines) + "\n"


def generate_script(script):
    if not script.strip():
        return """#!/bin/bash
exit 0
"""

    return script.rstrip() + "\n"


def config_hash(
    profile,
    sysctl,
    script,
    node_selector
):
    data = {
        "profile": profile,
        "sysctl": sysctl,
        "script": script,
        "nodeSelector": node_selector,
    }

    return hashlib.sha256(
        json.dumps(
            data,
            sort_keys=True
        ).encode()
    ).hexdigest()[:10]


def daemonset_body(
    daemonset_name,
    profile,
    sysctl,
    script,
    node_selector
):
    tuned_conf = generate_tuned_conf(
        profile,
        sysctl
    )

    script_content = generate_script(
        script
    )

    daemon_script = f"""
set -e

PROFILE="{profile}"

PROFILE_DIR="/host/etc/tuned/$PROFILE"

mkdir -p "$PROFILE_DIR"

cat > "$PROFILE_DIR/tuned.conf" <<'TUNED_CONF_EOF'
{tuned_conf}
TUNED_CONF_EOF

cat > "$PROFILE_DIR/script.sh" <<'SCRIPT_EOF'
{script_content}
SCRIPT_EOF

chmod +x "$PROFILE_DIR/script.sh"

echo "[tuned-applier] Executing OS prerequisite script..."

chroot /host /bin/bash "/etc/tuned/$PROFILE/script.sh"

echo "[tuned-applier] Enabling TuneD..."

chroot /host systemctl enable tuned

echo "[tuned-applier] Restarting TuneD..."

chroot /host systemctl restart tuned

sleep 3

echo "[tuned-applier] Activating TuneD profile..."

chroot /host tuned-adm profile "$PROFILE" || true

echo "[tuned-applier] TuneD configuration completed."

sleep infinity
"""

    selector_label = (
        "app.kubernetes.io/name="
        + daemonset_name
    )

    return client.V1DaemonSet(
        metadata=client.V1ObjectMeta(
            name=daemonset_name,
            namespace=NAMESPACE,
            labels={
                "app": "kubernetes-tuning",
                "tuning.ckp.local/profile": profile,
            },
        ),

        spec=client.V1DaemonSetSpec(

            selector=client.V1LabelSelector(
                match_labels={
                    "app": "kubernetes-tuning",
                    "tuning.ckp.local/daemonset":
                        daemonset_name,
                }
            ),

            template=client.V1PodTemplateSpec(

                metadata=client.V1ObjectMeta(
                    labels={
                        "app": "kubernetes-tuning",
                        "tuning.ckp.local/daemonset":
                            daemonset_name,
                    }
                ),

                spec=client.V1PodSpec(

                    host_network=True,
                    host_pid=True,
                    host_ipc=True,

                    node_selector=node_selector,

                    tolerations=[
                        client.V1Toleration(
                            operator="Exists"
                        )
                    ],

                    containers=[

                        client.V1Container(

                            name="tuned-applier",

                            image="ubuntu:24.04",

                            security_context=
                                client.V1SecurityContext(
                                    privileged=True
                                ),

                            command=[
                                "/bin/bash",
                                "-c"
                            ],

                            args=[
                                daemon_script
                            ],

                            volume_mounts=[

                                client.V1VolumeMount(
                                    name="host-root",
                                    mount_path="/host"
                                )
                            ],
                        )
                    ],

                    volumes=[

                        client.V1Volume(

                            name="host-root",

                            host_path=
                                client.V1HostPathVolumeSource(
                                    path="/"
                                )
                        )
                    ],
                )
            )
        )
    )


def reconcile(nt):

    api = client.AppsV1Api()

    metadata = nt.get(
        "metadata",
        {}
    )

    nt_name = metadata.get(
        "name",
        "unknown"
    )

    spec = nt.get(
        "spec",
        {}
    )

    profile = spec.get(
        "profile",
        "kubernetes-worker"
    )

    node_selector = spec.get(
        "nodeSelector",
        {
            "node-role.kubernetes.io/worker":
                "worker"
        }
    )

    sysctl = get_sysctl(
        spec
    )

    script = get_script(
        spec
    )

    #
    # Create a unique DaemonSet for each
    # NodeTuning resource.
    #
    # Example:
    #
    # master-tuning -> tuned-master-tuning
    # worker-tuning -> tuned-worker-tuning
    #

    daemonset_name = (
        f"tuned-{nt_name}"
    )

    body = daemonset_body(
        daemonset_name,
        profile,
        sysctl,
        script,
        node_selector
    )

    body.spec.template.metadata.annotations = {

        "tuning.ckp.local/config-hash":
            config_hash(
                profile,
                sysctl,
                script,
                node_selector
            )
    }

    try:

        existing = api.read_namespaced_daemon_set(
            daemonset_name,
            NAMESPACE
        )

        body.metadata.resource_version = (
            existing.metadata.resource_version
        )

        api.replace_namespaced_daemon_set(
            daemonset_name,
            NAMESPACE,
            body
        )

        print(
            f"DaemonSet updated: "
            f"{daemonset_name}",
            flush=True
        )

    except ApiException as e:

        if e.status == 404:

            api.create_namespaced_daemon_set(
                NAMESPACE,
                body
            )

            print(
                f"DaemonSet created: "
                f"{daemonset_name}",
                flush=True
            )

        else:

            raise


def main():

    config.load_incluster_config()

    api = client.CustomObjectsApi()

    w = watch.Watch()

    while True:

        try:

            stream = w.stream(

                api.list_cluster_custom_object,

                "tuning.ckp.local",

                "v1alpha1",

                "nodetunings",

                timeout_seconds=60,
            )

            for event in stream:

                event_type = event["type"]

                obj = event["object"]

                if event_type in [
                    "ADDED",
                    "MODIFIED"
                ]:

                    print(
                        "Reconciling NodeTuning: "
                        f"{obj.get('metadata', {}).get('name')}",
                        flush=True
                    )

                    reconcile(
                        obj
                    )

        except Exception as e:

            print(
                f"Controller error: {e}",
                flush=True
            )

            time.sleep(5)


if __name__ == "__main__":
    main()
