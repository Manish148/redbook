#!/usr/bin/env python3

import time

from kubernetes import client, config, watch


NAMESPACE = "kubernetes-tuning"


# ============================================================
# TuneD profiles
# ============================================================

TUNED_PROFILES = {
    "worker": """[main]
summary=Kubernetes Worker Node OS Tuning
include=throughput-performance

[cpu]
governor=performance

[vm]
swappiness=0

[sysctl]
net.ipv4.ip_forward = 0
net.bridge.bridge-nf-call-iptables = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.core.somaxconn = 32768
net.core.netdev_max_backlog = 16384
net.ipv4.ip_local_port_range = 32768 65535
fs.inotify.max_user_watches = 1048576
fs.inotify.max_user_instances = 8192
net.netfilter.nf_conntrack_max = 1048576
kernel.pid_max = 4194304
"""
}


def main():
    config.load_incluster_config()

    custom_api = client.CustomObjectsApi()
    core_api = client.CoreV1Api()

    print("[k8s-tuning-operator] Starting...", flush=True)

    while True:
        try:
            w = watch.Watch()

            print(
                "[k8s-tuning-operator] Watching NodeTuning resources...",
                flush=True,
            )

            for event in w.stream(
                custom_api.list_cluster_custom_object,
                group="tuning.ckp.local",
                version="v1alpha1",
                plural="nodetunings",
                timeout_seconds=300,
            ):

                event_type = event["type"]
                obj = event["object"]

                name = obj["metadata"]["name"]
                spec = obj.get("spec", {})

                profile = spec.get("profile", "not-defined")
                node_selector = spec.get("nodeSelector", {})

                print(
                    f"[k8s-tuning-operator] "
                    f"event={event_type} "
                    f"name={name} "
                    f"profile={profile} "
                    f"nodeSelector={node_selector}",
                    flush=True,
                )

                if event_type not in ["ADDED", "MODIFIED"]:
                    continue

                # ------------------------------------------------
                # Get TuneD profile configuration
                # ------------------------------------------------

                profile_config = TUNED_PROFILES.get(profile)

                if profile_config is None:
                    print(
                        f"[k8s-tuning-operator] "
                        f"Unknown profile '{profile}' - skipping.",
                        flush=True,
                    )
                    continue

                # ------------------------------------------------
                # Find matching nodes
                # ------------------------------------------------

                nodes = []

                if node_selector:

                    label_selector = ",".join(
                        f"{key}={value}"
                        for key, value in node_selector.items()
                    )

                    result = core_api.list_node(
                        label_selector=label_selector
                    )

                    nodes = [
                        node.metadata.name
                        for node in result.items
                    ]

                print(
                    f"[k8s-tuning-operator] "
                    f"Matching nodes for {name}:",
                    flush=True,
                )

                for node in nodes:
                    print(
                        f"  - {node}",
                        flush=True,
                    )

                # ------------------------------------------------
                # Create / update ConfigMap
                # ------------------------------------------------

                configmap_name = f"nodetuning-{name}"

                data = {
                    "profile": profile,
                    "nodeSelector": str(node_selector),
                    "matchingNodes": "\n".join(nodes),
                    "tuned.conf": profile_config,
                }

                configmap = client.V1ConfigMap(
                    metadata=client.V1ObjectMeta(
                        name=configmap_name,
                        namespace=NAMESPACE,
                    ),
                    data=data,
                )

                try:

                    core_api.create_namespaced_config_map(
                        namespace=NAMESPACE,
                        body=configmap,
                    )

                    print(
                        f"[k8s-tuning-operator] "
                        f"Created ConfigMap {configmap_name}",
                        flush=True,
                    )

                except client.exceptions.ApiException as e:

                    if e.status == 409:

                        core_api.replace_namespaced_config_map(
                            name=configmap_name,
                            namespace=NAMESPACE,
                            body=configmap,
                        )

                        print(
                            f"[k8s-tuning-operator] "
                            f"Updated ConfigMap {configmap_name}",
                            flush=True,
                        )

                    else:
                        raise

        except Exception as e:

            print(
                f"[k8s-tuning-operator] Error: {e}",
                flush=True,
            )

            time.sleep(5)


if __name__ == "__main__":
    main()
