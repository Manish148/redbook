#!/bin/bash

echo "[k8s-node] Starting OS prerequisite configuration..."

# ============================================================
# 1. Disable swap
# ============================================================

if swapon --show | grep -q .; then
    echo "[k8s-node] Swap is active - disabling swap..."
    swapoff -a
else
    echo "[k8s-node] Swap is already disabled - skipping swapoff."
fi

if grep -Eq '^[[:space:]]*[^#].*[[:space:]]swap[[:space:]]' /etc/fstab; then
    echo "[k8s-node] Active swap entry found in /etc/fstab - commenting it..."
    sed -i '/^[[:space:]]*[^#].*[[:space:]]swap[[:space:]]/ s/^/#/' /etc/fstab
else
    echo "[k8s-node] No active swap entry in /etc/fstab - skipping."
fi

# ============================================================
# 2. Kernel modules
# ============================================================

for mod in overlay br_netfilter; do

    if lsmod | grep -q "^${mod}[[:space:]]"; then
        echo "[k8s-node] Module ${mod} is already loaded - skipping."
    else
        echo "[k8s-node] Loading module ${mod}..."
        modprobe "${mod}"
    fi

done

# ============================================================
# 3. Persist kernel modules
# ============================================================

MODULE_FILE="/etc/modules-load.d/k8s.conf"

EXPECTED_MODULES="overlay
br_netfilter"

if [ -f "$MODULE_FILE" ] &&
   [ "$(cat "$MODULE_FILE")" = "$EXPECTED_MODULES" ]; then

    echo "[k8s-node] Kernel module configuration already correct - skipping."

else

    echo "[k8s-node] Creating/updating ${MODULE_FILE}..."

    cat > "$MODULE_FILE" <<MODULE_EOF
overlay
br_netfilter
MODULE_EOF

fi

# ============================================================
# 4. Configure user limits
# ============================================================

LIMITS_FILE="/etc/security/limits.d/kubernetes.conf"

EXPECTED_LIMITS="* soft nofile 1048576
* hard nofile 1048576
* soft nproc unlimited
* hard nproc unlimited"

if [ -f "$LIMITS_FILE" ] &&
   [ "$(cat "$LIMITS_FILE")" = "$EXPECTED_LIMITS" ]; then

    echo "[k8s-node] User limits already configured - skipping."

else

    echo "[k8s-node] Creating/updating ${LIMITS_FILE}..."

    cat > "$LIMITS_FILE" <<LIMITS_EOF
* soft nofile 1048576
* hard nofile 1048576
* soft nproc unlimited
* hard nproc unlimited
LIMITS_EOF

fi

# ============================================================
# 5. Configure kubelet and containerd systemd limits
# ============================================================

SYSTEMD_CHANGED=0

for svc in kubelet containerd; do

    if systemctl list-unit-files 2>/dev/null |
       grep -q "^${svc}.service"; then

        DROPIN_DIR="/etc/systemd/system/${svc}.service.d"
        LIMITS_DROPIN="${DROPIN_DIR}/limits.conf"

        EXPECTED_SERVICE_LIMITS="[Service]
LimitNOFILE=1048576
LimitNPROC=infinity"

        if [ -f "$LIMITS_DROPIN" ] &&
           [ "$(cat "$LIMITS_DROPIN")" = "$EXPECTED_SERVICE_LIMITS" ]; then

            echo "[k8s-node] ${svc} systemd limits already configured - skipping."

        else

            echo "[k8s-node] Configuring ${svc} systemd limits..."

            mkdir -p "$DROPIN_DIR"

            cat > "$LIMITS_DROPIN" <<SERVICE_EOF
[Service]
LimitNOFILE=1048576
LimitNPROC=infinity
SERVICE_EOF

            SYSTEMD_CHANGED=1

        fi

    else

        echo "[k8s-node] ${svc}.service not found - skipping."

    fi

done

# ============================================================
# 6. Reload systemd only if configuration changed
# ============================================================

if [ "$SYSTEMD_CHANGED" -eq 1 ]; then
    echo "[k8s-node] Systemd configuration changed - reloading..."
    systemctl daemon-reload
else
    echo "[k8s-node] No systemd configuration changes - skipping reload."
fi

echo "[k8s-node] OS prerequisite configuration completed."

exit 0
