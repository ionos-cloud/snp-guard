#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 IONOS SE
# Author: Roman Penyaev <r.peniaev@gmail.com>

# OFFLINE ATTESTATION SCRIPT
# ===========================
# Attempts to unseal the rootfs using a hardware-bound key derived from the
# SEV-SNP chip (VCEK) mixed with the launch measurement.  On first boot or
# after chip migration, falls back to online attestation to obtain the VMK,
# then enrolls the derived key into LUKS slot 1 for all subsequent boots.
#
# LUKS slot layout:
#   Slot 0 - sealed VMK (unlocked via online attestation, snpguard service)
#   Slot 1 - hardware-bound derived key (unlocked offline, no network needed)
#
# The derived key is unique to the combination of this physical AMD chip
# (identified by the VCEK), the launch measurement (firmware + kernel +
# initrd digest), the image ID registered with the attestation server, and
# the guest launch policy.  It cannot be reproduced on a different chip, with
# a different image, or under a different launch policy.
#
# Fields mixed into the derived key and why each one matters:
#   --mix-measurement   Launch digest covering OVMF + kernel + initrd +
#                       cmdline.  Implicitly covers id_key_digest and
#                       author_key_digest because the signed ID block that
#                       produces those digests commits to the measurement.
#                       The server matches attestation records by all three.
#   --mix-image-id      UUID identifying the registered image.  The server
#                       explicitly filters attestation records by image_id
#                       (report.image_id); without this flag a derived key
#                       computed from a different registration would still
#                       match the measurement but not the server record.
#   --mix-policy        Guest launch policy bitmask (controls hypervisor
#                       capabilities: debug mode, live migration, SMT, etc.).
#                       Mixing the policy ensures that launching the image
#                       under a different policy (e.g. with debug mode
#                       enabled) invalidates the offline key and forces
#                       re-enrollment via online attestation.
#   --vmpl 0            Explicitly derive the key at VMPL 0, matching the
#                       server requirement (reports from VMPL > 0 are
#                       rejected).  The default is already 0, but stating
#                       it explicitly documents the intent.
#
# Network is required exactly once:
#   - On the very first boot (slot 1 not yet enrolled).
#   - After chip migration (VCEK changes -> derived key differs -> slot 1 must
#     be re-enrolled).  Once re-enrolled on the new chip, subsequent boots
#     proceed offline again.

PREREQ="udev"
prereqs() { echo "$PREREQ"; }

case "$1" in
    prereqs) prereqs; exit 0 ;;
esac

# Redirect all output to /dev/kmsg so messages appear on every configured
# console (tty1, ttyS0, etc.) via the kernel log fan-out, and persist in
# dmesg for post-mortem inspection.
exec > /dev/kmsg 2>&1

# Writes to /dev/kmsg from userspace are rate limited by default (about 10
# records per 5 seconds), so error reports and PANIC lines emitted in a burst
# are silently dropped. Disable the limit while this script runs; the
# previous value is restored on success. Fails harmlessly if the setting was
# locked on the kernel command line (printk.devkmsg=).
DEVKMSG_SAVED="$(cat /proc/sys/kernel/printk_devkmsg 2>/dev/null)"
echo on > /proc/sys/kernel/printk_devkmsg 2>/dev/null || true

. /scripts/functions

panic() {
    unset VMK DERIVE_KEY
    echo
    echo "PANIC:"
    echo "PANIC: $*"
    echo "PANIC:"
    echo

    # Start the rescue shell on the console. stdout and stderr of this
    # script go to /dev/kmsg, so a shell inheriting them would write its
    # prompt and all output into the kernel log instead of the console.
    # Same approach as panic() in initramfs-tools /scripts/functions:
    # setsid + opening the tty makes it the controlling terminal (job
    # control, Ctrl-C).
    console=
    read -r console _ </proc/consoles 2>/dev/null || true
    [ "$console" = "tty0" ] && console="tty1"
    console="/dev/${console:-console}"
    if command -v setsid >/dev/null 2>&1; then
        setsid sh -c "exec sh -i <>$console 1>&0 2>&1"
    else
        sh -i <>"$console" 1>&0 2>&1
    fi
    exit 1
}

echo
echo "================================================================"
echo "  snpguard: OFFLINE attestation starting"
echo "================================================================"
echo

# Ensure udev has finished processing all block device events so that
# /dev/disk/by-label/ symlinks are available before we access them.
# Additionally, 'udevadm settle' ensures all block/net devices are
# enumerated before 'configure_networking' (a built-in in
# initramfs-tools) runs DHCP in the code below.
udevadm settle

# ---------------------------------------------------------------------------
# Record boot slot on LAUNCH_ARTIFACTS
# ---------------------------------------------------------------------------
# Write /.booted on LAUNCH_ARTIFACTS so that "attest renew" always
# overwrites the inactive slot, making repeated calls idempotent.
# Skipped silently if the partition is absent.
if [ -e /dev/disk/by-label/LAUNCH_ARTIFACTS ]; then
    LA_DEV="$(readlink -f /dev/disk/by-label/LAUNCH_ARTIFACTS)"
    LA_MNT="$(mktemp -d)"
    if mount -t ext4 "$LA_DEV" "$LA_MNT" 2>/dev/null; then
        if [ -L "$LA_MNT/artifacts" ]; then
            SLOT="$(readlink "$LA_MNT/artifacts")"
            rm -f "$LA_MNT/.booted"
            ln -s "$SLOT" "$LA_MNT/.booted"
            sync
        fi
        umount "$LA_MNT" 2>/dev/null || true
    fi
    rmdir "$LA_MNT" 2>/dev/null || true
fi

# Resolve root block device by LUKS label
REAL_ROOT="$(readlink -f /dev/disk/by-label/snpguard-luks)" \
    || panic "snpguard attest: LUKS device with label snpguard-luks not found"

# ---------------------------------------------------------------------------
# Step 1 - Derive hardware-bound key from the SEV-SNP chip
# ---------------------------------------------------------------------------
# The key is bound to the physical chip (VCEK), the launch measurement, the
# image ID, and the guest policy.  It can only be reproduced by an identical
# guest image running on the same physical AMD chip under the same launch
# policy.  If the VM is migrated to a different chip, this step still succeeds
# (the chip is reachable) but the derived value will differ from the one
# enrolled in slot 1, causing step 2 to fail and triggering the online
# fallback below.
echo "snpguard attest: deriving hardware-bound key from SEV-SNP chip..."
DERIVE_KEY="$(/usr/bin/snpguard-client derive-key \
    --mix-measurement \
    --mix-image-id \
    --mix-policy \
    --vmpl 0 \
    2>/dev/null)" \
    || DERIVE_KEY=""

# ---------------------------------------------------------------------------
# Step 2 - Try offline boot via LUKS slot 1
# ---------------------------------------------------------------------------
# Slot 1 is populated on the first successful online attestation (step 4).
# Failure here is expected on first boot and after chip migration.
if [ -n "$DERIVE_KEY" ]; then
    echo "snpguard attest: trying offline key (LUKS slot 1)..."
    if printf '%s' "$DERIVE_KEY" | \
            cryptsetup luksOpen --key-slot 1 "$REAL_ROOT" cryptroot --key-file=- 2>/dev/null; then
        echo "snpguard attest: offline attestation successful"
        unset DERIVE_KEY
        echo
        echo "================================================================"
        echo "  snpguard: OFFLINE attestation done"
        echo "================================================================"
        echo
        echo "ROOT=/dev/mapper/cryptroot" >> /conf/param.conf
        exit 0
    fi
    echo "snpguard attest: offline key did not match - first boot or chip migration detected"
fi

# ---------------------------------------------------------------------------
# Step 3 - Configure networking
# ---------------------------------------------------------------------------
# Network must be available before contacting the attestation server.
#
# Cloud providers that assign a /32 address (single-host subnet) require an
# explicit on-link route to the gateway because the kernel would otherwise
# refuse to add a default route (the gateway appears off-subnet).  This
# workaround reads the variables written by ipconfig into /run/net-$DEVICE.conf
# and injects the missing routes when the condition is detected.
echo "snpguard attest: setting up network for online attestation..."
configure_networking || panic "snpguard attest: networking failed"

# Check for the config file created by ipconfig
NETCONF="/run/net-$DEVICE.conf"
if [ -f "$NETCONF" ]; then
    # Parse only the two fields we need; strip every non-dotted-decimal character
    # so that DHCP-injected shell metacharacters have no effect.  Sourcing the
    # file directly would let a malicious DHCP server run arbitrary shell code
    # before the attestation handshake.
    IPV4NETMASK="$(sed -n 's/^IPV4NETMASK=//p' "$NETCONF" | head -1 | tr -cd '0-9.')"
    IPV4GATEWAY="$(sed -n 's/^IPV4GATEWAY=//p' "$NETCONF" | head -1 | tr -cd '0-9.')"

    if [ "$IPV4NETMASK" = "255.255.255.255" ] && [ -n "$IPV4GATEWAY" ]; then
        # Standard 'ipconfig' can fail with "SIOCADDRT: Network is
        # unreachable" because a /32 mask tells the kernel the gateway
        # is not on the local subnet.  We force a 'scope link' route
        # to tell the kernel the gateway is physically attached to the
        # interface, which satisfies the requirement for a default
        # route
        echo "snpguard attest: /32 mask detected on $DEVICE. Check routing..."

        # Check if the route is actually missing before applying fix
        if ! ip route | grep -q default; then
            echo "snpguard attest: no default route. Gateway $IPV4GATEWAY is unreachable. Adding on-link route"

            ip route add "$IPV4GATEWAY" dev "$DEVICE" scope link
            ip route add default via "$IPV4GATEWAY" dev "$DEVICE"

            echo "snpguard attest: routing table repaired"
        else
            echo "snpguard attest: default route exists. Seems everything is fine"
        fi
    fi
fi

# ---------------------------------------------------------------------------
# Step 4 - Online attestation fallback
# ---------------------------------------------------------------------------
echo "snpguard attest: performing online attestation..."
VMK="$(/usr/bin/snpguard-client attest \
    --url "$(cat /etc/snpguard/attest.url)" \
    report \
    --sealed-blob /etc/snpguard/vmk.sealed)" \
    || panic "snpguard attest: online attestation failed"

printf '%s' "$VMK" | cryptsetup luksOpen "$REAL_ROOT" cryptroot --key-file=- \
    || panic "snpguard attest: cryptsetup failed with online VMK"

echo "snpguard attest: online attestation successful"

# ---------------------------------------------------------------------------
# Step 5 - Enrol derived key into LUKS slot 1
# ---------------------------------------------------------------------------
# After a successful online attestation, persist the hardware-bound key so
# that all future boots can proceed without network.  On chip migration the
# stale slot 1 (from the old chip) is removed before enrolling the new key.
if [ -n "$DERIVE_KEY" ]; then
    echo "snpguard attest: enrolling hardware-bound key in LUKS slot 1..."
    VMK_FILE="$(mktemp)"
    DERIVE_KEY_FILE="$(mktemp)"
    printf '%s' "$VMK"        > "$VMK_FILE"
    printf '%s' "$DERIVE_KEY" > "$DERIVE_KEY_FILE"

    # Remove any stale slot 1 first (silently ignore if absent)
    cryptsetup luksKillSlot --key-file="$VMK_FILE" "$REAL_ROOT" 1 2>/dev/null || true

    cryptsetup luksAddKey --key-slot=1 --key-file="$VMK_FILE" "$REAL_ROOT" "$DERIVE_KEY_FILE" \
        && echo "snpguard attest: slot 1 enrolled; subsequent boots will proceed offline" \
        || echo "snpguard attest: WARNING: slot 1 enrolment failed (non-fatal, will retry on next boot)"

    rm -f "$VMK_FILE" "$DERIVE_KEY_FILE"
    unset DERIVE_KEY
fi

unset VMK

echo
echo "================================================================"
echo "  snpguard: OFFLINE attestation done"
echo "================================================================"
echo

# Ensure the ROOT variable is overridden
echo "ROOT=/dev/mapper/cryptroot" >> /conf/param.conf

# Restore the /dev/kmsg rate limit for the booted system
[ -n "$DEVKMSG_SAVED" ] && echo "$DEVKMSG_SAVED" > /proc/sys/kernel/printk_devkmsg 2>/dev/null || true
