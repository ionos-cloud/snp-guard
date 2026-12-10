// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 IONOS SE
// Author: Roman Penyaev <r.peniaev@gmail.com>

mod local_ops;

const HOOK_SCRIPT: &[u8] = include_bytes!("../../scripts/initramfs-tools/hook.sh");
const ATTEST_ONLINE_SCRIPT: &[u8] =
    include_bytes!("../../scripts/initramfs-tools/attest-online.sh");
const ATTEST_OFFLINE_SCRIPT: &[u8] =
    include_bytes!("../../scripts/initramfs-tools/attest-offline.sh");

use anyhow::{anyhow, bail, Context, Result};
use boot::grub;
use boot::sev::{kernel_version_from_path, sev_support_from_config, SevGuestSupport};
use clap::{Parser, Subcommand};
use dirs::config_dir;
use hpke::{
    aead::AesGcm256,
    kdf::HkdfSha256,
    kem::{Kem, XWing},
    Deserializable, OpModeS, Serializable,
};
use pem::parse as pem_parse;
use rand::{rngs::OsRng, RngCore};
use scopeguard::defer;
use sev::firmware::guest::GuestPolicy;
use std::cell::RefCell;
use std::collections::HashSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const REQUIRED_FREE_BYTES: u64 = 500 * 1024 * 1024;

/// LUKS2 filesystem label applied to the encrypted root partition.
/// The initramfs locates the root device by this label via
/// /dev/disk/by-label/snpguard-luks, independent of device ordering.
const LUKS_ROOT_LABEL: &str = "snpguard-luks";

/// Round down `value` in bytes to 1MB
fn round_down_1mb(value: u64) -> u64 {
    const MB: u64 = 1024 * 1024;
    (value / MB) * MB
}

/// Round up `value` in bytes to 1MB
fn round_up_1mb(value: u64) -> u64 {
    const MB: u64 = 1024 * 1024;
    value.div_ceil(MB) * MB
}

#[derive(PartialEq)]
enum DistroFamily {
    Debian,
    Ubuntu,
    RedHat,
}

#[derive(Parser, Debug)]
#[command(author, version, about = "SnpGuard image tool")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Generate a new Unsealing Keypair (Offline)
    Keygen {
        /// Output path for private key (e.g., unsealing.key)
        #[arg(long, default_value = "unsealing.key")]
        priv_out: PathBuf,
        /// Output path for public key (e.g., unsealing.pub)
        #[arg(long, default_value = "unsealing.pub")]
        pub_out: PathBuf,
    },
    /// Seal a file (e.g., VMK) for a specific Public Key (Offline)
    Seal {
        /// Path to the Unsealing Public Key
        #[arg(long)]
        pub_key: PathBuf,
        /// Path to the plaintext file to seal
        #[arg(long)]
        data: PathBuf,
        /// Output path for the sealed blob
        #[arg(long)]
        out: PathBuf,
    },
    /// Unseal a file (e.g., VMK) using a Private Key (Offline)
    Unseal {
        /// Path to the Unsealing Private Key
        #[arg(long)]
        priv_key: PathBuf,
        /// Path to the sealed blob to unseal
        #[arg(long)]
        sealed_data: PathBuf,
        /// Output path for the unsealed data
        #[arg(long)]
        out: PathBuf,
    },
    /// Convert a QCOW2 image: encrypt rootfs with LUKS2 and seal keys
    Convert {
        /// Input QCOW2 image path
        #[arg(long)]
        in_image: PathBuf,
        /// Output QCOW2 image path
        #[arg(long)]
        out_image: PathBuf,
        /// Staging directory for temporary files
        #[arg(long)]
        out_staging: PathBuf,
        /// Optional: Override attestation URL (uses config if not provided)
        #[arg(long)]
        attest_url: Option<String>,
        /// Optional: Override ingestion public key path (uses config if not provided)
        #[arg(long)]
        ingestion_public_key: Option<PathBuf>,
        /// Optional: Override CA certificate path (uses config if not provided)
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        /// Optional: Override identity public key path (uses config if not provided).
        /// This ML-DSA-87 public key is baked into the initrd as /etc/snpguard/identity.pub
        /// so the guest can verify renewal responses from the attestation server.
        #[arg(long)]
        identity_pub: Option<PathBuf>,
        /// Firmware path (required)
        #[arg(long)]
        firmware: PathBuf,
        /// Skip rootfs encryption and initrd hook installation (debug mode for testing artifact delivery without attestation)
        #[arg(long)]
        no_hardening: bool,
        /// Prompt to manually select a kernel when multiple SEV-SNP supported kernels are found.
        /// By default the GRUB default kernel is selected automatically, or the first entry if no
        /// default is set.
        #[arg(long)]
        interactive: bool,
        /// Install the offline attestation script (attest-offline.sh) instead of the default
        /// online-only script. The offline script derives a hardware-bound key from the SEV-SNP
        /// chip (VCEK + launch measurement) and stores it in LUKS slot 1 after the first
        /// successful online attestation, allowing subsequent boots to proceed without network.
        #[arg(long)]
        offline_attestation: bool,
        /// Authenticated rootfs encryption: LUKS2 + dm-integrity (aes-gcm-random), detects
        /// modified sectors. Costs disk space, write speed and a full wipe during convert.
        #[arg(long, conflicts_with = "no_hardening")]
        integrity: bool,
    },
    /// Create a minimal launch-config.json in a staging directory for use with
    /// 'embed --in-staging'. Intended for the --no-hardening workflow where
    /// no attestation server is involved.
    MakeLaunchConfig {
        /// Path to the staging directory produced by 'convert --no-hardening'
        #[arg(long)]
        staging_dir: PathBuf,
        /// Number of vCPUs the VM will be launched with
        #[arg(long)]
        vcpus: u32,
        /// vCPU model (e.g., EPYC-Turin)
        #[arg(long)]
        vcpu_type: String,
        /// Allow SMT (Simultaneous Multi-Threading) in the guest policy
        #[arg(long)]
        allowed_smt: bool,
        /// Allow debugging of the guest
        #[arg(long)]
        allowed_debug: bool,
        /// Allow migration with a Migration Agent
        #[arg(long)]
        allowed_migrate_ma: bool,
    },
    /// Embed boot artifacts into a QCOW2 image
    #[command(group(
        clap::ArgGroup::new("artifact_source")
            .required(true)
            .args(["in_bundle", "in_staging"])
    ))]
    Embed {
        /// Path to the QCOW2 image file
        #[arg(long)]
        image: PathBuf,
        /// Path to the tar.gz bundle containing boot artifacts (from 'manage register')
        #[arg(long)]
        in_bundle: Option<PathBuf>,
        /// Path to staging directory produced by 'convert --no-hardening'; embeds
        /// artifacts directly without requiring a registration step or attestation server
        #[arg(long)]
        in_staging: Option<PathBuf>,
    },
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct StoredConfig {
    url: Option<String>,
}

fn config_path() -> Result<PathBuf> {
    let base = config_dir().ok_or_else(|| anyhow!("Cannot determine config dir"))?;
    Ok(base.join("snpguard").join("config.json"))
}

fn ca_cert_path() -> Result<PathBuf> {
    let base = config_dir().ok_or_else(|| anyhow!("Cannot determine config dir"))?;
    Ok(base.join("snpguard").join("ca.pem"))
}

fn ingestion_key_path() -> Result<PathBuf> {
    let base = config_dir().ok_or_else(|| anyhow!("Cannot determine config dir"))?;
    Ok(base.join("snpguard").join("ingestion.pub"))
}

fn identity_pub_path() -> Result<PathBuf> {
    let base = config_dir().ok_or_else(|| anyhow!("Cannot determine config dir"))?;
    Ok(base.join("snpguard").join("identity.pub"))
}

fn load_config() -> Result<StoredConfig> {
    let path = config_path()?;
    if !path.exists() {
        return Ok(StoredConfig::default());
    }
    let data = fs::read_to_string(&path)
        .with_context(|| format!("Failed to read config at {}", path.display()))?;
    let cfg: StoredConfig = serde_json::from_str(&data)
        .with_context(|| format!("Config file at {} is invalid JSON", path.display()))?;
    Ok(cfg)
}

/// Securely delete a file by overwriting with random data
fn secure_delete_file(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }

    let metadata = fs::metadata(path)
        .with_context(|| format!("Failed to get file metadata: {}", path.display()))?;
    let file_size = metadata.len() as usize;

    if file_size == 0 {
        fs::remove_file(path)
            .with_context(|| format!("Failed to delete empty file: {}", path.display()))?;
        return Ok(());
    }

    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)
        .with_context(|| format!("Failed to stat {}", path.display()))?
        .permissions();

    if perms.mode() & 0o200 == 0 {
        // Add owner write bit (u+w) if missing
        perms.set_mode(perms.mode() | 0o200);

        fs::set_permissions(path, perms)
            .with_context(|| format!("Failed to chmod +w {}", path.display()))?;
    }

    let mut file = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .with_context(|| {
            format!(
                "Failed to open file for secure deletion: {}",
                path.display()
            )
        })?;

    let mut rng = OsRng;
    let mut buffer = vec![0u8; file_size.min(64 * 1024)];
    let mut remaining = file_size;

    while remaining > 0 {
        let to_write = remaining.min(buffer.len());
        rng.fill_bytes(&mut buffer[..to_write]);
        file.write_all(&buffer[..to_write])
            .with_context(|| format!("Failed to overwrite file content: {}", path.display()))?;
        remaining -= to_write;
    }

    file.sync_all()
        .with_context(|| format!("Failed to sync file: {}", path.display()))?;
    drop(file);

    fs::remove_file(path)
        .with_context(|| format!("Failed to delete file after overwrite: {}", path.display()))?;
    Ok(())
}

/// Returns distribution family
fn get_dist_family(g: &guestfs::Handle, rootfs: &str) -> Result<DistroFamily> {
    // Get distribution
    let dist = g
        .inspect_get_distro(rootfs)
        .map_err(|e| anyhow!("Failed to inspect distro on {}: {:?}", rootfs, e))?;

    match dist.as_str() {
        "debian" => Ok(DistroFamily::Debian),
        "ubuntu" => Ok(DistroFamily::Ubuntu),
        "fedora" | "centos" | "rhel" => Ok(DistroFamily::RedHat),
        _ => bail!("Unsupported distribution {}", dist),
    }
}

/// Guard to ensure paths are cleaned up on error
struct CleanupGuard {
    dir: PathBuf,
    file: Option<PathBuf>,
    keep: bool,
}

impl CleanupGuard {
    fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            file: None,
            keep: false,
        }
    }

    fn register_file(&mut self, file: PathBuf) {
        self.file = Some(file);
    }

    fn keep(&mut self) {
        self.keep = true;
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if self.keep {
            return;
        }

        if self.dir.exists() {
            if let Err(e) = fs::remove_dir_all(&self.dir) {
                println!(
                    "Warning: Failed to cleanup staging directory {:?}: {}",
                    self.dir, e
                );
            }
        }
        if let Some(file) = &self.file {
            file.exists().then(|| {
                if let Err(e) = fs::remove_file(file) {
                    println!("Warning: Failed to cleanup file {:?}: {}", self.dir, e);
                }
            });
        }
    }
}

/// Creates a guestfs context with scratch, source, and target drives attached and launched.
/// Returns the handle and the scratch/source/target rootfs device paths.
fn create_guestfs_context(
    source_path: &Path,
    target_path: &Path,
) -> Result<(guestfs::Handle, String, String, String)> {
    use guestfs::{AddDriveOptArgs, AddDriveScratchOptArgs, Handle};

    let g = Handle::create().map_err(|e| anyhow!("Failed to create guestfs handle: {:?}", e))?;

    // Add scratch drive for rootfs, this provides the physical space
    // and writable rootfs
    g.add_drive_scratch(
        10 * 1024 * 1024,
        AddDriveScratchOptArgs {
            label: Some("rootfs"),
            ..Default::default()
        },
    )
    .map_err(|e| anyhow!("Failed to add scratch drive: {:?}", e))?;

    // Add the SOURCE drive (read-only)
    g.add_drive(
        &source_path.to_string_lossy(),
        AddDriveOptArgs {
            label: Some("source"),
            readonly: Some(true),
            format: Some("qcow2"),
            ..Default::default()
        },
    )
    .map_err(|e| anyhow!("Failed to add source drive: {:?}", e))?;

    // Add the TARGET drive (read-write)
    g.add_drive(
        &target_path.to_string_lossy(),
        AddDriveOptArgs {
            label: Some("target"),
            readonly: Some(false),
            format: Some("qcow2"),
            ..Default::default()
        },
    )
    .map_err(|e| anyhow!("Failed to add target drive: {:?}", e))?;

    // Enable network
    g.set_network(true)
        .map_err(|e| anyhow!("Failed to setup network: {:?}", e))?;

    // Launch the VM
    g.launch()
        .map_err(|e| anyhow!("Failed to launch guestfs: {:?}", e))?;

    // Set a known-good nameserver in the appliance.  The guestfs daemon copies
    // the appliance /etc/resolv.conf into the guest before each g.sh() call,
    // so setting it once here gives every subsequent call working DNS without
    // a per-command resolv.conf hack in the guest shell.
    g.debug("sh", &["echo nameserver 1.1.1.1 > /etc/resolv.conf"])
        .map_err(|e| anyhow!("Failed to set appliance nameserver: {:?}", e))?;

    // Inspect source and target and find rootfs
    let roots = g
        .inspect_os()
        .map_err(|e| anyhow!("Failed to inspect OS: {:?}", e))?;
    if roots.len() != 2 {
        bail!("Two root filesystems are expected: one from a source and one from a target.");
    }

    // Prepare the scratch disk to be our writable rootfs
    let scratch_rootfs = "/dev/disk/guestfs/rootfs";
    use guestfs::MkfsOptArgs;
    g.mkfs("ext4", scratch_rootfs, MkfsOptArgs::default())
        .map_err(|e| anyhow!("Failed to mkfs ext4 on /: {:?}", e))?;

    // Find source and target rootfs
    let mut source_rootfs: Option<String> = None;
    let mut target_rootfs: Option<String> = None;

    let labels = g
        .list_disk_labels()
        .map_err(|e| anyhow!("Failed to list disk labels: {:?}", e))?;

    for (label, disk) in labels {
        if roots.contains(&disk) {
            if label.starts_with("source") {
                source_rootfs = Some(disk);
            } else if label.starts_with("target") {
                target_rootfs = Some(disk);
            }
        }
    }
    let source_rootfs = source_rootfs.ok_or_else(|| anyhow!("Source rootfs not found"))?;
    let target_rootfs = target_rootfs.ok_or_else(|| anyhow!("Target rootfs not found"))?;

    Ok((g, scratch_rootfs.to_string(), source_rootfs, target_rootfs))
}

/// Checks if a specific kernel version supports SEV-SNP by examining its
/// config and modules via a guestfs handle.  Prints diagnostic messages to
/// stdout as it goes, matching the existing image-convert output style.
fn check_kernel_version_sev_support(g: &guestfs::Handle, version: &str) -> Result<SevGuestSupport> {
    let config_path = format!("/boot/config-{}", version);
    if !g
        .exists(&config_path)
        .map_err(|e| anyhow!("Failed to check if config exists: {:?}", e))?
    {
        bail!("ERROR: Config {} does not exist!", config_path);
    }

    let config_str = g
        .cat(&config_path)
        .map_err(|e| anyhow!("Failed to read config: {:?}", e))?;

    let modules_dir = format!("/usr/lib/modules/{}", version);

    let support = sev_support_from_config(&config_str, || -> Result<bool> {
        println!("  [*] Configured as module: Searching for sev-guest.ko...");

        let dir_exists = g
            .exists(&modules_dir)
            .map_err(|e| anyhow!("Failed to check if modules dir exists: {:?}", e))?;
        if !dir_exists {
            println!("  [!] ERROR: CONFIG_SEV_GUEST=m but modules directory not found!");
            return Ok(false);
        }

        let files = g
            .find(&modules_dir)
            .map_err(|e| anyhow!("Failed to find files: {:?}", e))?;
        if let Some(f) = files.iter().find(|f| f.contains("sev-guest.ko")) {
            println!("  [+] Found module file: {}{}", modules_dir, f);
            Ok(true)
        } else {
            println!("  [!] ERROR: CONFIG_SEV_GUEST=m but no .ko file exists on disk!");
            Ok(false)
        }
    })?;

    match support {
        SevGuestSupport::SupportedBuiltIn => {
            println!("  [+] Found: SEV-Guest is built into the kernel binary.");
        }
        SevGuestSupport::SupportedModule => {
            // =m with module found; the closure already printed the module path
        }
        SevGuestSupport::NotSupported => {
            println!("  [-] SEV-Guest support is disabled in this kernel's config.");
        }
        SevGuestSupport::SupportedButNoModule => {}
    }

    Ok(support)
}

/// Verifies if a kernel supports SEV-SNP by checking kernel config and modules.
fn verify_sev_guest_support(g: &guestfs::Handle, kernel_path: &str) -> Result<SevGuestSupport> {
    let version = kernel_version_from_path(kernel_path)
        .map_err(|e| anyhow!("Failed to extract kernel version: {}", e))?;
    check_kernel_version_sev_support(g, version)
}

/// Partition type where boot files are located
#[derive(Debug, Clone)]
enum BootPartition {
    Rootfs,
    Boot(i32), // partition number (from part_to_partnum)
}

/// Returns the device path of the partition numbered `partnum` on the
/// same disk as `any_part` (any partition on that disk suffices).
fn find_partition_dev(g: &guestfs::Handle, target_rootfs: &str, partnum: i32) -> Result<String> {
    let target_disk = g
        .part_to_dev(target_rootfs)
        .map_err(|e| anyhow!("Failed to get target disk from {}: {:?}", target_rootfs, e))?;
    let partitions = g
        .list_partitions()
        .map_err(|e| anyhow!("Failed to list partitions: {:?}", e))?;
    for part in partitions {
        let part_disk = g.part_to_dev(&part).ok();
        let part_num = g.part_to_partnum(&part).ok();
        if part_disk.as_deref() == Some(&target_disk) && part_num == Some(partnum) {
            return Ok(part);
        }
    }
    bail!(
        "Boot partition number {} not found on target disk {}",
        partnum,
        target_disk
    )
}

/// Inspects source image to find GRUB entries and verify SEV-SNP support.
/// Returns (supported_kernels, unsupported_count, boot_partition) where
/// supported_kernels is an ordered list of kernel paths.
fn inspect_source_image_boot_data(
    g: &guestfs::Handle,
    source_rootfs: &str,
) -> Result<(Vec<String>, usize, BootPartition)> {
    use grub::parse_grub_cfg_from_str;
    use guestfs::{IsFileOptArgs, UmountOptArgs};

    // Mount source rootfs read-only
    g.mount_ro(source_rootfs, "/")
        .map_err(|e| anyhow!("Failed to mount source rootfs: {:?}", e))?;
    defer! {
        if let Err(e) = g.umount("/", UmountOptArgs::default()) {
            println!("WARN: Failed to umount /: {:?}", e);
        }
    }

    // Get distribution family
    let dist_family = get_dist_family(g, source_rootfs)?;

    // Check for /boot partition or use root filesystem
    let mut grub_cfg_path = "/boot/grub/grub.cfg".to_string();
    let mut boot_partition = BootPartition::Rootfs;
    let _guards = RefCell::new(Vec::<Box<dyn FnOnce() + '_>>::new());
    defer! {
        let mut guards = _guards.borrow_mut();
        while let Some(cleanup) = guards.pop() {
            cleanup();
        }
    };

    // First, check if grub.cfg exists in root filesystem's /boot
    let root_grub_exists = g
        .is_file(&grub_cfg_path, IsFileOptArgs::default())
        .map_err(|e| anyhow!("Failed to check if grub.cfg exists: {:?}", e))?;

    if !root_grub_exists {
        println!("  /boot/grub/grub.cfg not found in root filesystem");
        println!("  Checking for separate /boot partition...");

        // Try to find separate /boot partition
        let partitions = g
            .list_partitions()
            .map_err(|e| anyhow!("Failed to list partitions: {:?}", e))?;

        let bootcheck_dir = "/boot";

        for part in partitions {
            // Skip the source rootfs partition
            if part == source_rootfs {
                continue;
            }

            // Try to mount this partition and check if it contains grub.cfg
            if let Ok(()) = g.mount_ro(&part, bootcheck_dir) {
                _guards.borrow_mut().push(Box::new(move || {
                    if let Err(e) = g.umount(bootcheck_dir, UmountOptArgs::default()) {
                        println!("WARN: Failed to umount {}: {:?}", bootcheck_dir, e);
                    }
                }));
                let boot_check_grub = format!("{}/grub/grub.cfg", bootcheck_dir);
                if g.is_file(boot_check_grub.as_str(), IsFileOptArgs::default())
                    .map_err(|e| anyhow!("Failed to check if file exists: {:?}", e))?
                {
                    println!("  Found /boot partition at: {}", part);
                    grub_cfg_path = boot_check_grub.to_string();
                    let partnum = g.part_to_partnum(&part).map_err(|e| {
                        anyhow!("Failed to get partition number for {}: {:?}", part, e)
                    })?;
                    boot_partition = BootPartition::Boot(partnum);
                    break;
                }
                // Umount previously mounted bootcheck_dir, we continue mounting other partitions
                if let Some(umount) = _guards.borrow_mut().pop() {
                    umount();
                }
            }
        }
        if matches!(boot_partition, BootPartition::Rootfs) {
            println!("  No separate /boot partition found with grub.cfg");
        }
    } else {
        println!("  Found /boot/grub/grub.cfg in root filesystem");
    }

    // Final check if grub.cfg exists
    if !g
        .is_file(&grub_cfg_path, IsFileOptArgs::default())
        .map_err(|e| anyhow!("Failed to check if grub.cfg exists: {:?}", e))?
    {
        bail!(
            "GRUB configuration file not found at: {}. Please ensure the source image has a valid GRUB installation.",
            grub_cfg_path
        );
    }

    println!("  Reading GRUB configuration from: {}", grub_cfg_path);

    // Read grub.cfg file
    let grub_content = g
        .read_file(&grub_cfg_path)
        .map_err(|e| anyhow!("Failed to read grub.cfg: {:?}", e))?;
    let grub_str = String::from_utf8(grub_content)
        .map_err(|e| anyhow!("Failed to convert grub.cfg to UTF-8: {}", e))?;

    // Parse GRUB configuration; the parser collapses entries sharing a kernel binary.
    let entries = parse_grub_cfg_from_str(&grub_str, true)
        .map_err(|e| anyhow!("Failed to parse grub.cfg: {}", e))?;

    if entries.is_empty() {
        bail!("No GRUB menu entries found in grub.cfg. The file may be empty or malformed.");
    }

    println!(
        "  Found {} unique GRUB menu entr{}",
        entries.len(),
        if entries.len() == 1 { "y" } else { "ies" }
    );

    // Verify SEV-SNP support for each entry
    let mut supported: Vec<String> = Vec::new();
    let mut unsupported_count: usize = 0;

    for entry in entries {
        println!("\n  Checking SEV-SNP support for kernel: {}", entry.kernel);

        match verify_sev_guest_support(g, &entry.kernel) {
            Ok(SevGuestSupport::SupportedBuiltIn | SevGuestSupport::SupportedModule) => {
                println!("  [+] Kernel supports SEV-SNP");
                supported.push(entry.kernel);
            }
            Ok(SevGuestSupport::SupportedButNoModule) => {
                if dist_family == DistroFamily::Ubuntu {
                    println!("  [+] Kernel supports SEV-SNP, but no module is found. Since the guest is Ubuntu, the next step will be to try to install 'linux-modules-extra'");
                    supported.push(entry.kernel);
                } else {
                    println!("  [-] Kernel supports SEV-SNP, but no module is found");
                    unsupported_count += 1;
                }
            }
            Ok(SevGuestSupport::NotSupported) => {
                println!("  [-] Kernel does NOT support SEV-SNP");
                unsupported_count += 1;
            }
            Err(e) => {
                println!("  [!] Error checking SEV-SNP support: {}", e);
                unsupported_count += 1;
            }
        }
    }

    Ok((supported, unsupported_count, boot_partition))
}

/// Extracts kernel, initrd, and kernel parameters from the target
/// image. Reads grub.cfg fresh from the target (after update-grub
/// ran) and classifies entries as supported or unsupported using the
/// kernel paths from the source SEV check.
/// Returns (kernel_data, initrd_data, kernel_params)
#[allow(clippy::too_many_arguments)]
fn extract_boot_data(
    g: &guestfs::Handle,
    scratch_rootfs: &str,
    target_rootfs: &str,
    vmk: &[u8],
    supported_kernels: &[String],
    boot_partition: &BootPartition,
    no_hardening: bool,
    interactive: bool,
) -> Result<(Vec<u8>, Vec<u8>, String)> {
    use guestfs::UmountOptArgs;

    println!("  Scratch rootfs: {}", scratch_rootfs);
    println!("  Target rootfs: {}", target_rootfs);

    let _guards = RefCell::new(Vec::<Box<dyn FnOnce() + '_>>::new());
    defer! {
        let mut guards = _guards.borrow_mut();
        while let Some(cleanup) = guards.pop() {
            cleanup();
        }
    }

    // Handle boot partition based on type
    match boot_partition {
        BootPartition::Rootfs => {
            // Boot is on rootfs: decrypt target rootfs and mount it as /
            if !no_hardening {
                let luks_key = hex::encode(vmk);
                g.luks_open(target_rootfs, &luks_key, "cryptroot")
                    .map_err(|e| anyhow!("Failed to open LUKS: {:?}", e))?;
                _guards.borrow_mut().push(Box::new(move || {
                    if let Err(e) = g.luks_close("/dev/mapper/cryptroot") {
                        println!("WARN: Failed to close LUKS: {:?}", e);
                    }
                }));
                g.mount_ro("/dev/mapper/cryptroot", "/")
                    .map_err(|e| anyhow!("Failed to mount /dev/mapper/cryptroot: {:?}", e))?;
            } else {
                g.mount_ro(target_rootfs, "/")
                    .map_err(|e| anyhow!("Failed to mount target rootfs directly: {:?}", e))?;
            }
            _guards.borrow_mut().push(Box::new(move || {
                if let Err(e) = g.umount("/", UmountOptArgs::default()) {
                    println!("WARN: Failed to umount /: {:?}", e);
                }
            }));

            println!("  Mounted decrypted target rootfs as /");
            None // Boot is on rootfs, so no separate boot mount
        }
        BootPartition::Boot(partnum) => {
            let boot_dev = find_partition_dev(g, target_rootfs, *partnum)?;

            // Mount scratch rootfs temporarily (needed for creating mount points)
            g.mount(scratch_rootfs, "/")
                .map_err(|e| anyhow!("Failed to mount {}: {:?}", scratch_rootfs, e))?;
            _guards.borrow_mut().push(Box::new(move || {
                if let Err(e) = g.umount("/", UmountOptArgs::default()) {
                    println!("WARN: Failed to umount /: {:?}", e);
                }
            }));

            // Boot is on separate partition: mount boot partition as /boot
            let boot_mountpoint = "/boot";
            g.mkdir(boot_mountpoint)
                .map_err(|e| anyhow!("Failed to create {}: {:?}", boot_mountpoint, e))?;
            _guards.borrow_mut().push(Box::new(move || {
                if let Err(e) = g.rmdir(boot_mountpoint) {
                    println!("WARN: Failed to rmdir {}: {:?}", boot_mountpoint, e);
                }
            }));

            g.mount_ro(&boot_dev, boot_mountpoint)
                .map_err(|e| anyhow!("Failed to mount boot partition {}: {:?}", boot_dev, e))?;
            _guards.borrow_mut().push(Box::new(move || {
                if let Err(e) = g.umount(boot_mountpoint, UmountOptArgs::default()) {
                    println!("WARN: Failed to umount {}: {:?}", boot_mountpoint, e);
                }
            }));

            println!("  Mounted boot partition to {}", boot_mountpoint);
            Some(boot_mountpoint.to_string())
        }
    };

    // Read and parse the target grub.cfg, which was regenerated by update-grub
    // inside install_snpguard_on_target() and reflects the final configuration
    // (UUID/PARTUUID disabled, cryptomount added, etc.).
    let target_grub_content = g
        .read_file("/boot/grub/grub.cfg")
        .map_err(|e| anyhow!("Failed to read target grub.cfg: {:?}", e))?;
    let target_grub_str = String::from_utf8(target_grub_content)
        .map_err(|e| anyhow!("Failed to decode target grub.cfg: {}", e))?;
    let target_entries = grub::parse_grub_cfg_from_str(&target_grub_str, true)
        .map_err(|e| anyhow!("Failed to parse target grub.cfg: {}", e))?;

    // Classify target entries using the set of kernel paths that passed the
    // SEV-SNP check on the source image.
    let supported_set: std::collections::HashSet<&str> =
        supported_kernels.iter().map(|s| s.as_str()).collect();
    let mut target_supported: Vec<grub::GrubEntry> = Vec::new();
    let mut target_unsupported: Vec<grub::GrubEntry> = Vec::new();
    for entry in target_entries {
        if supported_set.contains(entry.kernel.as_str()) {
            target_supported.push(entry);
        } else {
            target_unsupported.push(entry);
        }
    }

    // Display available entries
    println!("\n  Available GRUB menu entries:");

    if !target_supported.is_empty() {
        println!("  SEV-SNP supported entries (selectable):");
        for (idx, entry) in target_supported.iter().enumerate() {
            let default_marker = if entry.is_default { " (default)" } else { "" };
            println!("    [{}] Kernel: {}{}", idx, entry.kernel, default_marker);
            if let Some(ref initrd) = entry.initrd {
                println!("         Initrd: {}", initrd);
            }
            println!("         Parameters: {}", entry.params);
        }
    }

    if !target_unsupported.is_empty() {
        println!("\n  SEV-SNP unsupported entries (excluded from selection):");
        for entry in &target_unsupported {
            println!("    Kernel: {} (SEV-SNP not supported)", entry.kernel);
        }
    }

    // Select entry from supported list only
    let selected_entry: grub::GrubEntry = if target_supported.is_empty() {
        bail!("No SEV-SNP supported kernels found in target grub.cfg. Cannot proceed.");
    } else if target_supported.len() == 1 {
        let entry = target_supported.remove(0);
        println!("\n  Using single SEV-SNP supported menu entry:");
        println!("    Kernel: {}", entry.kernel);
        if let Some(ref initrd) = entry.initrd {
            println!("    Initrd: {}", initrd);
        } else {
            println!("    Initrd: (none)");
        }
        println!("    Parameters: {}", entry.params);
        entry
    } else if !interactive {
        // Auto-select GRUB default, fallback to first
        let selected_idx = target_supported
            .iter()
            .position(|e| e.is_default)
            .unwrap_or(0);
        let reason = if target_supported[selected_idx].is_default {
            "GRUB default"
        } else {
            "first available"
        };
        println!("\n  Auto-selected entry {} ({}):", selected_idx, reason);
        let entry = target_supported.remove(selected_idx);
        println!("    Kernel: {}", entry.kernel);
        if let Some(ref initrd) = entry.initrd {
            println!("    Initrd: {}", initrd);
        } else {
            println!("    Initrd: (none)");
        }
        println!("    Parameters: {}", entry.params);
        entry
    } else {
        // Ask user to select (--interactive mode)
        print!(
            "\n  Enter entry number (0-{}): ",
            target_supported.len() - 1
        );
        io::stdout()
            .flush()
            .map_err(|e| anyhow!("Failed to flush stdout: {}", e))?;

        let mut input = String::new();
        io::stdin()
            .read_line(&mut input)
            .map_err(|e| anyhow!("Failed to read user input: {}", e))?;

        let selected_idx: usize = input
            .trim()
            .parse()
            .map_err(|_| anyhow!("Invalid entry number: {}", input.trim()))?;

        if selected_idx >= target_supported.len() {
            bail!(
                "Entry number {} is out of range (0-{})",
                selected_idx,
                target_supported.len() - 1
            );
        }

        println!("\n  Selected entry {}:", selected_idx);
        let entry = target_supported.remove(selected_idx);
        println!("    Kernel: {}", entry.kernel);
        if let Some(ref initrd) = entry.initrd {
            println!("    Initrd: {}", initrd);
        } else {
            println!("    Initrd: (none)");
        }
        println!("    Parameters: {}", entry.params);
        entry
    };

    let kernel_path = if selected_entry.kernel.starts_with("/boot") {
        selected_entry.kernel.clone()
    } else {
        format!("/boot{}", selected_entry.kernel)
    };

    let initrd_path = selected_entry
        .initrd
        .as_deref()
        .map(|p| {
            if p.starts_with("/boot") {
                p.to_string()
            } else {
                format!("/boot{}", p)
            }
        })
        .ok_or_else(|| anyhow!("No initrd found in boot configuration"))?;

    // Read initrd from target image
    let initrd_data = g
        .read_file(&initrd_path)
        .map_err(|e| anyhow!("Failed to read initrd from {}: {:?}", initrd_path, e))?;

    // Read kernel from target image
    let kernel_data = g
        .read_file(&kernel_path)
        .map_err(|e| anyhow!("Failed to read kernel from {}: {:?}", kernel_path, e))?;

    Ok((kernel_data, initrd_data, selected_entry.params))
}

fn expand_rootfs(g: &guestfs::Handle, target_rootfs: &str, additional_bytes: u64) -> Result<()> {
    let target_dev = g
        .part_to_dev(target_rootfs)
        .map_err(|e| anyhow!("Failed to get device from target rootfs: {:?}", e))?;

    g.part_expand_gpt(&target_dev)
        .map_err(|e| anyhow!("Failed to expand GPT for target disk: {:?}", e))?;

    let part_num = g
        .part_to_partnum(target_rootfs)
        .map_err(|e| anyhow!("Failed to get partition number of target rootfs: {:?}", e))?;

    let parts = g
        .part_list(&target_dev)
        .map_err(|e| anyhow!("Failed to get partition lists on target rootfs: {:?}", e))?;

    let part_end = parts
        .iter()
        .find(|p| p.part_num == part_num)
        .map(|p| p.part_end)
        .ok_or_else(|| anyhow!("Failed to find the rootfs partition in the partition list"))?;

    // Round down to 1Mb
    let aligned_end_bytes = round_down_1mb(part_end + additional_bytes);

    // Convert to the last inclusive sector. Subtract 1 from bytes,
    // not from sectors to be on the safe side if round up above
    // changes.
    let end_sector = (aligned_end_bytes - 1) >> 9;

    g.part_resize(target_dev.as_str(), part_num, end_sector as i64)
        .map_err(|e| anyhow!("Failed to get resize target rootfs: {:?}", e))?;

    Ok(())
}

fn encrypt_and_copy_rootfs(
    g: &guestfs::Handle,
    scratch_rootfs: &str,
    source_rootfs: &str,
    target_rootfs: &str,
    vmk: &[u8],
    integrity: bool,
) -> Result<()> {
    use guestfs::{MkfsOptArgs, UmountOptArgs};

    // Mount scratch rootfs
    g.mount(scratch_rootfs, "/")
        .map_err(|e| anyhow!("Failed to mount /: {:?}", e))?;
    defer! {
        if let Err(e) = g.umount("/", UmountOptArgs::default()) {
            println!("WARN: Failed to umount /: {:?}", e);
        }
    }

    // Create target and source mountpoints
    let source_dir = "/source";
    let target_dir = "/target";
    g.mkdir(source_dir)
        .map_err(|e| anyhow!("Failed to create {}: {:?}", source_dir, e))?;
    defer! {
        if let Err(e) = g.rmdir(source_dir) {
            println!("WARN: Failed to rmdir {}: {:?}", source_dir, e);
        }
    }
    g.mkdir(target_dir)
        .map_err(|e| anyhow!("Failed to create {}: {:?}", target_dir, e))?;
    defer! {
        if let Err(e) = g.rmdir(target_dir) {
            println!("WARN: Failed to rmdir {}: {:?}", target_dir, e);
        }
    }

    // Mount source rootfs
    g.mount_ro(source_rootfs, source_dir)
        .map_err(|e| anyhow!("Failed to mount {}: {:?}", source_rootfs, e))?;
    defer! {
        if let Err(e) = g.umount(source_dir, UmountOptArgs::default()) {
            println!("WARN: Failed to umount {}: {:?}", source_dir, e);
        }
    }

    // Wipe target rootfs
    g.wipefs(target_rootfs)
        .map_err(|e| anyhow!("Failed to wipefs on target: {:?}", e))?;

    // Expand target rootfs to have some free space
    expand_rootfs(g, target_rootfs, REQUIRED_FREE_BYTES)?;

    // Convert VMK to string for LUKS
    let luks_key = hex::encode(vmk);

    if integrity {
        // luks_format has no integrity option, so cook our own command line
        println!("Format LUKS2 with dm-integrity (aes-gcm-random), wiping the partition...");
        g.debug(
            "sh",
            &[&format!(
                "printf %s {} | cryptsetup luksFormat --type luks2 \
                 --cipher aes-gcm-random --integrity aead --sector-size 4096 \
                 --batch-mode --key-file - {}",
                luks_key, target_rootfs
            )],
        )
        .map_err(|e| anyhow!("Failed to format LUKS with integrity: {:?}", e))?;
    } else {
        g.luks_format(target_rootfs, &luks_key, 0)
            .map_err(|e| anyhow!("Failed to format LUKS: {:?}", e))?;
    }

    // Set the LUKS label before luks_open: once dm-crypt holds the device via
    // bd_link_disk_holder, cryptsetup config cannot reopen the raw partition for
    // header modification (fails with "does not exist or access denied" on newer
    // kernel + cryptsetup 2.7+).  The guestfs Rust binding has no native
    // luks_set_label, so we fall back to the debug sh API.
    g.debug(
        "sh",
        &[&format!(
            "cryptsetup config {} --label {}",
            target_rootfs, LUKS_ROOT_LABEL
        )],
    )
    .map_err(|e| anyhow!("Failed to assign label for LUKS: {:?}", e))?;

    g.luks_open(target_rootfs, &luks_key, "cryptroot")
        .map_err(|e| anyhow!("Failed to open LUKS: {:?}", e))?;
    defer! {
        if let Err(e) = g.luks_close("/dev/mapper/cryptroot") {
            println!("WARN: Failed to close LUKS: {:?}", e);
        }
    }

    // Copy the source rootfs label to the target rootfs
    let rootfs_label = g
        .get_e2label(source_rootfs)
        .map_err(|e| anyhow!("Failed to get a label on source rootfs: {:?}", e))?;

    // Format the inner filesystem
    g.mkfs(
        "ext4",
        "/dev/mapper/cryptroot",
        MkfsOptArgs {
            label: rootfs_label.is_empty().then_some(rootfs_label.as_str()),
            ..Default::default()
        },
    )
    .map_err(|e| anyhow!("Failed to mkfs ext4: {:?}", e))?;

    g.mount("/dev/mapper/cryptroot", target_dir)
        .map_err(|e| anyhow!("Failed to mount /dev/mapper/cryptroot: {:?}", e))?;
    defer! {
        if let Err(e) = g.umount(target_dir, UmountOptArgs::default()) {
            println!("WARN: Failed to umount {}: {:?}", target_dir, e);
        }
    }

    // Copy files
    println!("Copying files from source to encrypted target...");
    for entry in g
        .ls(source_dir)
        .map_err(|e| anyhow!("Failed to `ls {}`: {:?}", source_dir, e))?
    {
        let src = format!("{}/{}", source_dir, entry);
        g.cp_a(&src, target_dir)
            .map_err(|e| anyhow!("Failed to copy {}: {:?}", src, e))?;
    }

    Ok(())
}

/// Locate the snpguard-client (musl) binary.
///
/// In Docker/installed deployments snpguard-client is placed alongside the
/// snpguard-image binary (e.g. both in /usr/local/bin/).  In local dev builds
/// it lives in the cargo MUSL target output directory.
fn find_snpguard_client() -> Result<PathBuf> {
    let exe_dir = std::env::current_exe()?
        .parent()
        .ok_or_else(|| anyhow!("Cannot get executable directory"))?
        .to_path_buf();

    // Installed/Docker: snpguard-client is a sibling of the snpguard-image binary.
    let sibling = exe_dir.join("snpguard-client");
    if sibling.exists() {
        return Ok(sibling);
    }

    // Local dev: snpguard-client is built with MUSL target (matches Makefile build-client).
    Ok(exe_dir.join("../x86_64-unknown-linux-musl/release/snpguard-client"))
}

/// Upload snpguard files and scripts into a guest image rootfs
#[allow(clippy::too_many_arguments)]
pub fn upload_snpguard_files(
    g: &guestfs::Handle,
    snpguard_client_path: &str,
    ca_pem_path: Option<&str>,
    identity_pub_path: &str,
    vmk_sealed_path: &str,
    attest_url: &str,
    attest_script: &[u8],
) -> Result<()> {
    // Create directories
    g.mkdir_p("/etc/snpguard")
        .map_err(|e| anyhow!("Failed to mkdir /etc/snpguard: {:?}", e))?;

    // Upload snpguard binary
    g.upload(snpguard_client_path, "/usr/bin/snpguard-client")
        .map_err(|e| anyhow!("Failed to upload /usr/bin/snpguard-client: {:?}", e))?;
    g.chmod(0o755, "/usr/bin/snpguard-client")
        .map_err(|e| anyhow!("Failed to chmod /usr/bin/snpguard-client: {:?}", e))?;

    // Upload config files.
    // ca.pem is only present for self-signed / private CA deployments.
    // For public CA (platform TLS) the initramfs client uses its built-in
    // webpki root bundle when /etc/snpguard/ca.pem is absent.
    if let Some(path) = ca_pem_path {
        g.upload(path, "/etc/snpguard/ca.pem")
            .map_err(|e| anyhow!("Failed to upload /etc/snpguard/ca.pem: {:?}", e))?;
    }
    g.upload(identity_pub_path, "/etc/snpguard/identity.pub")
        .map_err(|e| anyhow!("Failed to upload /etc/snpguard/identity.pub: {:?}", e))?;
    g.upload(vmk_sealed_path, "/etc/snpguard/vmk.sealed")
        .map_err(|e| anyhow!("Failed to upload /etc/snpguard/vmk.sealed: {:?}", e))?;
    g.write("/etc/snpguard/attest.url", attest_url.as_bytes())
        .map_err(|e| anyhow!("Failed to write /etc/snpguard/attest.url: {:?}", e))?;

    // Write initramfs hook script (embedded at compile time)
    g.write("/etc/initramfs-tools/hooks/snpguard", HOOK_SCRIPT)
        .map_err(|e| {
            anyhow!(
                "Failed to write /etc/initramfs-tools/hooks/snpguard: {:?}",
                e
            )
        })?;
    g.chmod(0o755, "/etc/initramfs-tools/hooks/snpguard")
        .map_err(|e| {
            anyhow!(
                "Failed to chmod /etc/initramfs-tools/hooks/snpguard: {:?}",
                e
            )
        })?;

    // Write local-top attestation script (embedded at compile time)
    g.write(
        "/etc/initramfs-tools/scripts/local-top/snpguard-attest",
        attest_script,
    )
    .map_err(|e| {
        anyhow!(
            "Failed to write /etc/initramfs-tools/scripts/local-top/snpguard-attest: {:?}",
            e
        )
    })?;
    g.chmod(
        0o755,
        "/etc/initramfs-tools/scripts/local-top/snpguard-attest",
    )
    .map_err(|e| {
        anyhow!(
            "Failed to chmod /etc/initramfs-tools/scripts/local-top/snpguard-attest: {:?}",
            e
        )
    })?;

    Ok(())
}

/// Rewrite the root entry in an fstab string.
///
/// Finds the line whose second column (mount point) is `/` and replaces the
/// first column (device) with `new_device` and the third column (fs type)
/// with `new_fstype`.  All other columns and all other lines are preserved
/// verbatim, including comments and blank lines.
fn rewrite_fstab_root(fstab: &str, new_device: &str, new_fstype: &str) -> Result<String> {
    let mut found = false;
    let mut lines: Vec<String> = Vec::new();

    for line in fstab.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            lines.push(line.to_string());
            continue;
        }
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if fields.len() >= 2 && fields[1] == "/" {
            found = true;
            let options = fields.get(3).copied().unwrap_or("defaults");
            let dump = fields.get(4).copied().unwrap_or("0");
            let pass = fields.get(5).copied().unwrap_or("0");
            lines.push(format!(
                "{}\t/\t{}\t{}\t{}\t{}",
                new_device, new_fstype, options, dump, pass
            ));
        } else {
            lines.push(line.to_string());
        }
    }

    if !found {
        bail!("No root (/) entry found in /etc/fstab");
    }

    let mut result = lines.join("\n");
    if fstab.ends_with('\n') {
        result.push('\n');
    }
    Ok(result)
}

/// Write grub overrides and update fstab.
///
/// Must be called after packages are installed and before
/// update-initramfs / update-grub so that both tools pick up all
/// changes on their first and only run.
fn configure_boot_for_encrypted_root(g: &guestfs::Handle) -> Result<()> {
    // Suppress PARTUUID/UUID in grub menu entries.  With
    // GRUB_DISABLE_LINUX_UUID and GRUB_DISABLE_LINUX_PARTUUID both
    // set to true, grub-mkconfig will emit the root device path
    // directly (e.g.  /dev/mapper/cryptroot from fstab) instead of a
    // UUID or PARTUUID that points to the raw partition.
    let grub_snippet = "GRUB_DISABLE_LINUX_UUID=true\nGRUB_DISABLE_LINUX_PARTUUID=true\n";
    g.mkdir_p("/etc/default/grub.d")
        .map_err(|e| anyhow!("Failed to create /etc/default/grub.d: {:?}", e))?;
    g.write(
        "/etc/default/grub.d/90_snpguard.cfg",
        grub_snippet.as_bytes(),
    )
    .map_err(|e| {
        anyhow!(
            "Failed to write /etc/default/grub.d/90_snpguard.cfg: {:?}",
            e
        )
    })?;

    // Rewrite /etc/fstab: point the root entry at the decrypted
    // mapper device so the kernel mounts the right filesystem after
    // initramfs unlocks LUKS.
    let fstab_bytes = g
        .read_file("/etc/fstab")
        .map_err(|e| anyhow!("Failed to read /etc/fstab: {:?}", e))?;
    let fstab_str = String::from_utf8(fstab_bytes)
        .map_err(|e| anyhow!("/etc/fstab is not valid UTF-8: {}", e))?;
    let new_fstab = rewrite_fstab_root(&fstab_str, "/dev/mapper/cryptroot", "ext4")?;
    g.write("/etc/fstab", new_fstab.as_bytes())
        .map_err(|e| anyhow!("Failed to write /etc/fstab: {:?}", e))?;

    Ok(())
}

/// Returns the space-joined list of linux-modules-extra-{version} package
/// names for each unique kernel version found in supported_kernels.
/// Returns an empty string when supported_kernels is empty.
fn compute_extra_modules_pkg(supported_kernels: &[String]) -> Result<String> {
    let mut seen = HashSet::new();
    for kernel in supported_kernels {
        let version = kernel_version_from_path(kernel)
            .map_err(|e| anyhow!("Failed to extract kernel version: {}", e))?;
        seen.insert(version);
    }
    Ok(seen
        .iter()
        .map(|s| format!("linux-modules-extra-{s}"))
        .collect::<Vec<_>>()
        .join(" "))
}

/// Runs apt-get dry-run to verify pkg availability, then installs it.
fn apt_install_with_dry_run(g: &guestfs::Handle, pkg: &str) -> Result<()> {
    g.sh(&format!("apt-get install --dry-run -y {}", pkg))
        .map_err(|_| {
            anyhow!(
                "{} is not available in apt. \
                 The kernel in this image is likely outdated: its extra-modules \
                 package is no longer in the repository. \
                 Please provide a newer base image.",
                pkg
            )
        })?;
    g.sh(&format!("apt install -y {}", pkg))
        .map_err(|e| anyhow!("Failed to install {}: {:?}", pkg, e))?;
    Ok(())
}

/// Regenerates initramfs and rewrites the grub configuration.
fn regenerate_initramfs(g: &guestfs::Handle) -> Result<()> {
    for cmd in ["update-initramfs -u -k all", "update-grub"] {
        g.sh(cmd)
            .map_err(|e| anyhow!("Failed to execute '{}': {:?}", cmd, e))?;
    }
    Ok(())
}

/// Installs required packages and regenerates initramfs/grub for a
/// no-hardening (unencrypted) target image. Skips LUKS, cryptsetup,
/// encrypted-root boot configuration, and snpguard hooks.
fn prepare_no_hardening_target(
    g: &guestfs::Handle,
    target_rootfs: &str,
    supported_kernels: &[String],
    boot_partition: &BootPartition,
) -> Result<()> {
    let dist_family = get_dist_family(g, target_rootfs)?;

    g.mount(target_rootfs, "/")
        .map_err(|e| anyhow!("Failed to mount {}: {:?}", target_rootfs, e))?;
    defer! {
        if let Err(e) = g.umount_all() {
            println!("WARN: Failed to umount all: {:?}", e);
        }
    }

    if let BootPartition::Boot(partnum) = boot_partition {
        let boot_dev = find_partition_dev(g, target_rootfs, *partnum)?;
        g.mount(&boot_dev, "/boot")
            .map_err(|e| anyhow!("Failed to mount boot partition {}: {:?}", boot_dev, e))?;
    }

    match dist_family {
        DistroFamily::Debian => {}
        DistroFamily::Ubuntu => {
            let pkg = compute_extra_modules_pkg(supported_kernels)?;
            if !pkg.is_empty() {
                for cmd in [
                    // --nohook resolv.conf: the appliance nameserver (1.1.1.1) is
                    // already in /etc/resolv.conf; dhcpcd would overwrite it with
                    // the DHCP-provided DNS, so we suppress that hook.
                    "dhcpcd -1 --nohook resolv.conf eth0",
                    "apt update -y",
                ] {
                    g.sh(cmd)
                        .map_err(|e| anyhow!("Failed to execute '{}': {:?}", cmd, e))?;
                }
                apt_install_with_dry_run(g, &pkg)?;
            }
        }
        DistroFamily::RedHat => bail!("RedHat distributions are not supported at the moment"),
    }

    regenerate_initramfs(g)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn install_snpguard_on_target(
    g: &guestfs::Handle,
    target_rootfs: &str,
    vmk: &[u8],
    supported_kernels: &[String],
    boot_partition: &BootPartition,
    snpguard_client_path: &str,
    ca_pem_path: Option<&str>,
    identity_pub_path: &str,
    vmk_sealed_path: &str,
    attest_url: &str,
    attest_script: &[u8],
) -> Result<()> {
    // Convert VMK to string for LUKS
    let luks_key = hex::encode(vmk);

    g.luks_open(target_rootfs, &luks_key, "cryptroot")
        .map_err(|e| anyhow!("Failed to open LUKS: {:?}", e))?;
    defer! {
        if let Err(e) = g.luks_close("/dev/mapper/cryptroot") {
            println!("WARN: Failed to close LUKS: {:?}", e);
        }
    }

    // Get distribution family
    let dist_family = get_dist_family(g, target_rootfs)?;

    // Mount target as /
    g.mount("/dev/mapper/cryptroot", "/")
        .map_err(|e| anyhow!("Failed to mount /dev/mapper/cryptroot: {:?}", e))?;
    defer! {
        if let Err(e) = g.umount_all() {
            println!("WARN: Failed to umount all: {:?}", e);
        }
    }

    // Mount separate /boot if needed
    if let BootPartition::Boot(partnum) = boot_partition {
        let boot_dev = find_partition_dev(g, target_rootfs, *partnum)?;
        let boot_mountpoint = "/boot";
        g.mount(&boot_dev, boot_mountpoint)
            .map_err(|e| anyhow!("Failed to mount boot partition {}: {:?}", boot_dev, e))?;
    }

    let extra_modules_pkg = if dist_family == DistroFamily::Ubuntu {
        compute_extra_modules_pkg(supported_kernels)?
    } else {
        String::new()
    };

    match dist_family {
        DistroFamily::Debian | DistroFamily::Ubuntu => {
            for cmd in [
                // --nohook resolv.conf: the appliance nameserver (1.1.1.1) is
                // already in /etc/resolv.conf; dhcpcd would overwrite it with
                // the DHCP-provided DNS, so we suppress that hook.
                "dhcpcd -1 --nohook resolv.conf eth0",
                "apt update -y",
                "apt install -y cryptsetup cryptsetup-initramfs",
            ] {
                g.sh(cmd)
                    .map_err(|e| anyhow!("Failed to execute '{}': {:?}", cmd, e))?;
            }
        }
        DistroFamily::RedHat => bail!("RedHat distributions are not supported at the moment"),
    }

    if !extra_modules_pkg.is_empty() {
        apt_install_with_dry_run(g, &extra_modules_pkg)?;
    }

    // Configure grub, fstab for the encrypted root.
    // Called after packages so cryptsetup-initramfs is available, and before
    // update-initramfs / update-grub so both tools see the new configuration.
    configure_boot_for_encrypted_root(g)?;

    // Upload required files
    upload_snpguard_files(
        g,
        snpguard_client_path,
        ca_pem_path,
        identity_pub_path,
        vmk_sealed_path,
        attest_url,
        attest_script,
    )?;

    regenerate_initramfs(g)?;

    Ok(())
}

/// Resize a QCOW2 image, increasing its size by `additional_bytes`.
pub fn resize_qcow2(image_path: &Path, additional_bytes: u64) -> Result<()> {
    if !image_path.exists() {
        bail!("Image file does not exist: {:?}", image_path);
    }

    // Run qemu-img resize
    let status = std::process::Command::new("qemu-img")
        .args(["resize"])
        .arg(image_path)
        .arg(format!("+{}", additional_bytes))
        .stdout(std::process::Stdio::null())
        .status()?;

    if !status.success() {
        bail!("qemu-img resize failed");
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_convert(
    in_image: &Path,
    out_image: &Path,
    out_staging: &Path,
    attest_url: Option<String>,
    ingestion_public_key: Option<PathBuf>,
    ca_cert: Option<PathBuf>,
    identity_pub: Option<PathBuf>,
    firmware: PathBuf,
    no_hardening: bool,
    interactive: bool,
    offline_attestation: bool,
    integrity: bool,
) -> Result<()> {
    let musl_client_path = find_snpguard_client()?;
    let musl_client_path = musl_client_path.to_string_lossy();

    // Verify musl client binary is present before doing any expensive work.
    if !no_hardening && !Path::new(musl_client_path.as_ref()).exists() {
        bail!(
            "snpguard-client (musl) not found at {musl_client_path}\n\
             Build it first:\n  make build-image"
        );
    }

    // Load config if available
    let config = load_config().ok();

    // Resolve attest_url (only required when not in no_hardening mode)
    if !no_hardening {
        let _url = attest_url
            .clone()
            .or_else(|| config.as_ref().and_then(|c| c.url.clone()))
            .ok_or_else(|| {
                anyhow!(
                    "Attestation URL not provided. Please run 'snpguard-client config login' first or provide --attest-url"
                )
            })?;
    }

    if out_staging.exists() && out_image.exists() {
        bail!(
            "Staging directory {:?} and output image file {:?} already exist",
            out_staging,
            out_image
        );
    }
    if out_staging.exists() {
        bail!("Staging directory already exists: {:?}", out_staging);
    }
    if out_image.exists() {
        bail!("Output image file already exists: {:?}", out_image);
    }
    // Create staging directory
    fs::create_dir_all(out_staging)?;
    let mut cleanup_guard = CleanupGuard::new(out_staging.to_path_buf());

    let vmk: Vec<u8>;
    let enc_unsealing_key_path: Option<PathBuf>;
    let sealed_vmk_file = out_staging.join("vmk.sealed");

    if !no_hardening {
        let ingestion_key_file = ingestion_public_key
            .or_else(|| ingestion_key_path().ok())
            .ok_or_else(|| {
                anyhow!(
                    "Ingestion public key not provided. Please run 'snpguard-client config login' first or provide --ingestion-public-key"
                )
            })?;

        if !ingestion_key_file.exists() {
            bail!(
                "Ingestion public key not found at {:?}. Please run 'snpguard-client config login' first or provide --ingestion-public-key",
                ingestion_key_file
            );
        }

        println!("Generating Volume Master Key (VMK)...");
        let mut vmk_inner = vec![0u8; 64];
        let mut rng = OsRng;
        rng.fill_bytes(&mut vmk_inner);
        let vmk_path = out_staging.join("vmk.bin");
        fs::write(&vmk_path, &vmk_inner)?;

        println!("Generating unsealing keypair...");
        let unsealing_priv_path = out_staging.join("unsealing.key");
        let unsealing_pub_path = out_staging.join("unsealing.pub");
        local_ops::generate_keys(&unsealing_priv_path, &unsealing_pub_path)?;

        println!("Sealing VMK with unsealing public key...");
        local_ops::encrypt_file(&unsealing_pub_path, &vmk_path, &sealed_vmk_file)?;

        // Remove unsealing public key (not needed after sealing)
        fs::remove_file(&unsealing_pub_path).context("Failed to remove unsealing public key")?;

        println!("Sealing unsealing private key with ingestion public key...");

        // Load ingestion public key
        let ingestion_pub_pem_str = fs::read_to_string(&ingestion_key_file).with_context(|| {
            format!(
                "Failed to read ingestion public key from {:?}",
                ingestion_key_file
            )
        })?;

        let ingestion_pub_pem = pem_parse(&ingestion_pub_pem_str)
            .context("Failed to parse ingestion public key PEM")?;

        if ingestion_pub_pem.tag() != "PUBLIC KEY" {
            bail!("Invalid ingestion public key PEM tag (expected PUBLIC KEY)");
        }

        let server_pub = <XWing as Kem>::PublicKey::from_bytes(ingestion_pub_pem.contents())
            .map_err(|e| {
                anyhow!(
                    "Invalid ingestion public key (not X-Wing), please re-run \
                     'snpguard-client config login' ({})",
                    e
                )
            })?;

        // Load unsealing private key
        let unsealing_priv_pem_str = fs::read_to_string(&unsealing_priv_path)
            .context("Failed to read unsealing private key")?;

        let unsealing_priv_pem = pem_parse(&unsealing_priv_pem_str)
            .context("Failed to parse unsealing private key PEM")?;

        if unsealing_priv_pem.tag() != "PRIVATE KEY" {
            bail!("Invalid unsealing private key PEM tag (expected PRIVATE KEY)");
        }

        let unsealing_priv_bytes: [u8; 32] = unsealing_priv_pem
            .contents()
            .try_into()
            .map_err(|_| anyhow!("Invalid unsealing private key length (expected 32 bytes)"))?;

        // Encrypt with HPKE
        let (encapped_key, mut sender_ctx) =
            hpke::setup_sender::<AesGcm256, HkdfSha256, XWing>(&OpModeS::Base, &server_pub, &[])
                .map_err(|e| anyhow!("HPKE setup failed: {}", e))?;

        let ciphertext = sender_ctx
            .seal(&unsealing_priv_bytes, &[])
            .map_err(|e| anyhow!("HPKE seal failed: {}", e))?;

        let encapped_bytes = encapped_key.to_bytes();
        let mut unsealing_key_encrypted =
            Vec::with_capacity(encapped_bytes.len() + ciphertext.len());
        unsealing_key_encrypted.extend_from_slice(&encapped_bytes);
        unsealing_key_encrypted.extend_from_slice(&ciphertext);

        // Save encrypted unsealing key
        let enc_key_path = out_staging.join("unsealing.key.enc");
        fs::write(&enc_key_path, &unsealing_key_encrypted)?;

        // Securely delete unencrypted unsealing private key
        println!("Securely deleting unencrypted unsealing private key...");
        secure_delete_file(&unsealing_priv_path)?;

        // Securely delete unencrypted VMK
        println!("Securely deleting unencrypted VMK...");
        secure_delete_file(&vmk_path)?;

        vmk = vmk_inner;
        enc_unsealing_key_path = Some(enc_key_path);
    } else {
        vmk = Vec::new();
        enc_unsealing_key_path = None;
    }

    println!("Copying the whole source image to target image...");
    fs::copy(in_image, out_image).with_context(|| {
        format!(
            "Failed to copy {} to {}",
            in_image.display(),
            out_image.display()
        )
    })?;
    cleanup_guard.register_file(out_image.to_path_buf());

    println!(
        "Increase the size of the target QCOW image by {}MB...",
        REQUIRED_FREE_BYTES >> 20
    );
    // Resize the disk with a 2MB buffer. This ensures enough
    // physical space for the 1MB alignment offset at the
    // start and the secondary GPT header at the end of the
    // disk.
    resize_qcow2(out_image, REQUIRED_FREE_BYTES + (2 << 20))?;

    println!("Preparing Guestfs context, launch appliance VM...");
    let (g, scratch_rootfs, source_rootfs, target_rootfs) =
        create_guestfs_context(in_image, out_image)?;

    // Inspect source image to verify SEV-SNP support
    println!("Inspecting source image for SEV-SNP kernel support...");
    let (supported_kernels, unsupported_count, boot_partition) =
        inspect_source_image_boot_data(&g, &source_rootfs)?;

    // Check if any kernels support SEV-SNP
    if supported_kernels.is_empty() {
        bail!(
            "No SEV-SNP supported kernels found in source image. Cannot proceed with conversion.\n\
            Found {} unsupported kernel(s). Please use an image with SEV-SNP enabled kernels.",
            unsupported_count
        );
    }

    println!(
        "\n  Found {} SEV-SNP supported kernel(s) and {} unsupported kernel(s)",
        supported_kernels.len(),
        unsupported_count
    );

    let sealed_vmk_path = sealed_vmk_file
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF8 path: {:?}", sealed_vmk_file))?;

    if !no_hardening {
        println!("Encrypting root filesystem with LUKS2...");
        encrypt_and_copy_rootfs(
            &g,
            &scratch_rootfs,
            &source_rootfs,
            &target_rootfs,
            &vmk,
            integrity,
        )?;

        // Resolve CA cert path.  ca.pem only exists when the server uses a self-signed
        // or private CA; for public CA deployments (platform TLS) it is intentionally
        // absent and the initramfs client falls back to its built-in webpki root bundle.
        // If --ca-cert is given explicitly the file must exist; otherwise treat a missing
        // default path as None (public CA case).
        let ca_cert_file: Option<PathBuf> = if let Some(explicit) = ca_cert {
            if !explicit.exists() {
                bail!("CA certificate not found at {:?}", explicit);
            }
            Some(explicit)
        } else {
            ca_cert_path().ok().filter(|p| p.exists())
        };
        let ca_cert_path_str: Option<&str> = match &ca_cert_file {
            Some(p) => Some(
                p.to_str()
                    .ok_or_else(|| anyhow::anyhow!("non-UTF8 path: {:?}", p))?,
            ),
            None => None,
        };
        let identity_pub_file = identity_pub
            .or_else(|| identity_pub_path().ok())
            .ok_or_else(|| {
                anyhow!(
                    "Identity public key not provided. Please run 'snpguard-client config login' first or provide --identity-pub"
                )
            })?;
        if !identity_pub_file.exists() {
            bail!(
                "Identity public key not found at {:?}. Please run 'snpguard-client config login' first or provide --identity-pub",
                identity_pub_file
            );
        }
        let identity_pub_path_str = identity_pub_file
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF8 path: {:?}", identity_pub_file))?;
        let attest_url_str = attest_url
            .or_else(|| config.as_ref().and_then(|c| c.url.clone()))
            .ok_or_else(|| {
                anyhow!(
                    "Attestation URL not provided. Please run 'snpguard-client config login' first or provide --attest-url"
                )
            })?;
        println!("Install snpguard-client on target and update initrd...");
        install_snpguard_on_target(
            &g,
            &target_rootfs,
            &vmk,
            &supported_kernels,
            &boot_partition,
            &musl_client_path,
            ca_cert_path_str,
            identity_pub_path_str,
            sealed_vmk_path,
            &attest_url_str,
            if offline_attestation {
                ATTEST_OFFLINE_SCRIPT
            } else {
                ATTEST_ONLINE_SCRIPT
            },
        )?;
        fs::remove_file(sealed_vmk_path).context("Failed to remove sealed VMK")?;
    } else {
        println!("Preparing no-hardening target (extra modules, initramfs, grub)...");
        prepare_no_hardening_target(&g, &target_rootfs, &supported_kernels, &boot_partition)?;
    }

    println!("Extract boot artifacts (kernel, initrd, params) from target image");
    let (kernel_data, initrd_data, kernel_params) = extract_boot_data(
        &g,
        &scratch_rootfs,
        &target_rootfs,
        &vmk,
        &supported_kernels,
        &boot_partition,
        no_hardening,
        interactive,
    )?;

    // Write artifacts to staging directory
    // Copy firmware (required)
    let firmware_dest = out_staging.join("firmware-code.fd");
    fs::copy(&firmware, &firmware_dest).with_context(|| {
        format!(
            "Failed to copy firmware from {:?} to {:?}",
            firmware, firmware_dest
        )
    })?;
    println!("Copied firmware to firmware-code.fd");

    // Write extracted repacked initrd
    let initrd_dest = out_staging.join("initrd.img");
    fs::write(&initrd_dest, &initrd_data).context("Failed to write repacked initrd")?;
    println!("Wrote repacked initrd to initrd.img");

    // Write extracted kernel
    let kernel_dest = out_staging.join("vmlinuz");
    fs::write(&kernel_dest, &kernel_data).context("Failed to write kernel")?;
    println!("Wrote kernel to vmlinuz");

    // Write kernel params
    let params_dest = out_staging.join("kernel-params.txt");
    fs::write(&params_dest, &kernel_params).context("Failed to write kernel params")?;
    println!("Wrote kernel params to kernel-params.txt");

    // Mark staging and target image as kept
    cleanup_guard.keep();

    println!("Image conversion completed successfully!");
    println!("  Output image: {:?}", out_image);
    println!("  Staging directory: {:?}", out_staging);
    if let Some(ref p) = enc_unsealing_key_path {
        println!("  Encrypted unsealing key: {:?}", p);
    }

    Ok(())
}

fn run_make_launch_config(
    staging_dir: &Path,
    vcpus: u32,
    vcpu_type: &str,
    allowed_smt: bool,
    allowed_debug: bool,
    allowed_migrate_ma: bool,
) -> Result<()> {
    if !staging_dir.exists() {
        bail!("Staging directory does not exist: {:?}", staging_dir);
    }

    let mut policy: GuestPolicy = Default::default();
    policy.set_smt_allowed(allowed_smt);
    policy.set_debug_allowed(allowed_debug);
    policy.set_migrate_ma_allowed(allowed_migrate_ma);

    let config = serde_json::json!({
        "vcpu-model": vcpu_type,
        "vcpu-count": vcpus,
        "guest-policy": format!("0x{:x}", u64::from(policy)),
    });

    let out_path = staging_dir.join("launch-config.json");
    let bytes = serde_json::to_vec_pretty(&config).context("Failed to serialize launch config")?;
    fs::write(&out_path, bytes).with_context(|| format!("Failed to write {:?}", out_path))?;

    println!("Written: {:?}", out_path);
    Ok(())
}

/// Embed boot artifacts into a QCOW2 image
///
/// This function implements an idempotent update of a boot partition
/// identified by filesystem label "launch_artifacts". If the
/// partition doesn't exist, it creates a new 512MB partition, formats
/// it as ext4, and sets the label. Then it wipes the partition and
/// extracts the bundle contents into a A/B directory structure.
fn run_embed(
    image_path: &Path,
    bundle_path: Option<&Path>,
    staging_dir: Option<&Path>,
) -> Result<()> {
    use guestfs::{AddDriveOptArgs, Handle, MkfsOptArgs};

    const LABEL: &str = "LAUNCH_ARTIFACTS";
    const PARTITION_SIZE_MB: u64 = 512;

    // Discovery
    let g = Handle::create().map_err(|e| anyhow!("Failed to create guestfs handle: {:?}", e))?;
    g.add_drive(
        &image_path.to_string_lossy(),
        AddDriveOptArgs {
            label: Some("source"),
            readonly: Some(false),
            format: Some("qcow2"),
            ..Default::default()
        },
    )
    .map_err(|e| anyhow!("Failed to add drive: {:?}", e))?;
    g.launch()
        .map_err(|e| anyhow!("Failed to launch guestfs: {:?}", e))?;

    // Disk labels
    let labels = g
        .list_disk_labels()
        .map_err(|e| anyhow!("Failed to list disk labels: {:?}", e))?;

    let disk = labels
        .iter()
        .find(|(label, _)| *label == "source")
        .map(|(_, disk)| disk)
        .ok_or_else(|| anyhow::anyhow!("Failed to find QCOW image by the label"))?;

    let parts = g
        .part_list(disk)
        .map_err(|e| anyhow!("Failed to get partition lists : {:?}", e))?;

    let mut target_partition = None;

    for p in parts {
        let candidate = format!("{}{}", disk, p.part_num);

        let label = g
            .vfs_label(&candidate)
            .map_err(|e| anyhow!("Failed to get FS label on {}: {:?}", candidate, e))?;

        if label == LABEL {
            target_partition = Some(candidate);
            break;
        }
    }

    // Try to find device by FS LABEL
    let (g, target_partition) = match target_partition {
        Some(dev) => {
            println!("Found a previously created LAUNCH_ARTIFACTS partition, wiping it...");

            // Wipefs partition
            g.wipefs(&dev)
                .map_err(|e| anyhow!("Failed to wipefs on target partition: {:?}", e))?;

            // Partition exists, proceed directly to population
            (g, dev)
        }
        _ => {
            // Create partition and populate

            // We must close the handle to resize the file safely
            g.shutdown()
                .map_err(|e| anyhow!("Failed to shutdown guestfs: {:?}", e))?;
            drop(g);

            println!(
                "Increase the size of the target QCOW image by {}MB...",
                PARTITION_SIZE_MB
            );

            // Resize the disk with a 2MB buffer. This ensures enough
            // physical space for the 1MB alignment offset at the
            // start and the secondary GPT header at the end of the
            // disk.
            resize_qcow2(image_path, (PARTITION_SIZE_MB + 2) << 20)?;

            // Create guestfs once again
            let g = Handle::create()
                .map_err(|e| anyhow!("Failed to create guestfs handle: {:?}", e))?;
            g.add_drive(
                &image_path.to_string_lossy(),
                AddDriveOptArgs {
                    label: Some("source"),
                    readonly: Some(false),
                    format: Some("qcow2"),
                    ..Default::default()
                },
            )
            .map_err(|e| anyhow!("Failed to add drive: {:?}", e))?;

            // Run appliance VM
            g.launch()
                .map_err(|e| anyhow!("Failed to launch guestfs: {:?}", e))?;

            // Disk labels
            let labels = g
                .list_disk_labels()
                .map_err(|e| anyhow!("Failed to list disk labels: {:?}", e))?;

            let disk = labels
                .iter()
                .find(|(label, _)| *label == "source")
                .map(|(_, disk)| disk)
                .ok_or_else(|| anyhow::anyhow!("Failed to find QCOW image by the label"))?;

            g.part_expand_gpt(disk)
                .map_err(|e| anyhow!("Failed to expand GPT for target disk: {:?}", e))?;

            // Calculate geometry
            let parts = g
                .part_list(disk)
                .map_err(|e| anyhow!("Failed to get partition list: {:?}", e))?;
            let last_end = parts.last().map(|p| p.part_end).ok_or_else(|| {
                anyhow::anyhow!("Failed to get the last partition; the disk is empty.")
            })?;

            // Align start to next 1MB
            let start = round_up_1mb(last_end);

            // End
            let end = start + (PARTITION_SIZE_MB << 20);

            let start_sector = start >> 9;
            let end_sector = (end - 1) >> 9;

            println!("Add new partition...");

            // Create primary partition
            g.part_add(disk, "p", start_sector as i64, end_sector as i64)
                .map_err(|e| anyhow!("Failed to add partition: {:?}", e))?;

            // Identify new partition (it is the last one)
            let parts = g
                .part_list(disk)
                .map_err(|e| anyhow!("Failed to get partition list: {:?}", e))?;
            let new_part_num = parts
                .last()
                .ok_or_else(|| anyhow!("Failed to find new partition"))?
                .part_num;
            let new_dev = format!("{}{}", disk, new_part_num);

            // Hand over control of the new handle
            (g, new_dev)
        }
    };

    println!("Format LAUNCH_ARTIFACTS partition as ext4...");

    // Population
    g.mkfs("ext4", &target_partition, MkfsOptArgs::default())
        .map_err(|e| anyhow!("Failed to format partition: {:?}", e))?;
    g.set_e2label(&target_partition, LABEL)
        .map_err(|e| anyhow!("Failed to set filesystem label: {:?}", e))?;
    g.mount(&target_partition, "/")
        .map_err(|e| anyhow!("Failed to mount partition: {:?}", e))?;

    println!("Populate the LAUNCH_ARTIFACTS partition with files from the bundle...");

    // Setup structure
    g.mkdir("/A")
        .map_err(|e| anyhow!("Failed to create /A directory: {:?}", e))?;
    g.mkdir("/B")
        .map_err(|e| anyhow!("Failed to create /B directory: {:?}", e))?;

    match (bundle_path, staging_dir) {
        (Some(bundle), None) => {
            use guestfs::TarInOptArgs;
            let bundle_str = bundle
                .to_str()
                .ok_or_else(|| anyhow!("non-UTF8 bundle path: {:?}", bundle))?;
            if bundle_str.ends_with("gz") {
                g.tgz_in(bundle_str, "/A")
                    .map_err(|e| anyhow!("Failed to extract tarball: {:?}", e))?;
            } else {
                g.tar_in(bundle_str, "/A", TarInOptArgs::default())
                    .map_err(|e| anyhow!("Failed to extract tarball: {:?}", e))?;
            }
        }
        (None, Some(dir)) => {
            let launch_config = dir.join("launch-config.json");
            if !launch_config.exists() {
                bail!(
                    "launch-config.json not found in {:?}\n\
                     Generate it first with:\n  \
                     snpguard-image make-launch-config \
                     --staging-dir {:?} \
                     --vcpus <N> --vcpu-type <TYPE> [--allowed-smt]",
                    dir,
                    dir
                );
            }
            for entry in fs::read_dir(dir)
                .with_context(|| format!("Failed to read staging dir {:?}", dir))?
            {
                let entry = entry?;
                let path = entry.path();
                if path.is_file() {
                    let path_str = path
                        .to_str()
                        .ok_or_else(|| anyhow!("non-UTF8 path: {:?}", path))?;
                    g.copy_in(path_str, "/A").map_err(|e| {
                        anyhow!("Failed to copy {:?} into partition: {:?}", path, e)
                    })?;
                }
            }
        }
        _ => unreachable!("clap ArgGroup ensures exactly one source is provided"),
    }

    // Create symlink (artifacts -> A)
    g.ln_s("A", "/artifacts")
        .map_err(|e| anyhow!("Failed to create symlink: {:?}", e))?;

    use guestfs::UmountOptArgs;
    g.umount("/", UmountOptArgs::default())
        .map_err(|e| anyhow!("Failed to unmount: {:?}", e))?;
    g.shutdown()
        .map_err(|e| anyhow!("Failed to shutdown guestfs: {:?}", e))?;

    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Keygen { priv_out, pub_out } => {
            local_ops::generate_keys(&priv_out, &pub_out)?;
            Ok(())
        }
        Command::Seal { pub_key, data, out } => {
            local_ops::encrypt_file(&pub_key, &data, &out)?;
            Ok(())
        }
        Command::Unseal {
            priv_key,
            sealed_data,
            out,
        } => {
            local_ops::decrypt_file(&priv_key, &sealed_data, &out)?;
            Ok(())
        }
        Command::Convert {
            in_image,
            out_image,
            out_staging,
            attest_url,
            ingestion_public_key,
            ca_cert,
            identity_pub,
            firmware,
            no_hardening,
            interactive,
            offline_attestation,
            integrity,
        } => run_convert(
            &in_image,
            &out_image,
            &out_staging,
            attest_url,
            ingestion_public_key,
            ca_cert,
            identity_pub,
            firmware,
            no_hardening,
            interactive,
            offline_attestation,
            integrity,
        ),
        Command::MakeLaunchConfig {
            staging_dir,
            vcpus,
            vcpu_type,
            allowed_smt,
            allowed_debug,
            allowed_migrate_ma,
        } => run_make_launch_config(
            &staging_dir,
            vcpus,
            &vcpu_type,
            allowed_smt,
            allowed_debug,
            allowed_migrate_ma,
        ),
        Command::Embed {
            image,
            in_bundle,
            in_staging,
        } => run_embed(&image, in_bundle.as_deref(), in_staging.as_deref()),
    }
}
