use super::linux::Linux;
use crate::compute::profile::{Collection, ProfileData, RuntimeProfile};

pub fn profile(linux: &mut Linux) -> Collection<ProfileData> {
    let kvm = linux.path("/dev/kvm");
    let capabilities = celetix_probe::kvm_capabilities();
    if capabilities.is_err() {
        linux.issue("kvm", "kvm_capabilities_unavailable");
    }
    let accessible = match &capabilities {
        Ok(_) => Some(true),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => Some(false),
        Err(_) => None,
    };
    let capabilities = capabilities.ok();

    let endpoint = linux.path("/run/libvirt/libvirt-sock").try_exists();
    if endpoint.is_err() {
        linux.issue("libvirt", "read_failed");
    }
    let result = vec![
        RuntimeProfile {
            name: "kvm".into(),
            endpoint_present: kvm.exists(),
            accessible,
            version: capabilities
                .as_ref()
                .map(|value| format!("api:{}", value.api_version)),
            capabilities: capabilities.map_or_else(Vec::new, |value| {
                value
                    .capabilities
                    .into_iter()
                    .map(|(name, count)| format!("{name}:{count}"))
                    .collect()
            }),
            verified: false,
        },
        RuntimeProfile {
            name: "libvirt".into(),
            endpoint_present: endpoint.unwrap_or(false),
            accessible: None,
            verified: false,
            ..RuntimeProfile::default()
        },
    ];
    linux.issue("runtime", "execution_capabilities_not_verified");
    linux.finish(ProfileData::Runtime(result))
}
