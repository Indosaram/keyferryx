//! Broker-owned device keys and persistence. No secret-export API is provided.
use std::{cell::RefCell, collections::HashMap, fmt, io, path::PathBuf};

use age::secrecy::ExposeSecret;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

const SERVICE: &str = "org.keyferryx.device";

/// Stable UUID v4 identifying a device, not an authorization capability.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct DeviceId(uuid::Uuid);
impl DeviceId {
    /// Generates a fresh device identifier.
    pub fn new() -> Self {
        Self(uuid::Uuid::new_v4())
    }
}
impl Default for DeviceId {
    fn default() -> Self {
        Self::new()
    }
}
impl std::str::FromStr for DeviceId {
    type Err = IdentityError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let id = uuid::Uuid::parse_str(value).map_err(|_| IdentityError::InvalidSecret)?;
        match id.get_version() {
            Some(uuid::Version::Random) => Ok(Self(id)),
            _ => Err(IdentityError::InvalidSecret),
        }
    }
}
impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Persistence failures never include serialized key material.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("identity file permissions must be 0600")]
    InsecurePermissions,
    #[error("file identity requires Linux and KEYFERRYX_ALLOW_FILE_IDENTITY=1")]
    FileFallbackDisabled,
    #[error("invalid serialized device identity")]
    InvalidSecret,
    #[error("identity storage I/O failed")]
    Io(#[from] io::Error),
    #[error("OS credential store unavailable")]
    Keyring(#[from] keyring::Error),
    #[cfg(target_os = "macos")]
    #[error("macOS access control failed")]
    Access(#[from] security_framework::base::Error),
}

/// Opaque, zeroizing serialized key pair. Debug never reveals its contents.
pub struct Secret(Zeroizing<Vec<u8>>);
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Broker storage adapter. Loaded bytes remain opaque outside this module.
pub trait IdentityStore {
    fn load(&self, device: DeviceId) -> Result<Option<Secret>, IdentityError>;
    fn store(&self, device: DeviceId, secret: &Secret) -> Result<(), IdentityError>;
    fn delete(&self, device: DeviceId) -> Result<(), IdentityError>;
}

/// Secret-bearing device identity; owned exclusively by the broker.
pub struct Identity {
    device: DeviceId,
    pub(crate) age: age::x25519::Identity,
    signing: SigningKey,
}
impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity([REDACTED])")
    }
}
impl Identity {
    pub const fn device_id(&self) -> DeviceId {
        self.device
    }
    pub fn recipient(&self) -> age::x25519::Recipient {
        self.age.to_public()
    }
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }
    /// Signs broker records without exporting the signing key.
    pub fn sign(&self, message: &[u8]) -> ed25519_dalek::Signature {
        self.signing.sign(message)
    }
}

/// Loads or creates keys for the broker ONLY. CLI/MCP clients must use broker IPC.
/// The caller must retain the public device ID across broker restarts.
///
/// # Errors
/// Returns storage errors or `InvalidSecret` for a malformed/mismatched item.
pub fn load_for_broker(
    store: &dyn IdentityStore,
    device: DeviceId,
) -> Result<Identity, IdentityError> {
    match store.load(device)? {
        Some(secret) => {
            let mut fields = secret.0.splitn(3, |byte| *byte == b'\n');
            let id = fields.next().ok_or(IdentityError::InvalidSecret)?;
            let seed = fields.next().ok_or(IdentityError::InvalidSecret)?;
            let age = fields.next().ok_or(IdentityError::InvalidSecret)?;
            if id != device.to_string().as_bytes() || seed.len() != 64 {
                return Err(IdentityError::InvalidSecret);
            }
            let mut bytes = Zeroizing::new([0u8; 32]);
            for (target, pair) in bytes.iter_mut().zip(seed.chunks_exact(2)) {
                let hex = std::str::from_utf8(pair).map_err(|_| IdentityError::InvalidSecret)?;
                *target = u8::from_str_radix(hex, 16).map_err(|_| IdentityError::InvalidSecret)?;
            }
            Ok(Identity {
                device,
                age: std::str::from_utf8(age)
                    .map_err(|_| IdentityError::InvalidSecret)?
                    .parse()
                    .map_err(|_| IdentityError::InvalidSecret)?,
                signing: SigningKey::from_bytes(&bytes),
            })
        }
        None => {
            use std::io::Write;
            let identity = Identity {
                device,
                age: age::x25519::Identity::generate(),
                signing: SigningKey::generate(&mut rand_core::OsRng),
            };
            let mut serialized = Zeroizing::new(Vec::new());
            writeln!(serialized, "{device}")?;
            let seed = Zeroizing::new(identity.signing.to_bytes());
            for byte in seed.iter() {
                write!(serialized, "{byte:02x}")?;
            }
            writeln!(serialized)?;
            serialized.extend_from_slice(identity.age.to_string().expose_secret().as_bytes());
            store.store(device, &Secret(serialized))?;
            Ok(identity)
        }
    }
}

/// Ephemeral storage for tests; never accesses the OS keystore.
#[derive(Default)]
pub struct MemoryStore(RefCell<HashMap<DeviceId, Secret>>);
impl fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MemoryStore([REDACTED])")
    }
}
impl IdentityStore for MemoryStore {
    fn load(&self, device: DeviceId) -> Result<Option<Secret>, IdentityError> {
        Ok(self
            .0
            .borrow()
            .get(&device)
            .map(|secret| Secret(secret.0.clone())))
    }
    fn store(&self, device: DeviceId, secret: &Secret) -> Result<(), IdentityError> {
        self.0.borrow_mut().insert(device, Secret(secret.0.clone()));
        Ok(())
    }
    fn delete(&self, device: DeviceId) -> Result<(), IdentityError> {
        self.0.borrow_mut().remove(&device);
        Ok(())
    }
}

/// Explicitly opted-in Linux fallback. The file contains unencrypted secret keys.
pub struct FileStore {
    path: PathBuf,
}
impl FileStore {
    /// # Errors
    /// Refuses non-Linux platforms or absent explicit opt-in.
    pub fn new(home: &std::path::Path) -> Result<Self, IdentityError> {
        if !cfg!(target_os = "linux")
            || std::env::var_os("KEYFERRYX_ALLOW_FILE_IDENTITY").as_deref()
                != Some(std::ffi::OsStr::new("1"))
        {
            return Err(IdentityError::FileFallbackDisabled);
        }
        eprintln!(
            "WARNING: file identity fallback stores device keys without OS keystore protection"
        );
        Ok(Self {
            path: home.join("identity.age"),
        })
    }
}
impl IdentityStore for FileStore {
    fn load(&self, _device: DeviceId) -> Result<Option<Secret>, IdentityError> {
        use std::io::Read;
        let mut file = match std::fs::File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if file.metadata()?.permissions().mode() & 0o777 != 0o600 {
                return Err(IdentityError::InsecurePermissions);
            }
        }
        let mut secret = Zeroizing::new(Vec::new());
        file.read_to_end(&mut secret)?;
        Ok(Some(Secret(secret)))
    }
    fn store(&self, _device: DeviceId, secret: &Secret) -> Result<(), IdentityError> {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&self.path)?;
        file.write_all(&secret.0)?;
        file.sync_all()?;
        Ok(())
    }
    fn delete(&self, _device: DeviceId) -> Result<(), IdentityError> {
        std::fs::remove_file(&self.path)?;
        Ok(())
    }
}

/// OS keystore adapter, service `org.keyferryx.device`, account `device:<UUID>`.
/// On macOS security-framework 3.x lacks safe SecAccess/trusted-application
/// construction and ItemAddOptions has no access-control setter. The safe
/// PasswordOptions API instead creates a device-local, unlocked-only item with
/// USER_PRESENCE: every read requires OS authentication, including broker reads.
/// This is NOT an executable ACL; signed-binary-only silent access is not claimed.
#[derive(Debug, Default)]
pub struct KeyringStore;
impl IdentityStore for KeyringStore {
    fn load(&self, device: DeviceId) -> Result<Option<Secret>, IdentityError> {
        #[cfg(target_os = "macos")]
        {
            let mut options = security_framework::passwords::PasswordOptions::new_generic_password(
                SERVICE,
                &format!("device:{device}"),
            );
            options.use_protected_keychain();
            match security_framework::passwords::generic_password(options) {
                Ok(bytes) => Ok(Some(Secret(Zeroizing::new(bytes)))),
                Err(error) if error.code() == -25300 => Ok(None),
                Err(error) => Err(error.into()),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            match keyring::Entry::new(SERVICE, &format!("device:{device}"))?.get_secret() {
                Ok(bytes) => Ok(Some(Secret(Zeroizing::new(bytes)))),
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(error) => Err(error.into()),
            }
        }
    }
    fn store(&self, device: DeviceId, secret: &Secret) -> Result<(), IdentityError> {
        #[cfg(target_os = "macos")]
        {
            use security_framework::{
                access_control::{ProtectionMode, SecAccessControl},
                passwords::{AccessControlOptions, PasswordOptions},
            };
            let mut options =
                PasswordOptions::new_generic_password(SERVICE, &format!("device:{device}"));
            options.use_protected_keychain();
            options.set_access_control(SecAccessControl::create_with_protection(
                Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
                AccessControlOptions::USER_PRESENCE.bits(),
            )?);
            security_framework::passwords::set_generic_password_options(&secret.0, options)?;
        }
        #[cfg(not(target_os = "macos"))]
        keyring::Entry::new(SERVICE, &format!("device:{device}"))?.set_secret(&secret.0)?;
        Ok(())
    }
    fn delete(&self, device: DeviceId) -> Result<(), IdentityError> {
        #[cfg(target_os = "macos")]
        {
            let mut options = security_framework::passwords::PasswordOptions::new_generic_password(
                SERVICE,
                &format!("device:{device}"),
            );
            options.use_protected_keychain();
            security_framework::passwords::delete_generic_password_options(options)?;
        }
        #[cfg(not(target_os = "macos"))]
        keyring::Entry::new(SERVICE, &format!("device:{device}"))?.delete_credential()?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/identity/mod.rs"]
mod tests;
