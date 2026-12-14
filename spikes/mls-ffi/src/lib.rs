//! Kotlin/Android entry points for the OpenMLS spike, generated with UniFFI.
//! This crate also adapts the platform-independent BeWee identity storage
//! contract to Android's Kotlin/Keystore implementation.
use std::{error::Error, fmt, sync::Arc};

use bewee_core::{DeviceSigningKey, KeySlot, KeyStorage, KeyStorageError, UserRootKey};

uniffi::setup_scaffolding!();

/// Storage slot identifiers crossing the UniFFI boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum AndroidKeySlot {
    UserRoot,
    DeviceSigning,
}

impl From<KeySlot> for AndroidKeySlot {
    fn from(slot: KeySlot) -> Self {
        match slot {
            KeySlot::UserRoot => Self::UserRoot,
            KeySlot::DeviceSigning => Self::DeviceSigning,
        }
    }
}

/// Errors returned by the Kotlin protected-storage bridge.
#[derive(Clone, Copy, Debug, uniffi::Error)]
pub enum AndroidKeyStorageBridgeError {
    NotFound,
    Unauthorized,
    ProtectedDataRejected,
    Corrupted,
    Unavailable,
    Io,
}

impl fmt::Display for AndroidKeyStorageBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl Error for AndroidKeyStorageBridgeError {}

impl From<AndroidKeyStorageBridgeError> for KeyStorageError {
    fn from(error: AndroidKeyStorageBridgeError) -> Self {
        match error {
            AndroidKeyStorageBridgeError::NotFound => Self::NotFound,
            AndroidKeyStorageBridgeError::Unauthorized => Self::Unauthorized,
            AndroidKeyStorageBridgeError::ProtectedDataRejected => Self::ProtectedDataRejected,
            AndroidKeyStorageBridgeError::Corrupted => Self::Corrupted,
            AndroidKeyStorageBridgeError::Unavailable => Self::Unavailable,
            AndroidKeyStorageBridgeError::Io => Self::Io,
        }
    }
}

/// Implemented by Kotlin. Calls are synchronous; callers must invoke the
/// exported Rust operations from a worker thread, never Android's UI thread.
#[uniffi::export(foreign)]
pub trait AndroidKeyStorageBackend: Send + Sync {
    fn store_secret(
        &self,
        slot: AndroidKeySlot,
        secret: Vec<u8>,
    ) -> Result<(), AndroidKeyStorageBridgeError>;
    fn load_secret(&self, slot: AndroidKeySlot) -> Result<Vec<u8>, AndroidKeyStorageBridgeError>;
    fn delete_secret(&self, slot: AndroidKeySlot) -> Result<(), AndroidKeyStorageBridgeError>;
}

/// The Android adapter implements the same platform-neutral storage contract
/// as the Windows and future platform adapters. Kotlin owns OS APIs only.
pub struct AndroidKeyStorageAdapter {
    backend: Arc<dyn AndroidKeyStorageBackend>,
}

impl AndroidKeyStorageAdapter {
    pub fn new(backend: Arc<dyn AndroidKeyStorageBackend>) -> Self {
        Self { backend }
    }
}

impl KeyStorage for AndroidKeyStorageAdapter {
    fn store_secret(&self, slot: KeySlot, secret: &[u8]) -> Result<(), KeyStorageError> {
        let mut copy = secret.to_vec();
        let result = self.backend.store_secret(slot.into(), copy.clone());
        copy.fill(0);
        result.map_err(Into::into)
    }

    fn load_secret(&self, slot: KeySlot) -> Result<zeroize::Zeroizing<Vec<u8>>, KeyStorageError> {
        self.backend
            .load_secret(slot.into())
            .map(zeroize::Zeroizing::new)
            .map_err(Into::into)
    }

    fn delete_secret(&self, slot: KeySlot) -> Result<(), KeyStorageError> {
        self.backend.delete_secret(slot.into()).map_err(Into::into)
    }
}

/// Creates a fresh root and device key pair for exercising encrypted storage.
#[uniffi::export]
pub fn identity_storage_create_and_store(backend: Arc<dyn AndroidKeyStorageBackend>) -> String {
    let storage = AndroidKeyStorageAdapter::new(backend);
    let (identity, root) = match UserRootKey::generate() {
        Ok(value) => value,
        Err(error) => return format!("FAIL identity generation: {error}"),
    };
    let (device_id, device_public, device) = match DeviceSigningKey::generate() {
        Ok(value) => value,
        Err(error) => return format!("FAIL device generation: {error}"),
    };
    if let Err(error) = root.store(&storage) {
        return format!("FAIL root slot: {error}");
    }
    if let Err(error) = device.store(device_id, &storage) {
        return format!("FAIL device slot (root may already be stored): {error}");
    }
    let signature = device.sign(b"bewee:android-storage-smoke-test:v1");
    if !device_public.verify(b"bewee:android-storage-smoke-test:v1", &signature) {
        return "FAIL generated device key verification".into();
    }
    format!(
        "PASS stored separate root and device keys\nIdentity fingerprint: {}\nDevice ID: {:?}",
        identity.fingerprint(),
        device_id
    )
}

/// Reloads both slots and checks that the root identity and device record
/// reconstruct correctly after the caller creates a new adapter instance.
#[uniffi::export]
pub fn identity_storage_load_and_verify(backend: Arc<dyn AndroidKeyStorageBackend>) -> String {
    let storage = AndroidKeyStorageAdapter::new(backend);
    let (identity, root) = match UserRootKey::load(&storage) {
        Ok(value) => value,
        Err(error) => return format!("FAIL root load: {error}"),
    };
    let (device_id, device_public, device) = match DeviceSigningKey::load(&storage) {
        Ok(value) => value,
        Err(error) => return format!("FAIL device load: {error}"),
    };
    let certificate = match root.certify_device(&identity, device_id, &device_public) {
        Ok(value) => value,
        Err(error) => return format!("FAIL device certificate: {error}"),
    };
    if let Err(error) = certificate.verify(&identity) {
        return format!("FAIL certificate verification: {error}");
    }
    let challenge = b"bewee:android-storage-smoke-test:v1";
    if !device_public.verify(challenge, &device.sign(challenge)) {
        return "FAIL device key verification".into();
    }
    format!(
        "PASS loaded and verified both slots\nIdentity fingerprint: {}\nDevice ID: {:?}",
        identity.fingerprint(),
        device_id
    )
}

/// Loads only the user-root slot, useful for checking that slots fail
/// independently during on-device storage tests.
#[uniffi::export]
pub fn identity_storage_load_root(backend: Arc<dyn AndroidKeyStorageBackend>) -> String {
    let storage = AndroidKeyStorageAdapter::new(backend);
    match UserRootKey::load(&storage) {
        Ok((identity, _root)) => format!(
            "PASS root slot loaded\nIdentity fingerprint: {}",
            identity.fingerprint()
        ),
        Err(error) => format!("FAIL root slot: {error}"),
    }
}

/// Loads only the device slot and proves possession with a local challenge.
#[uniffi::export]
pub fn identity_storage_load_device(backend: Arc<dyn AndroidKeyStorageBackend>) -> String {
    let storage = AndroidKeyStorageAdapter::new(backend);
    match DeviceSigningKey::load(&storage) {
        Ok((device_id, public_key, private_key)) => {
            let challenge = b"bewee:android-storage-device-check:v1";
            if public_key.verify(challenge, &private_key.sign(challenge)) {
                format!("PASS device slot loaded\nDevice ID: {device_id:?}")
            } else {
                "FAIL device signing check".into()
            }
        }
        Err(error) => format!("FAIL device slot: {error}"),
    }
}

/// Deletes both slots. A partial failure is reported explicitly so the user
/// can retry; no fallback keys are generated.
#[uniffi::export]
pub fn identity_storage_delete(backend: Arc<dyn AndroidKeyStorageBackend>) -> String {
    let storage = AndroidKeyStorageAdapter::new(backend);
    let root = UserRootKey::delete(&storage);
    let device = DeviceSigningKey::delete(&storage);
    match (root, device) {
        (Ok(()), Ok(())) => "PASS deleted both key slots".into(),
        (root, device) => format!("FAIL delete results: root={root:?}, device={device:?}"),
    }
}

/// Two devices, one MLS group, one encrypted message. Returns "PASS ..." or "FAIL ...".
#[uniffi::export]
pub fn mls_roundtrip() -> String {
    match mls_spike::roundtrip() {
        Ok(s) => format!("PASS roundtrip: {s}"),
        Err(e) => format!("FAIL roundtrip: {e}"),
    }
}

/// The full multi-device scenario from docs/crypto-spike-plan.md.
#[uniffi::export]
pub fn mls_scenario() -> String {
    let r = mls_spike::scenario();
    format!(
        "{}\n{}",
        if r.all_ok() {
            "ALL PASS"
        } else {
            "SOME FAILED"
        },
        r.render()
    )
}

#[cfg(test)]
mod android_storage_tests {
    use std::{collections::HashMap, sync::Mutex};

    use super::*;

    #[derive(Default)]
    struct MemoryBackend(Mutex<HashMap<AndroidKeySlot, Vec<u8>>>);

    impl AndroidKeyStorageBackend for MemoryBackend {
        fn store_secret(
            &self,
            slot: AndroidKeySlot,
            secret: Vec<u8>,
        ) -> Result<(), AndroidKeyStorageBridgeError> {
            self.0.lock().unwrap().insert(slot, secret);
            Ok(())
        }

        fn load_secret(
            &self,
            slot: AndroidKeySlot,
        ) -> Result<Vec<u8>, AndroidKeyStorageBridgeError> {
            self.0
                .lock()
                .unwrap()
                .get(&slot)
                .cloned()
                .ok_or(AndroidKeyStorageBridgeError::NotFound)
        }

        fn delete_secret(&self, slot: AndroidKeySlot) -> Result<(), AndroidKeyStorageBridgeError> {
            self.0
                .lock()
                .unwrap()
                .remove(&slot)
                .map(|_| ())
                .ok_or(AndroidKeyStorageBridgeError::NotFound)
        }
    }

    #[test]
    fn adapter_keeps_root_and_device_slots_separate() {
        let backend = Arc::new(MemoryBackend::default());
        let storage = AndroidKeyStorageAdapter::new(backend.clone());
        storage
            .store_secret(KeySlot::UserRoot, b"root record")
            .unwrap();
        storage
            .store_secret(KeySlot::DeviceSigning, b"device record")
            .unwrap();

        assert_eq!(
            &*storage.load_secret(KeySlot::UserRoot).unwrap(),
            b"root record"
        );
        assert_eq!(
            &*storage.load_secret(KeySlot::DeviceSigning).unwrap(),
            b"device record"
        );
        storage.delete_secret(KeySlot::UserRoot).unwrap();
        assert_eq!(
            storage.load_secret(KeySlot::UserRoot).unwrap_err(),
            KeyStorageError::NotFound
        );
        assert_eq!(
            &*storage.load_secret(KeySlot::DeviceSigning).unwrap(),
            b"device record"
        );
    }

    #[test]
    fn adapter_maps_authentication_and_corruption_failures() {
        assert_eq!(
            KeyStorageError::from(AndroidKeyStorageBridgeError::Unauthorized),
            KeyStorageError::Unauthorized
        );
        assert_eq!(
            KeyStorageError::from(AndroidKeyStorageBridgeError::ProtectedDataRejected),
            KeyStorageError::ProtectedDataRejected
        );
        assert_eq!(
            KeyStorageError::from(AndroidKeyStorageBridgeError::Corrupted),
            KeyStorageError::Corrupted
        );
    }
}
