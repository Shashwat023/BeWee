use core::fmt;
use std::error::Error;

use zeroize::Zeroizing;

use crate::identity::{DeviceId, DevicePublicKey, DeviceSigningKey, UserIdentity, UserRootKey};

const ROOT_RECORD_MAGIC: &[u8; 4] = b"BWRK";
const DEVICE_RECORD_MAGIC: &[u8; 4] = b"BWDK";
const SECRET_RECORD_VERSION: u16 = 1;
const SEED_BYTES: usize = 32;
const DEVICE_ID_BYTES: usize = 16;

/// Separate storage namespaces for the account root and installation key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeySlot {
    UserRoot,
    DeviceSigning,
}

/// Failure from a protected platform key store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStorageError {
    NotFound,
    Unauthorized,
    /// On some platforms an incorrect user/key and damaged ciphertext are
    /// intentionally indistinguishable.
    ProtectedDataRejected,
    Corrupted,
    Unavailable,
    Io,
}

impl fmt::Display for KeyStorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotFound => "protected key record not found",
            Self::Unauthorized => "local authorization denied",
            Self::ProtectedDataRejected => "protected key record could not be opened",
            Self::Corrupted => "protected key record is corrupted",
            Self::Unavailable => "protected key storage unavailable",
            Self::Io => "protected key storage I/O failed",
        })
    }
}

impl Error for KeyStorageError {}

/// Error loading a secret key from a platform store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredKeyError {
    Storage(KeyStorageError),
    InvalidRecord,
}

impl fmt::Display for StoredKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(e) => e.fmt(f),
            Self::InvalidRecord => f.write_str("stored key record has an invalid format"),
        }
    }
}

impl Error for StoredKeyError {}

impl From<KeyStorageError> for StoredKeyError {
    fn from(value: KeyStorageError) -> Self {
        Self::Storage(value)
    }
}

/// Platform-independent boundary for persistent secret storage.
///
/// Implementations MUST use authenticated OS-protected storage or
/// authenticated encryption before writing to durable storage, enforce local
/// authorization before returning plaintext, and replace records atomically.
/// Never implement this trait by writing its input directly to a file or
/// ordinary preferences/configuration storage. Loaded buffers are zeroized
/// when dropped.
pub trait KeyStorage: Send + Sync {
    fn store_secret(&self, slot: KeySlot, secret: &[u8]) -> Result<(), KeyStorageError>;
    fn load_secret(&self, slot: KeySlot) -> Result<Zeroizing<Vec<u8>>, KeyStorageError>;
    fn delete_secret(&self, slot: KeySlot) -> Result<(), KeyStorageError>;
}

impl UserRootKey {
    /// Persist the root key in its own protected slot.
    pub fn store(&self, storage: &dyn KeyStorage) -> Result<(), KeyStorageError> {
        let mut record = Zeroizing::new(Vec::with_capacity(4 + 2 + SEED_BYTES));
        record.extend_from_slice(ROOT_RECORD_MAGIC);
        record.extend_from_slice(&SECRET_RECORD_VERSION.to_be_bytes());
        let seed = Zeroizing::new(self.secret_seed());
        record.extend_from_slice(&*seed);
        storage.store_secret(KeySlot::UserRoot, &record)
    }

    /// Load the root signing key and reconstruct its public identity.
    pub fn load(storage: &dyn KeyStorage) -> Result<(UserIdentity, Self), StoredKeyError> {
        let record = storage.load_secret(KeySlot::UserRoot)?;
        if record.len() != 4 + 2 + SEED_BYTES
            || &record[..4] != ROOT_RECORD_MAGIC
            || u16::from_be_bytes([record[4], record[5]]) != SECRET_RECORD_VERSION
        {
            return Err(StoredKeyError::InvalidRecord);
        }
        let mut seed = Zeroizing::new([0; SEED_BYTES]);
        seed.copy_from_slice(&record[6..]);
        Ok(UserRootKey::from_seed(&seed))
    }

    pub fn delete(storage: &dyn KeyStorage) -> Result<(), KeyStorageError> {
        storage.delete_secret(KeySlot::UserRoot)
    }
}

impl DeviceSigningKey {
    /// Persist the device key and its public ID in a separate protected slot.
    /// Keeping them in one record preserves installation identity on restart.
    pub fn store(
        &self,
        device_id: DeviceId,
        storage: &dyn KeyStorage,
    ) -> Result<(), KeyStorageError> {
        let mut record = Zeroizing::new(Vec::with_capacity(4 + 2 + DEVICE_ID_BYTES + SEED_BYTES));
        record.extend_from_slice(DEVICE_RECORD_MAGIC);
        record.extend_from_slice(&SECRET_RECORD_VERSION.to_be_bytes());
        record.extend_from_slice(device_id.as_bytes());
        let seed = Zeroizing::new(self.secret_seed());
        record.extend_from_slice(&*seed);
        storage.store_secret(KeySlot::DeviceSigning, &record)
    }

    /// Load the device ID and key from their own protected slot.
    pub fn load(
        storage: &dyn KeyStorage,
    ) -> Result<(DeviceId, DevicePublicKey, Self), StoredKeyError> {
        let record = storage.load_secret(KeySlot::DeviceSigning)?;
        if record.len() != 4 + 2 + DEVICE_ID_BYTES + SEED_BYTES
            || &record[..4] != DEVICE_RECORD_MAGIC
            || u16::from_be_bytes([record[4], record[5]]) != SECRET_RECORD_VERSION
        {
            return Err(StoredKeyError::InvalidRecord);
        }
        let mut id = [0; DEVICE_ID_BYTES];
        id.copy_from_slice(&record[6..6 + DEVICE_ID_BYTES]);
        let device_id = DeviceId::from_bytes(id);
        let mut seed = Zeroizing::new([0; SEED_BYTES]);
        seed.copy_from_slice(&record[6 + DEVICE_ID_BYTES..]);
        Ok(DeviceSigningKey::from_seed_and_id(&seed, device_id))
    }

    pub fn delete(storage: &dyn KeyStorage) -> Result<(), KeyStorageError> {
        storage.delete_secret(KeySlot::DeviceSigning)
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
    };

    use zeroize::Zeroizing;

    use super::{KeySlot, KeyStorage, KeyStorageError};

    /// In-memory test double only. It is not protected storage and must never
    /// be used by an application.
    #[derive(Clone, Default)]
    pub(crate) struct MemoryKeyStorage {
        records: Arc<Mutex<HashMap<KeySlot, Vec<u8>>>>,
        failure: Arc<Mutex<Option<KeyStorageError>>>,
    }

    impl MemoryKeyStorage {
        pub(crate) fn set_failure(&self, failure: Option<KeyStorageError>) {
            *self.failure.lock().unwrap() = failure;
        }

        pub(crate) fn corrupt(&self, slot: KeySlot) {
            if let Some(record) = self.records.lock().unwrap().get_mut(&slot) {
                record.clear();
            }
        }
    }

    impl KeyStorage for MemoryKeyStorage {
        fn store_secret(&self, slot: KeySlot, secret: &[u8]) -> Result<(), KeyStorageError> {
            if let Some(error) = *self.failure.lock().unwrap() {
                return Err(error);
            }
            self.records.lock().unwrap().insert(slot, secret.to_vec());
            Ok(())
        }

        fn load_secret(&self, slot: KeySlot) -> Result<Zeroizing<Vec<u8>>, KeyStorageError> {
            if let Some(error) = *self.failure.lock().unwrap() {
                return Err(error);
            }
            self.records
                .lock()
                .unwrap()
                .get(&slot)
                .cloned()
                .map(Zeroizing::new)
                .ok_or(KeyStorageError::NotFound)
        }

        fn delete_secret(&self, slot: KeySlot) -> Result<(), KeyStorageError> {
            if let Some(error) = *self.failure.lock().unwrap() {
                return Err(error);
            }
            self.records
                .lock()
                .unwrap()
                .remove(&slot)
                .map(|_| ())
                .ok_or(KeyStorageError::NotFound)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::tests_support::MemoryKeyStorage;
    use super::*;
    use crate::{DeviceSigningKey, UserRootKey};

    #[test]
    fn root_and_device_keys_round_trip_after_restart() {
        let storage = MemoryKeyStorage::default();
        let (identity, root) = UserRootKey::generate().unwrap();
        let (device_id, device_public, device_key) = DeviceSigningKey::generate().unwrap();
        root.store(&storage).unwrap();
        device_key.store(device_id, &storage).unwrap();

        let restarted_storage = storage.clone();
        let (loaded_identity, loaded_root) = UserRootKey::load(&restarted_storage).unwrap();
        let (loaded_id, loaded_public, loaded_device) =
            DeviceSigningKey::load(&restarted_storage).unwrap();
        assert_eq!(identity.fingerprint(), loaded_identity.fingerprint());
        assert_eq!(device_id, loaded_id);
        assert_eq!(device_public, loaded_public);
        let certificate = loaded_root
            .certify_device(&loaded_identity, loaded_id, &loaded_public)
            .unwrap();
        certificate.verify(&identity).unwrap();
        let challenge = b"bewee:test:stored-device-proof:v1";
        assert!(loaded_public.verify(challenge, &loaded_device.sign(challenge)));
    }

    #[test]
    fn root_and_device_keys_are_loaded_from_separate_slots() {
        let storage = MemoryKeyStorage::default();
        let (identity, root) = UserRootKey::generate().unwrap();
        let (device_id, device_public, device_key) = DeviceSigningKey::generate().unwrap();
        root.store(&storage).unwrap();
        device_key.store(device_id, &storage).unwrap();

        assert_eq!(UserRootKey::load(&storage).unwrap().0, identity);
        assert_eq!(DeviceSigningKey::load(&storage).unwrap().1, device_public);
        UserRootKey::delete(&storage).unwrap();
        assert!(matches!(
            UserRootKey::load(&storage),
            Err(StoredKeyError::Storage(KeyStorageError::NotFound))
        ));
        assert_eq!(DeviceSigningKey::load(&storage).unwrap().0, device_id);
    }

    #[test]
    fn unauthorized_and_corrupt_records_fail_closed() {
        let storage = MemoryKeyStorage::default();
        assert!(matches!(
            UserRootKey::load(&storage),
            Err(StoredKeyError::Storage(KeyStorageError::NotFound))
        ));

        let (_, root) = UserRootKey::generate().unwrap();
        root.store(&storage).unwrap();
        storage.set_failure(Some(KeyStorageError::Unauthorized));
        assert!(matches!(
            UserRootKey::load(&storage),
            Err(StoredKeyError::Storage(KeyStorageError::Unauthorized))
        ));

        storage.set_failure(None);
        storage.corrupt(KeySlot::UserRoot);
        assert!(matches!(
            UserRootKey::load(&storage),
            Err(StoredKeyError::InvalidRecord)
        ));
    }

    #[test]
    fn storage_failure_does_not_fall_back_to_plaintext() {
        let storage = MemoryKeyStorage::default();
        storage.set_failure(Some(KeyStorageError::Unavailable));
        let (_, root) = UserRootKey::generate().unwrap();
        assert_eq!(root.store(&storage), Err(KeyStorageError::Unavailable));
        assert!(matches!(
            UserRootKey::load(&storage),
            Err(StoredKeyError::Storage(KeyStorageError::Unavailable))
        ));
    }
}
