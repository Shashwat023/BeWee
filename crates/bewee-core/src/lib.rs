//! Shared BeWee identity primitives.
//!
//! This crate contains local identity, certificate, and protected-key-storage
//! operations. It is deliberately independent of the web app, signaling,
//! pairing, and OpenMLS so those layers cannot silently become identity proof.

mod identity;
mod storage;

#[cfg(windows)]
mod windows_storage;

pub use identity::{
    DEVICE_CERTIFICATE_VERSION, DeviceCertificate, DeviceId, DevicePublicKey, DeviceSigningKey,
    Fingerprint, IdentityError, USER_IDENTITY_VERSION, UserIdentity, UserRootKey,
};
pub use storage::{KeySlot, KeyStorage, KeyStorageError, StoredKeyError};

#[cfg(windows)]
pub use windows_storage::WindowsDpapiKeyStorage;
