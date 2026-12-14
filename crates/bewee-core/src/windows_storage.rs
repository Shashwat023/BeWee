//! Windows current-user DPAPI-backed key storage.
//!
//! DPAPI protects each separate key record before it is written to disk. Its
//! default scope binds decryption to the same Windows user on this machine.
//! This is not hardware-backed and does not provide a per-use biometric prompt.

use core::{ffi::c_void, ptr};
use std::{
    env, fs,
    io::{Read, Write},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use zeroize::{Zeroize, Zeroizing};

use crate::storage::{KeySlot, KeyStorage, KeyStorageError};

const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
const MAX_PROTECTED_RECORD_BYTES: u64 = 4096;
const ROOT_ENTROPY: &[u8] = b"BeWee user root key slot v1";
const DEVICE_ENTROPY: &[u8] = b"BeWee device signing key slot v1";
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[link(name = "Crypt32")]
unsafe extern "system" {
    fn CryptProtectData(
        data_in: *const DataBlob,
        description: *const u16,
        optional_entropy: *const DataBlob,
        reserved: *mut c_void,
        prompt: *mut c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
    fn CryptUnprotectData(
        data_in: *const DataBlob,
        description: *mut *mut u16,
        optional_entropy: *const DataBlob,
        reserved: *mut c_void,
        prompt: *mut c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
}

#[link(name = "Kernel32")]
unsafe extern "system" {
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

/// Separate root/device records under the current user's local app data.
pub struct WindowsDpapiKeyStorage {
    directory: PathBuf,
}

impl WindowsDpapiKeyStorage {
    /// Open `%LOCALAPPDATA%\\BeWee\\keys` for the current Windows account.
    pub fn from_local_app_data() -> Result<Self, KeyStorageError> {
        let base = env::var_os("LOCALAPPDATA").ok_or(KeyStorageError::Unavailable)?;
        Ok(Self {
            directory: PathBuf::from(base).join("BeWee").join("keys"),
        })
    }

    /// Construct a store at a caller-selected directory. The caller is
    /// responsible for that directory's ACLs. Primarily useful for tests.
    pub fn at_directory(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }

    fn file_path(&self, slot: KeySlot) -> PathBuf {
        self.directory.join(match slot {
            KeySlot::UserRoot => "user-root.v1.dpapi",
            KeySlot::DeviceSigning => "device-signing.v1.dpapi",
        })
    }
}

impl KeyStorage for WindowsDpapiKeyStorage {
    fn store_secret(&self, slot: KeySlot, secret: &[u8]) -> Result<(), KeyStorageError> {
        let protected = protect(slot, secret)?;
        fs::create_dir_all(&self.directory).map_err(|_| KeyStorageError::Io)?;
        let destination = self.file_path(slot);
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temporary = self
            .directory
            .join(format!(".key-{}-{counter}.tmp", std::process::id()));

        let write_result = (|| {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
                .map_err(|_| KeyStorageError::Io)?;
            file.write_all(&protected)
                .map_err(|_| KeyStorageError::Io)?;
            file.sync_all().map_err(|_| KeyStorageError::Io)?;
            // The temporary and final files are on the same volume. Rename is
            // atomic on this platform; failure leaves the original record.
            fs::rename(&temporary, &destination).map_err(|_| KeyStorageError::Io)?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        write_result
    }

    fn load_secret(&self, slot: KeySlot) -> Result<Zeroizing<Vec<u8>>, KeyStorageError> {
        let path = self.file_path(slot);
        let metadata = fs::metadata(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                KeyStorageError::NotFound
            } else {
                KeyStorageError::Io
            }
        })?;
        if metadata.len() == 0 || metadata.len() > MAX_PROTECTED_RECORD_BYTES {
            return Err(KeyStorageError::Corrupted);
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        fs::File::open(path)
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .map_err(|_| KeyStorageError::Io)?;
        if bytes.len() as u64 != metadata.len() {
            return Err(KeyStorageError::Corrupted);
        }
        unprotect(slot, &bytes)
    }

    fn delete_secret(&self, slot: KeySlot) -> Result<(), KeyStorageError> {
        fs::remove_file(self.file_path(slot)).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                KeyStorageError::NotFound
            } else {
                KeyStorageError::Io
            }
        })
    }
}

fn protect(slot: KeySlot, secret: &[u8]) -> Result<Vec<u8>, KeyStorageError> {
    let input = data_blob(secret)?;
    let entropy = data_blob(entropy(slot))?;
    let mut output = DataBlob {
        cb_data: 0,
        pb_data: ptr::null_mut(),
    };
    // SAFETY: the input/entropy blobs point to live slices for this call;
    // output is writable; unused Win32 parameters are null.
    let ok = unsafe {
        CryptProtectData(
            &input,
            ptr::null(),
            &entropy,
            ptr::null_mut(),
            ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(KeyStorageError::Unavailable);
    }
    copy_and_free(output, false)
}

fn unprotect(slot: KeySlot, protected: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyStorageError> {
    let input = data_blob(protected)?;
    let entropy = data_blob(entropy(slot))?;
    let mut output = DataBlob {
        cb_data: 0,
        pb_data: ptr::null_mut(),
    };
    // SAFETY: the input/entropy blobs point to live slices for this call;
    // output is writable; unused Win32 parameters are null.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            ptr::null_mut(),
            &entropy,
            ptr::null_mut(),
            ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(KeyStorageError::ProtectedDataRejected);
    }
    copy_and_free(output, true).map(Zeroizing::new)
}

fn entropy(slot: KeySlot) -> &'static [u8] {
    match slot {
        KeySlot::UserRoot => ROOT_ENTROPY,
        KeySlot::DeviceSigning => DEVICE_ENTROPY,
    }
}

fn data_blob(bytes: &[u8]) -> Result<DataBlob, KeyStorageError> {
    let cb_data = u32::try_from(bytes.len()).map_err(|_| KeyStorageError::Corrupted)?;
    Ok(DataBlob {
        cb_data,
        pb_data: bytes.as_ptr().cast_mut(),
    })
}

fn copy_and_free(blob: DataBlob, sensitive: bool) -> Result<Vec<u8>, KeyStorageError> {
    if blob.pb_data.is_null() {
        return Err(KeyStorageError::Corrupted);
    }
    if blob.cb_data == 0 {
        // SAFETY: this is a DPAPI-allocated buffer returned to this caller.
        unsafe {
            LocalFree(blob.pb_data.cast());
        }
        return Err(KeyStorageError::Corrupted);
    }
    // SAFETY: DPAPI allocated this buffer and reports its byte length.
    let bytes = unsafe { std::slice::from_raw_parts(blob.pb_data, blob.cb_data as usize).to_vec() };
    if sensitive {
        // SAFETY: the returned buffer is writable DPAPI-owned memory. The
        // `zeroize` crate overwrites the complete slice before it is released.
        unsafe {
            std::slice::from_raw_parts_mut(blob.pb_data, blob.cb_data as usize).zeroize();
        }
    }
    // SAFETY: DPAPI output memory is released with LocalFree.
    unsafe {
        LocalFree(blob.pb_data.cast());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    use super::*;
    use crate::{DeviceSigningKey, UserRootKey};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn test_directory() -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("bewee-core-dpapi-test-{}-{id}", std::process::id()))
    }

    #[test]
    fn protected_records_survive_restart_and_keep_slots_separate() {
        let directory = test_directory();
        let first = WindowsDpapiKeyStorage::at_directory(&directory);
        let (identity, root) = UserRootKey::generate().unwrap();
        let (device_id, device_public, device) = DeviceSigningKey::generate().unwrap();
        root.store(&first).unwrap();
        // Replacing an existing record must succeed without deleting the
        // previous ciphertext before the new protected blob is ready.
        root.store(&first).unwrap();
        device.store(device_id, &first).unwrap();

        let restarted = WindowsDpapiKeyStorage::at_directory(&directory);
        let (loaded_identity, loaded_root) = UserRootKey::load(&restarted).unwrap();
        let (loaded_id, loaded_public, loaded_device) = DeviceSigningKey::load(&restarted).unwrap();
        assert_eq!(loaded_identity.fingerprint(), identity.fingerprint());
        assert_eq!(loaded_id, device_id);
        assert_eq!(loaded_public, device_public);
        let certificate = loaded_root
            .certify_device(&loaded_identity, loaded_id, &loaded_public)
            .unwrap();
        certificate.verify(&identity).unwrap();
        let challenge = b"bewee:test:dpapi-device:v1";
        assert!(loaded_public.verify(challenge, &loaded_device.sign(challenge)));
        UserRootKey::delete(&restarted).unwrap();
        assert!(matches!(
            UserRootKey::load(&restarted),
            Err(crate::StoredKeyError::Storage(KeyStorageError::NotFound))
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn wrong_slot_entropy_and_corrupted_ciphertext_are_rejected() {
        let directory = test_directory();
        let storage = WindowsDpapiKeyStorage::at_directory(&directory);
        let (_, root) = UserRootKey::generate().unwrap();
        root.store(&storage).unwrap();

        // Swapping the encrypted root blob into the device slot fails because
        // the DPAPI optional entropy is purpose-specific.
        fs::copy(
            storage.file_path(KeySlot::UserRoot),
            storage.file_path(KeySlot::DeviceSigning),
        )
        .unwrap();
        assert!(matches!(
            DeviceSigningKey::load(&storage),
            Err(crate::StoredKeyError::Storage(
                KeyStorageError::ProtectedDataRejected
            ))
        ));

        let root_path = storage.file_path(KeySlot::UserRoot);
        let mut bytes = fs::read(&root_path).unwrap();
        bytes[0] ^= 0x80;
        fs::write(root_path, bytes).unwrap();
        assert!(matches!(
            UserRootKey::load(&storage),
            Err(crate::StoredKeyError::Storage(
                KeyStorageError::ProtectedDataRejected
            ))
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn missing_record_is_reported_without_creating_storage() {
        let directory = test_directory();
        let storage = WindowsDpapiKeyStorage::at_directory(&directory);
        assert!(matches!(
            UserRootKey::load(&storage),
            Err(crate::StoredKeyError::Storage(KeyStorageError::NotFound))
        ));
        assert!(!directory.exists());
    }
}
