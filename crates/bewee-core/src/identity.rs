use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const USER_IDENTITY_VERSION: u16 = 1;
pub const DEVICE_CERTIFICATE_VERSION: u16 = 1;

const DEVICE_ID_BYTES: usize = 16;
const PUBLIC_KEY_BYTES: usize = 32;
const SIGNATURE_BYTES: usize = 64;
const IDENTITY_FINGERPRINT_DOMAIN: &[u8] = b"bewee:user-identity:fingerprint:v1\0";
const DEVICE_CERTIFICATE_DOMAIN: &[u8] = b"bewee:device-certificate:v1\0";

/// An error encountered while creating or validating identity data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityError {
    RandomnessUnavailable,
    UnsupportedUserIdentityVersion(u16),
    UnsupportedDeviceCertificateVersion(u16),
    InvalidPublicKey,
    RootKeyDoesNotMatchIdentity,
    CertificateDoesNotMatchIdentity,
    InvalidCertificateSignature,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RandomnessUnavailable => f.write_str("operating-system randomness unavailable"),
            Self::UnsupportedUserIdentityVersion(v) => {
                write!(f, "unsupported user identity version: {v}")
            }
            Self::UnsupportedDeviceCertificateVersion(v) => {
                write!(f, "unsupported device certificate version: {v}")
            }
            Self::InvalidPublicKey => f.write_str("invalid Ed25519 public key"),
            Self::RootKeyDoesNotMatchIdentity => {
                f.write_str("root signing key does not match user identity")
            }
            Self::CertificateDoesNotMatchIdentity => {
                f.write_str("device certificate belongs to a different user identity")
            }
            Self::InvalidCertificateSignature => {
                f.write_str("invalid device certificate signature")
            }
        }
    }
}

impl std::error::Error for IdentityError {}

/// A user's public identity. The public key is the identity anchor; the
/// fingerprint is a stable display/check value and is not secret.
#[derive(Clone, PartialEq, Eq)]
pub struct UserIdentity {
    version: u16,
    public_key: [u8; PUBLIC_KEY_BYTES],
}

impl UserIdentity {
    /// Construct an identity from a public key received from another user.
    /// Invalid, weak, or non-canonical curve points and unsupported format
    /// versions are rejected.
    pub fn from_public_key(
        version: u16,
        public_key: [u8; PUBLIC_KEY_BYTES],
    ) -> Result<Self, IdentityError> {
        if version != USER_IDENTITY_VERSION {
            return Err(IdentityError::UnsupportedUserIdentityVersion(version));
        }
        parse_public_key(&public_key)?;
        Ok(Self {
            version,
            public_key,
        })
    }

    pub fn version(&self) -> u16 {
        self.version
    }

    pub fn public_key_bytes(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.public_key
    }

    /// SHA-256 over a domain-separated, versioned encoding of the root public
    /// key. It is stable across devices and does not expose private material.
    pub fn fingerprint(&self) -> Fingerprint {
        let mut hash = Sha256::new();
        hash.update(IDENTITY_FINGERPRINT_DOMAIN);
        hash.update(self.version.to_be_bytes());
        hash.update(self.public_key);
        Fingerprint(hash.finalize().into())
    }
}

impl fmt::Debug for UserIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserIdentity")
            .field("version", &self.version)
            .field("fingerprint", &self.fingerprint())
            .finish()
    }
}

/// Full SHA-256 public identity fingerprint.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Secret user root signing key. It can certify devices, but is intentionally
/// a different type from `DeviceSigningKey` and is never used for device
/// message signing by this module.
pub struct UserRootKey(SigningKey);

impl UserRootKey {
    /// Generate a root key using the operating system CSPRNG.
    pub fn generate() -> Result<(UserIdentity, Self), IdentityError> {
        let signing_key = generate_signing_key()?;
        let identity = UserIdentity {
            version: USER_IDENTITY_VERSION,
            public_key: signing_key.verifying_key().to_bytes(),
        };
        Ok((identity, Self(signing_key)))
    }

    pub(crate) fn secret_seed(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.0.to_bytes()
    }

    pub(crate) fn from_seed(seed: &[u8; PUBLIC_KEY_BYTES]) -> (UserIdentity, Self) {
        let signing_key = SigningKey::from_bytes(seed);
        let identity = UserIdentity {
            version: USER_IDENTITY_VERSION,
            public_key: signing_key.verifying_key().to_bytes(),
        };
        (identity, Self(signing_key))
    }

    /// Sign a device certificate. The identity must be the public half of this
    /// exact root key; a key cannot certify a different user's identity.
    pub fn certify_device(
        &self,
        identity: &UserIdentity,
        device_id: DeviceId,
        device_key: &DevicePublicKey,
    ) -> Result<DeviceCertificate, IdentityError> {
        if identity.version != USER_IDENTITY_VERSION {
            return Err(IdentityError::UnsupportedUserIdentityVersion(
                identity.version,
            ));
        }
        if self.0.verifying_key().to_bytes() != identity.public_key {
            return Err(IdentityError::RootKeyDoesNotMatchIdentity);
        }

        let mut certificate = DeviceCertificate {
            version: DEVICE_CERTIFICATE_VERSION,
            user_fingerprint: identity.fingerprint(),
            device_id,
            device_public_key: device_key.0,
            signature: [0; SIGNATURE_BYTES],
        };
        certificate.signature = self.0.sign(&certificate.signing_bytes()).to_bytes();
        Ok(certificate)
    }
}

/// Locally generated identifier for one app installation. This is not an
/// authentication credential; trust comes from the root-signed certificate.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceId([u8; DEVICE_ID_BYTES]);

impl DeviceId {
    pub fn generate() -> Result<Self, IdentityError> {
        let mut bytes = [0; DEVICE_ID_BYTES];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| IdentityError::RandomnessUnavailable)?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; DEVICE_ID_BYTES] {
        &self.0
    }

    pub(crate) fn from_bytes(bytes: [u8; DEVICE_ID_BYTES]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Validated public key for one device's independent signing key.
#[derive(Clone, PartialEq, Eq)]
pub struct DevicePublicKey([u8; PUBLIC_KEY_BYTES]);

impl DevicePublicKey {
    pub fn from_bytes(bytes: [u8; PUBLIC_KEY_BYTES]) -> Result<Self, IdentityError> {
        parse_public_key(&bytes)?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.0
    }

    /// Verify a device signature using strict Ed25519 checks.
    pub fn verify(&self, message: &[u8], signature: &[u8; SIGNATURE_BYTES]) -> bool {
        let Ok(key) = parse_public_key(&self.0) else {
            return false;
        };
        key.verify_strict(message, &Signature::from_bytes(signature))
            .is_ok()
    }
}

impl fmt::Debug for DevicePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DevicePublicKey")
            .field(&"[public key]")
            .finish()
    }
}

/// Secret signing key for one installation. It is independent of the root
/// key and is not accepted by `certify_device` in place of the root key.
pub struct DeviceSigningKey(SigningKey);

impl DeviceSigningKey {
    /// Generate a device key and ID using operating-system randomness.
    pub fn generate() -> Result<(DeviceId, DevicePublicKey, Self), IdentityError> {
        let signing_key = generate_signing_key()?;
        let public_key = DevicePublicKey(signing_key.verifying_key().to_bytes());
        let device_id = DeviceId::generate()?;
        Ok((device_id, public_key, Self(signing_key)))
    }

    pub(crate) fn secret_seed(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.0.to_bytes()
    }

    pub(crate) fn from_seed_and_id(
        seed: &[u8; PUBLIC_KEY_BYTES],
        device_id: DeviceId,
    ) -> (DeviceId, DevicePublicKey, Self) {
        let signing_key = SigningKey::from_bytes(seed);
        let public_key = DevicePublicKey(signing_key.verifying_key().to_bytes());
        (device_id, public_key, Self(signing_key))
    }

    /// Sign an application-defined message as this device. Callers must use a
    /// versioned, domain-separated message format for each protocol purpose.
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_BYTES] {
        self.0.sign(message).to_bytes()
    }
}

/// Versioned root-signed binding between a user identity and one device key.
/// All signed fields have fixed widths and a domain separator, so the signed
/// representation is unambiguous without a custom serialization dependency.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceCertificate {
    version: u16,
    user_fingerprint: Fingerprint,
    device_id: DeviceId,
    device_public_key: [u8; PUBLIC_KEY_BYTES],
    signature: [u8; SIGNATURE_BYTES],
}

impl DeviceCertificate {
    pub fn version(&self) -> u16 {
        self.version
    }

    pub fn user_fingerprint(&self) -> Fingerprint {
        self.user_fingerprint
    }

    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    pub fn device_public_key(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.device_public_key
    }

    /// Check the certificate version, key encodings, user binding, and root
    /// signature. This authenticates certificate issuance, not device
    /// possession; challenge signing belongs to a later authentication step.
    pub fn verify(&self, identity: &UserIdentity) -> Result<(), IdentityError> {
        if self.version != DEVICE_CERTIFICATE_VERSION {
            return Err(IdentityError::UnsupportedDeviceCertificateVersion(
                self.version,
            ));
        }
        if identity.version != USER_IDENTITY_VERSION {
            return Err(IdentityError::UnsupportedUserIdentityVersion(
                identity.version,
            ));
        }
        if self.user_fingerprint != identity.fingerprint() {
            return Err(IdentityError::CertificateDoesNotMatchIdentity);
        }
        parse_public_key(&self.device_public_key)?;
        let root_key = parse_public_key(&identity.public_key)?;
        let signature = Signature::from_bytes(&self.signature);
        root_key
            .verify_strict(&self.signing_bytes(), &signature)
            .map_err(|_| IdentityError::InvalidCertificateSignature)?;
        Ok(())
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            DEVICE_CERTIFICATE_DOMAIN.len() + 2 + 32 + DEVICE_ID_BYTES + PUBLIC_KEY_BYTES,
        );
        bytes.extend_from_slice(DEVICE_CERTIFICATE_DOMAIN);
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes.extend_from_slice(self.user_fingerprint.as_bytes());
        bytes.extend_from_slice(self.device_id.as_bytes());
        bytes.extend_from_slice(&self.device_public_key);
        bytes
    }

    #[cfg(test)]
    fn with_device_public_key(&self, public_key: [u8; PUBLIC_KEY_BYTES]) -> Self {
        Self {
            device_public_key: public_key,
            ..self.clone()
        }
    }

    #[cfg(test)]
    fn with_version(&self, version: u16) -> Self {
        Self {
            version,
            ..self.clone()
        }
    }
}

impl fmt::Debug for DeviceCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceCertificate")
            .field("version", &self.version)
            .field("user_fingerprint", &self.user_fingerprint)
            .field("device_id", &self.device_id)
            .field("device_public_key", &"[public key]")
            .field("signature", &"[signature]")
            .finish()
    }
}

fn generate_signing_key() -> Result<SigningKey, IdentityError> {
    let mut seed = [0u8; PUBLIC_KEY_BYTES];
    if OsRng.try_fill_bytes(&mut seed).is_err() {
        seed.zeroize();
        return Err(IdentityError::RandomnessUnavailable);
    }
    let key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    Ok(key)
}

fn parse_public_key(bytes: &[u8; PUBLIC_KEY_BYTES]) -> Result<VerifyingKey, IdentityError> {
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| IdentityError::InvalidPublicKey)?;
    // The library accepts ZIP-215 encodings. For identity keys, require one
    // canonical encoding and reject low-order keys before they are fingerprinted.
    if key.to_bytes() != *bytes || key.is_weak() {
        return Err(IdentityError::InvalidPublicKey);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_separate_root_and_device_keys_and_random_device_ids() {
        let (user, root_key) = UserRootKey::generate().unwrap();
        let (device_id_a, device_public_a, device_key_a) = DeviceSigningKey::generate().unwrap();
        let (device_id_b, device_public_b, _device_key_b) = DeviceSigningKey::generate().unwrap();

        assert_ne!(user.public_key_bytes(), device_public_a.as_bytes());
        assert_ne!(device_id_a, device_id_b);
        assert_ne!(device_public_a, device_public_b);
        let device_signature = device_key_a.sign(b"bewee:test:device-proof:v1");
        assert!(device_public_a.verify(b"bewee:test:device-proof:v1", &device_signature));
        assert!(!device_public_a.verify(b"bewee:test:other-purpose:v1", &device_signature));

        let certificate = root_key
            .certify_device(&user, device_id_a, &device_public_a)
            .unwrap();
        certificate.verify(&user).unwrap();
        // Keep the device secret live to show it is a separate generated key.
        drop(device_key_a);
    }

    #[test]
    fn root_signs_and_verifies_device_certificate() {
        let (user, root_key) = UserRootKey::generate().unwrap();
        let (device_id, device_public, _) = DeviceSigningKey::generate().unwrap();
        let certificate = root_key
            .certify_device(&user, device_id, &device_public)
            .unwrap();

        assert_eq!(certificate.version(), DEVICE_CERTIFICATE_VERSION);
        assert_eq!(certificate.device_id(), device_id);
        assert_eq!(certificate.device_public_key(), device_public.as_bytes());
        certificate.verify(&user).unwrap();
    }

    #[test]
    fn rejects_certificate_for_another_identity() {
        let (user_a, root_a) = UserRootKey::generate().unwrap();
        let (user_b, _) = UserRootKey::generate().unwrap();
        let (device_id, device_public, _) = DeviceSigningKey::generate().unwrap();
        let certificate = root_a
            .certify_device(&user_a, device_id, &device_public)
            .unwrap();

        assert_eq!(
            certificate.verify(&user_b),
            Err(IdentityError::CertificateDoesNotMatchIdentity)
        );
    }

    #[test]
    fn rejects_tampered_certificate_fields_and_signatures() {
        let (user, root_key) = UserRootKey::generate().unwrap();
        let (device_id, device_public, _) = DeviceSigningKey::generate().unwrap();
        let certificate = root_key
            .certify_device(&user, device_id, &device_public)
            .unwrap();

        let mut tampered_id = certificate.clone();
        tampered_id.device_id.0[0] ^= 1;
        assert_eq!(
            tampered_id.verify(&user),
            Err(IdentityError::InvalidCertificateSignature)
        );

        let mut tampered_signature = certificate.clone();
        tampered_signature.signature[0] ^= 1;
        assert_eq!(
            tampered_signature.verify(&user),
            Err(IdentityError::InvalidCertificateSignature)
        );
    }

    #[test]
    fn rejects_invalid_public_keys_and_certificate_versions() {
        assert_eq!(
            UserIdentity::from_public_key(USER_IDENTITY_VERSION, [0; PUBLIC_KEY_BYTES]),
            Err(IdentityError::InvalidPublicKey),
        );
        assert_eq!(
            DevicePublicKey::from_bytes([0; PUBLIC_KEY_BYTES]),
            Err(IdentityError::InvalidPublicKey),
        );
        let (user, root_key) = UserRootKey::generate().unwrap();
        let (device_id, device_public, _) = DeviceSigningKey::generate().unwrap();
        let certificate = root_key
            .certify_device(&user, device_id, &device_public)
            .unwrap();
        assert_eq!(
            certificate.with_version(2).verify(&user),
            Err(IdentityError::UnsupportedDeviceCertificateVersion(2)),
        );
        assert_eq!(
            certificate
                .with_device_public_key([0; PUBLIC_KEY_BYTES])
                .verify(&user),
            Err(IdentityError::InvalidPublicKey),
        );
    }

    #[test]
    fn rejects_a_root_key_that_does_not_match_the_identity() {
        let (user, _) = UserRootKey::generate().unwrap();
        let (_, other_root) = UserRootKey::generate().unwrap();
        let (device_id, device_public, _) = DeviceSigningKey::generate().unwrap();

        assert_eq!(
            other_root.certify_device(&user, device_id, &device_public),
            Err(IdentityError::RootKeyDoesNotMatchIdentity),
        );
    }

    #[test]
    fn identity_fingerprint_is_stable_and_versioned() {
        let (user, _) = UserRootKey::generate().unwrap();
        let imported =
            UserIdentity::from_public_key(user.version(), *user.public_key_bytes()).unwrap();

        assert_eq!(user.fingerprint(), imported.fingerprint());
        assert_eq!(user.fingerprint().to_hex().len(), 64);
        assert_eq!(
            user.fingerprint(),
            Fingerprint(
                Sha256::digest(
                    [
                        IDENTITY_FINGERPRINT_DOMAIN,
                        &user.version().to_be_bytes(),
                        user.public_key_bytes(),
                    ]
                    .concat()
                )
                .into()
            ),
        );
    }
}
