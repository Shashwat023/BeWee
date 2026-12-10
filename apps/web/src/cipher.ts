/**
 * Pluggable frame cipher.
 *
 * Every application frame passes through `seal` before it goes on the wire
 * and through `open` after it arrives. The real E2EE implementation
 * (OpenMLS, the selected candidate, see docs/architecture-decisions.md, OD-1)
 * will implement this interface; nothing else in the transport needs to change.
 */
export interface FrameCipher {
  readonly name: string;
  /** False until a real E2EE implementation is plugged in. */
  readonly endToEndEncrypted: boolean;
  seal(plaintext: Uint8Array): Promise<Uint8Array>;
  open(ciphertext: Uint8Array): Promise<Uint8Array>;
}

/**
 * PLACEHOLDER: no application-level encryption.
 * Traffic is still protected in transit by WebRTC's DTLS, but there is no
 * E2EE, no peer identity verification and no forward secrecy at the app layer.
 */
export const insecurePassthroughCipher: FrameCipher = {
  name: 'passthrough (no E2EE yet)',
  endToEndEncrypted: false,
  seal: async (plaintext) => plaintext,
  open: async (ciphertext) => ciphertext,
};
