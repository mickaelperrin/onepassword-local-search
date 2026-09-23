// Spike: can an unbundled, unprovisioned binary keep a secret behind Touch ID in the
// Secure Enclave -- through CryptoKit, without the keychain?
//
// Why it matters: the keychain route was measured dead without a provisioning
// profile (see spike_keychain_entitlement.py) -- a biometric keychain item needs
// `keychain-access-groups`, which needs a profile. CryptoKit's Secure Enclave keys
// are different: the key never leaves the enclave, and what the caller gets back is
// an opaque `dataRepresentation` it stores itself. No keychain item is involved. If
// that works here, the daemon can seal the Master Unlock Key to the enclave and a
// restart costs a Touch ID instead of a master password.
//
// Measured on 2026-09-23, Darwin 25.6.0, a binary ad-hoc signed by the linker, with no
// bundle, no entitlement and no provisioning profile:
//
//   create            OK -- a 569-byte blob; no -34018, no kill at launch
//   seal              OK -- no prompt, as expected from the public half
//   open, new process OK -- a Touch ID prompt, then the secret, byte for byte
//   open, cancelled   refused -- LocalAuthentication -2 (user cancel), nothing opened,
//                     no password asked; measured through the daemon itself
//
// The keychain route died on exactly the entitlement this one does not need. Promoted
// to `onepassword_local_search/macos/enclave_helper.swift`.
//
//   create <blob>   make a key usable only with the current enrolled fingers
//   seal   <blob>   stdin -> stdout, public-key only: no prompt
//   open   <blob>   stdin -> stdout, private key: Touch ID
//
// Sealing is ECIES: an ephemeral P-256 key agrees with the enclave key's public half,
// HKDF-SHA256 derives an AES-GCM key. Output = ephemeral public key (64 bytes) + box.

import CryptoKit
import Foundation
import LocalAuthentication

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("error: \(message)\n".utf8))
    exit(1)
}

func accessControl() -> SecAccessControl {
    var error: Unmanaged<CFError>?
    guard let control = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], &error
    ) else { fail("access control: \(error!.takeRetainedValue())") }
    return control
}

func derive(_ shared: SharedSecret) -> SymmetricKey {
    shared.hkdfDerivedSymmetricKey(
        using: SHA256.self, salt: Data(), sharedInfo: Data("op-local secure enclave seal v1".utf8), outputByteCount: 32
    )
}

let arguments = CommandLine.arguments
guard arguments.count == 3 else { fail("usage: create|seal|open <blob>") }
let blobURL = URL(fileURLWithPath: arguments[2])
guard SecureEnclave.isAvailable else { fail("no Secure Enclave on this machine") }

switch arguments[1] {
case "create":
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: accessControl())
        try key.dataRepresentation.write(to: blobURL)
        print("created: \(key.dataRepresentation.count)-byte blob, public key \(key.publicKey.rawRepresentation.base64EncodedString().prefix(16))…")
    } catch { fail("create: \(error)") }

case "seal":
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: Data(contentsOf: blobURL))
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let symmetric = derive(try ephemeral.sharedSecretFromKeyAgreement(with: key.publicKey))
        let box = try AES.GCM.seal(FileHandle.standardInput.readDataToEndOfFile(), using: symmetric)
        FileHandle.standardOutput.write(ephemeral.publicKey.rawRepresentation + box.combined!)
    } catch { fail("seal: \(error)") }

case "open":
    do {
        let sealed = FileHandle.standardInput.readDataToEndOfFile()
        guard sealed.count > 64 else { fail("sealed input too short") }
        let context = LAContext()
        context.localizedReason = "unlock op-local after a restart"
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: Data(contentsOf: blobURL), authenticationContext: context
        )
        let ephemeral = try P256.KeyAgreement.PublicKey(rawRepresentation: sealed.prefix(64))
        let symmetric = derive(try key.sharedSecretFromKeyAgreement(with: ephemeral))
        FileHandle.standardOutput.write(try AES.GCM.open(AES.GCM.SealedBox(combined: sealed.dropFirst(64)), using: symmetric))
    } catch { fail("open: \(error)") }

default:
    fail("unknown command \(arguments[1])")
}
