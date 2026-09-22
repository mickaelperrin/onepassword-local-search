// The daemon's Secure Enclave helper, compiled on first use by `macos/enclave.py`.
//
// A key inside the Secure Enclave, usable only with the fingers enrolled when it was
// made, seals the Master Unlock Keys the daemon hands it; opening the seal takes a
// Touch ID. The key never leaves the enclave: what is stored on disk is CryptoKit's
// opaque `dataRepresentation`, not a keychain item -- which is why this needs neither
// a provisioning profile nor `keychain-access-groups`, measured by
// `spikes/spike_secure_enclave.swift`.
//
//   create <blob>   make the key
//   seal   <blob>   stdin -> stdout, public half only: no prompt
//   open   <blob>   stdin -> stdout, private half: Touch ID
//
// ECIES: an ephemeral P-256 key agrees with the enclave key's public half, HKDF-SHA256
// derives an AES-GCM key. Output = ephemeral public key (64 bytes) + sealed box.
// Failures go to stderr with the error's domain and code, and exit 1.

import CryptoKit
import Foundation
import LocalAuthentication

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("error: \(message)\n".utf8))
    exit(1)
}

func describe(_ error: Error) -> String {
    let ns = error as NSError
    return "\(ns.domain) \(ns.code): \(ns.localizedDescription)"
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
    } catch { fail("create: \(describe(error))") }

case "seal":
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: Data(contentsOf: blobURL))
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let symmetric = derive(try ephemeral.sharedSecretFromKeyAgreement(with: key.publicKey))
        let box = try AES.GCM.seal(FileHandle.standardInput.readDataToEndOfFile(), using: symmetric)
        FileHandle.standardOutput.write(ephemeral.publicKey.rawRepresentation + box.combined!)
    } catch { fail("seal: \(describe(error))") }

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
    } catch { fail("open: \(describe(error))") }

default:
    fail("unknown command \(arguments[1])")
}
