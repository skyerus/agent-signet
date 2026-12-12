// Agent Signet — Native macOS Touch ID / Secure Enclave ECDSA P-256 Signer.
//
// Commands:
//   signet-touchid status
//   signet-touchid init --tag io.agent-signet.touchid.<agent-id>
//   signet-touchid sign --tag io.agent-signet.touchid.<agent-id> --reason "Approve <action>"
//
// Reads the exact Hub challenge payload from stdin when signing, prompts macOS Touch ID
// via LocalAuthentication + Secure Enclave (kSecAccessControlBiometryCurrentSet), and
// prints strict JSON containing the ASN.1 DER signature hex.

import Foundation
import LocalAuthentication
import Security

func fail(_ msg: String, code: Int32 = 1) -> Never {
    fputs("signet-touchid error: \(msg)\n", stderr)
    exit(code)
}

func hexString(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

func parseArgs() -> (cmd: String, tag: String, reason: String) {
    let args = Array(CommandLine.arguments.dropFirst())
    guard let cmd = args.first else {
        fail("Usage: signet-touchid <status|init|sign> [--tag <tag>] [--reason <text>]")
    }
    var tag = "io.agent-signet.touchid.default"
    var reason = "Approve high-impact Agent Signet action"
    var i = 1
    while i < args.count {
        if args[i] == "--tag", i + 1 < args.count {
            tag = args[i + 1]
            i += 2
        } else if args[i] == "--reason", i + 1 < args.count {
            reason = args[i + 1]
            i += 2
        } else {
            i += 1
        }
    }
    return (cmd, tag, reason)
}

func findPrivateKey(tag: String) -> SecKey? {
    let tagData = tag.data(using: .utf8)!
    let query: [String: Any] = [
        kSecClass as String: kSecClassKey,
        kSecAttrApplicationTag as String: tagData,
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecReturnRef as String: true,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let key = item else { return nil }
    return (key as! SecKey)
}

func exportPublicKeyHex(_ privKey: SecKey) -> String {
    guard let pubKey = SecKeyCopyPublicKey(privKey) else {
        fail("Failed to derive public key from Secure Enclave key.")
    }
    var err: Unmanaged<CFError>?
    guard let raw = SecKeyCopyExternalRepresentation(pubKey, &err) as Data? else {
        fail("Failed to export public key: \(err?.takeRetainedValue().localizedDescription ?? "unknown")")
    }
    return hexString(raw)
}

func cmdStatus() {
    let ctx = LAContext()
    var err: NSError?
    let biometryOK = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    let biometryType: String
    switch ctx.biometryType {
    case .touchID: biometryType = "touch_id"
    case .faceID: biometryType = "face_id"
    case .opticID: biometryType = "optic_id"
    default: biometryType = "none"
    }
    let out: [String: Any] = [
        "biometry_available": biometryOK,
        "biometry_type": biometryType,
        "error": err?.localizedDescription ?? "",
    ]
    let json = try! JSONSerialization.data(withJSONObject: out, options: [])
    print(String(data: json, encoding: .utf8)!)
}

func cmdInit(tag: String) {
    if let existing = findPrivateKey(tag: tag) {
        let out: [String: Any] = ["tag": tag, "created": false, "pubkey_hex": exportPublicKeyHex(existing)]
        let json = try! JSONSerialization.data(withJSONObject: out, options: [])
        print(String(data: json, encoding: .utf8)!)
        return
    }
    var accessErr: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        [.privateKeyUsage, .biometryCurrentSet],
        &accessErr
    ) else {
        fail("Failed to create SecAccessControl: \(accessErr?.takeRetainedValue().localizedDescription ?? "unknown")")
    }
    let tagData = tag.data(using: .utf8)!
    let attrs: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: 256,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
        kSecPrivateKeyAttrs as String: [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: tagData,
            kSecAttrAccessControl as String: access,
        ],
    ]
    var keyErr: Unmanaged<CFError>?
    guard let privKey = SecKeyCreateRandomKey(attrs as CFDictionary, &keyErr) else {
        fail("Failed to create Secure Enclave key: \(keyErr?.takeRetainedValue().localizedDescription ?? "unknown")")
    }
    let out: [String: Any] = ["tag": tag, "created": true, "pubkey_hex": exportPublicKeyHex(privKey)]
    let json = try! JSONSerialization.data(withJSONObject: out, options: [])
    print(String(data: json, encoding: .utf8)!)
}

func cmdSign(tag: String, reason: String) {
    guard let privKey = findPrivateKey(tag: tag) else {
        fail("No Secure Enclave key found for tag '\(tag)'. Run `signet-touchid init --tag \(tag)` first.")
    }
    let payload = FileHandle.standardInput.readDataToEndOfFile()
    guard !payload.isEmpty else {
        fail("Empty challenge payload on stdin.")
    }
    let ctx = LAContext()
    ctx.localizedReason = reason
    let sem = DispatchSemaphore(value: 0)
    var authOK = false
    var authErr: Error?
    ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, err in
        authOK = ok
        authErr = err
        sem.signal()
    }
    sem.wait()
    guard authOK else {
        fail("Touch ID authentication failed or cancelled: \(authErr?.localizedDescription ?? "denied")", code: 2)
    }

    var sigErr: Unmanaged<CFError>?
    guard let sig = SecKeyCreateSignature(privKey, .ecdsaSignatureMessageX962SHA256, payload as CFData, &sigErr) as Data? else {
        fail("Secure Enclave signing failed: \(sigErr?.takeRetainedValue().localizedDescription ?? "unknown")")
    }
    let out: [String: Any] = [
        "tag": tag,
        "pubkey_hex": exportPublicKeyHex(privKey),
        "signature_hex": hexString(sig),
    ]
    let json = try! JSONSerialization.data(withJSONObject: out, options: [])
    print(String(data: json, encoding: .utf8)!)
}

let (cmd, tag, reason) = parseArgs()
switch cmd {
case "status": cmdStatus()
case "init": cmdInit(tag: tag)
case "sign": cmdSign(tag: tag, reason: reason)
default: fail("Unknown subcommand '\(cmd)'. Expected status, init, or sign.")
}
