// Agent Signet — Native macOS Touch ID / Secure Enclave ECDSA P-256 Signer.
//
// Commands:
//   signet-touchid status [--key-dir <dir>]
//   signet-touchid init --tag io.agent-signet.touchid.<agent-id> [--key-dir <dir>]
//   signet-touchid sign --tag io.agent-signet.touchid.<agent-id> --reason "Approve <action>" [--key-dir <dir>]
//
// Uses CryptoKit's SecureEnclave.P256.Signing.PrivateKey backed by
// kSecAccessControlBiometryCurrentSet so hardware Touch ID enforcement works
// natively from a standalone CLI binary without requiring a Data Protection
// Keychain provisioning profile. Only the opaque Secure-Enclave-wrapped key
// handle (dataRepresentation) is stored on disk (0600); the raw private key
// never leaves the Apple Silicon Secure Enclave and cannot be used without a
// fresh physical Touch ID tap on this device.

import CryptoKit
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

struct Options {
    let cmd: String
    let tag: String
    let reason: String
    let keyDir: URL
    let noUI: Bool
}

func defaultKeyDir() -> URL {
    if let envDir = ProcessInfo.processInfo.environment["SIGNET_TOUCHID_KEY_DIR"],
       !envDir.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    {
        return URL(fileURLWithPath: (envDir as NSString).expandingTildeInPath, isDirectory: true)
    }
    return FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent(".agent-signet", isDirectory: true)
        .appendingPathComponent("touchid", isDirectory: true)
}

func parseArgs() -> Options {
    let args = Array(CommandLine.arguments.dropFirst())
    guard let cmd = args.first else {
        fail("Usage: signet-touchid <status|init|sign> [--tag <tag>] [--reason <text>] [--key-dir <dir>]")
    }
    var tag = "io.agent-signet.touchid.default"
    var reason = "Approve high-impact Agent Signet action"
    var keyDir = defaultKeyDir()
    var noUI = false
    var i = 1
    while i < args.count {
        if args[i] == "--tag", i + 1 < args.count {
            tag = args[i + 1]
            i += 2
        } else if args[i] == "--reason", i + 1 < args.count {
            reason = args[i + 1]
            i += 2
        } else if args[i] == "--key-dir", i + 1 < args.count {
            keyDir = URL(fileURLWithPath: (args[i + 1] as NSString).expandingTildeInPath, isDirectory: true)
            i += 2
        } else if args[i] == "--no-ui" {
            noUI = true
            i += 1
        } else {
            i += 1
        }
    }
    return Options(cmd: cmd, tag: tag, reason: reason, keyDir: keyDir, noUI: noUI)
}

func validatedKeyURL(keyDir: URL, tag: String) -> URL {
    let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
    guard !tag.isEmpty,
          tag != ".",
          tag != "..",
          !tag.contains(".."),
          tag.unicodeScalars.allSatisfy({ allowed.contains($0) })
    else {
        fail("Invalid key tag '\(tag)'. Allowed characters: A-Z, a-z, 0-9, '.', '_', '-'.")
    }
    return keyDir.appendingPathComponent("\(tag).sekey", isDirectory: false)
}

func printJSON(_ obj: [String: Any]) {
    let json = try! JSONSerialization.data(withJSONObject: obj, options: [])
    print(String(data: json, encoding: .utf8)!)
}

func cmdStatus(_ opts: Options) {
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
    printJSON([
        "biometry_available": biometryOK,
        "biometry_type": biometryType,
        "secure_enclave_available": SecureEnclave.isAvailable,
        "key_dir": opts.keyDir.path,
        "error": err?.localizedDescription ?? "",
    ])
}

func cmdInit(_ opts: Options) {
    guard SecureEnclave.isAvailable else {
        fail("Apple Secure Enclave is not available on this device.")
    }
    let keyURL = validatedKeyURL(keyDir: opts.keyDir, tag: opts.tag)
    if FileManager.default.fileExists(atPath: keyURL.path) {
        do {
            let blob = try Data(contentsOf: keyURL)
            let existing = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob)
            printJSON([
                "tag": opts.tag,
                "created": false,
                "pubkey_hex": hexString(existing.publicKey.x963Representation),
                "key_path": keyURL.path,
            ])
            return
        } catch {
            fail("Existing Secure Enclave key at '\(keyURL.path)' could not be loaded: \(error.localizedDescription)")
        }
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

    let privKey: SecureEnclave.P256.Signing.PrivateKey
    do {
        privKey = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
    } catch {
        fail("Failed to create Secure Enclave key: \(error.localizedDescription)")
    }

    do {
        try FileManager.default.createDirectory(
            at: opts.keyDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: opts.keyDir.path)
        try privKey.dataRepresentation.write(to: keyURL, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: keyURL.path)
    } catch {
        fail("Failed to save Secure Enclave key handle to '\(keyURL.path)': \(error.localizedDescription)")
    }

    printJSON([
        "tag": opts.tag,
        "created": true,
        "pubkey_hex": hexString(privKey.publicKey.x963Representation),
        "key_path": keyURL.path,
    ])
}

func cmdSign(_ opts: Options) {
    let keyURL = validatedKeyURL(keyDir: opts.keyDir, tag: opts.tag)
    guard FileManager.default.fileExists(atPath: keyURL.path) else {
        fail("No Secure Enclave key found for tag '\(opts.tag)' at '\(keyURL.path)'. Run `signet-touchid init --tag \(opts.tag)` first.")
    }
    let payload = FileHandle.standardInput.readDataToEndOfFile()
    guard !payload.isEmpty else {
        fail("Empty challenge payload on stdin.")
    }

    let blob: Data
    do {
        blob = try Data(contentsOf: keyURL)
    } catch {
        fail("Failed to read Secure Enclave key handle '\(keyURL.path)': \(error.localizedDescription)")
    }

    let ctx = LAContext()
    ctx.localizedReason = opts.reason
    ctx.touchIDAuthenticationAllowableReuseDuration = 0
    if opts.noUI {
        ctx.interactionNotAllowed = true
    }

    let privKey: SecureEnclave.P256.Signing.PrivateKey
    do {
        privKey = try SecureEnclave.P256.Signing.PrivateKey(
            dataRepresentation: blob,
            authenticationContext: ctx
        )
    } catch {
        fail("Failed to load Secure Enclave key handle: \(error.localizedDescription)")
    }

    let sig: P256.Signing.ECDSASignature
    do {
        sig = try privKey.signature(for: payload)
    } catch {
        fail("Touch ID authentication or Secure Enclave signing failed: \(error.localizedDescription)", code: 2)
    }

    printJSON([
        "tag": opts.tag,
        "pubkey_hex": hexString(privKey.publicKey.x963Representation),
        "signature_hex": hexString(sig.derRepresentation),
    ])
}

let opts = parseArgs()
switch opts.cmd {
case "status": cmdStatus(opts)
case "init": cmdInit(opts)
case "sign": cmdSign(opts)
default: fail("Unknown subcommand '\(opts.cmd)'. Expected status, init, or sign.")
}
