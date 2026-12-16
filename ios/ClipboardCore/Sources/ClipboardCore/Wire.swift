import CoreFoundation
import Crypto
import Foundation

public struct WireFailure: Error, Equatable {
    public let code: String

    init(_ code: String) {
        self.code = code
    }
}

typealias WireObject = [String: Any]

let handshakeLimit = 16 * 1024
let frameLimit = 800 * 1024
let textLimit = 96 * 1024
let maximumClock: Int64 = 9_007_199_254_740_991
let textMIME = "text/plain;charset=utf-8"
let textProfile = "clipboard_text_v1"
let textOnlyProfile = "clipboard_text_only_v1"
let pullProfile = "clipboard_pull_v1"

func require(_ condition: Bool, _ code: String) throws {
    guard condition else { throw WireFailure(code) }
}

func nowMillis() -> Int64 {
    Int64(Date().timeIntervalSince1970 * 1000)
}

func utf8(_ string: String) -> Data { Data(string.utf8) }

func digest(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

func isHex(_ string: String, count: Int) -> Bool {
    string.utf8.count == count && string.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
}

func base64(_ string: String, count: Int? = nil) throws -> Data {
    guard let decoded = Data(base64Encoded: string),
          count == nil || decoded.count == count,
          decoded.base64EncodedString() == string else {
        throw WireFailure("invalid_base64")
    }
    return decoded
}

func bigEndian<T: FixedWidthInteger>(_ value: T) -> Data {
    withUnsafeBytes(of: value.bigEndian) { Data($0) }
}

func readBigEndian(_ value: Data) -> UInt64 {
    value.reduce(0) { ($0 << 8) | UInt64($1) }
}

func checkedText(_ value: String) throws -> Data {
    try require((1...textLimit).contains(value.utf8.count), "invalid_text")
    let raw = utf8(value)
    try require(!raw.contains(0), "invalid_text")
    return raw
}

func parseObject(_ data: Data) throws -> WireObject {
    // Bound recursion before JSONSerialization allocates a decoded object.
    let whitespace: Set<UInt8> = [9, 10, 13, 32]
    try require(data.first(where: { !whitespace.contains($0) }) == 123, "invalid_json")
    var depth = 0
    var inString = false
    var escaped = false
    for byte in data {
        if escaped {
            escaped = false
        } else if inString && byte == 92 {
            escaped = true
        } else if byte == 34 {
            inString.toggle()
        } else if !inString {
            switch byte {
            case 123, 91: depth += 1
            case 125, 93: depth -= 1
            default: continue
            }
            try require((0...8).contains(depth), "invalid_json_depth")
        }
    }
    guard depth == 0, !inString, String(data: data, encoding: .utf8) != nil,
          let value = (try? JSONSerialization.jsonObject(with: data)) as? WireObject else {
        throw WireFailure("invalid_json")
    }
    return value
}

func encodeObject(_ object: WireObject) throws -> Data {
    try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
}

func frameSize(_ prefix: Data, limit: Int) throws -> Int {
    let size = readBigEndian(prefix)
    try require(prefix.count == 4 && size > 0 && size <= UInt64(limit), "invalid_frame_length")
    return Int(size)
}

extension Dictionary where Key == String, Value == Any {
    func string(_ key: String) throws -> String {
        guard let value = self[key] as? String else { throw WireFailure("invalid_fields") }
        return value
    }

    func integer(_ key: String) throws -> Int64 {
        guard let value = self[key] as? NSNumber,
              CFGetTypeID(value) != CFBooleanGetTypeID(),
              "cCsSiIlLqQ".contains(String(cString: value.objCType)),
              value.compare(NSNumber(value: Int64.max)) != .orderedDescending else {
            throw WireFailure("invalid_fields")
        }
        return value.int64Value
    }

    func boolean(_ key: String) throws -> Bool {
        guard let value = self[key] as? NSNumber, CFGetTypeID(value) == CFBooleanGetTypeID() else {
            throw WireFailure("invalid_fields")
        }
        return value.boolValue
    }

    func object(_ key: String) throws -> WireObject {
        guard let value = self[key] as? WireObject else { throw WireFailure("invalid_fields") }
        return value
    }
}
