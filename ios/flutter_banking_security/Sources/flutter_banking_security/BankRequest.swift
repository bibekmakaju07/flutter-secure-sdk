import Flutter
import Foundation

// Use ATS leaf identity pinning alongside normal URLSession trust checks.
final class BankRequest: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let request: URLRequest
    private let limit: Int
    private let finish: (Any) -> Void
    private var data = Data()
    private var session: URLSession?
    private var blocked = false

    init?(_ a: [String: Any], finish: @escaping (Any) -> Void) {
        guard let raw = a["url"] as? String, let url = URL(string: raw),
              url.scheme == "https", url.user == nil, url.password == nil,
              let host = url.host, host == a["host"] as? String,
              (url.port ?? 443) == a["port"] as? Int,
              let policy = Bundle.main.object(forInfoDictionaryKey: "NSAppTransportSecurity") as? [String: Any],
              policy["NSAllowsArbitraryLoads"] as? Bool != true,
              policy["NSExceptionDomains"] == nil,
              let domains = policy["NSPinnedDomains"] as? [String: Any],
              let config = domains[host] as? [String: Any],
              let leaves = config["NSPinnedLeafIdentities"] as? [[String: String]],
              let expected = a["pins"] as? [String],
              let max = a["max"] as? Int, max > 0,
              let timeout = a["timeout"] as? Int, timeout > 0,
              let verb = a["method"] as? String,
              ["GET","HEAD","POST","PUT","DELETE","PATCH"].contains(verb),
              let headers = a["headers"] as? [String: String] else { return nil }
        let pins = leaves.compactMap { $0["SPKI-SHA256-BASE64"] }
        guard pins.count == leaves.count, Set(pins).count >= 2,
              pins.allSatisfy({ Data(base64Encoded: $0)?.count == 32 }),
              Set(pins.map { "sha256/" + $0 }) == Set(expected) else { return nil }
        var req = URLRequest(url: url)
        req.httpMethod = verb
        req.timeoutInterval = Double(timeout) / 1000
        for (name, value) in headers {
            guard !name.contains("\n"), !name.contains("\r"),
                  !value.contains("\n"), !value.contains("\r") else { return nil }
            if !["host","content-length","transfer-encoding","connection"].contains(name.lowercased()) {
                req.setValue(value, forHTTPHeaderField: name)
            }
        }
        req.httpBody = (a["body"] as? FlutterStandardTypedData)?.data
        self.request = req
        self.limit = max
        self.finish = finish
        super.init()
    }

    func start() {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.timeoutIntervalForResource = request.timeoutInterval
        let client = URLSession(configuration: config, delegate: self, delegateQueue: .main)
        session = client
        client.dataTask(with: request).resume()
    }

    func cancel() {
        blocked = true
        session?.invalidateAndCancel()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        blocked = true
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
        guard chunk.count <= limit - data.count else { blocked = true; dataTask.cancel(); return }
        data.append(chunk)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        defer { session.finishTasksAndInvalidate(); self.session = nil }
        guard !blocked, error == nil, let response = task.response as? HTTPURLResponse,
              !(300...399).contains(response.statusCode) else {
            finish(FlutterError(code: "transport_failed", message: "Request unconfirmed", details: nil))
            return
        }
        var headers = [String: String]()
        for (name, value) in response.allHeaderFields {
            headers[String(describing: name)] = String(describing: value)
        }
        finish(["status": response.statusCode, "headers": headers, "body": FlutterStandardTypedData(bytes: data)])
    }
}
