// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) FlowWatch contributors.

import AppKit
import Foundation

struct SessionResponse: Decodable {
    let authenticated: Bool
    let needs_setup: Bool?
    let setup_authorized: Bool?
}

struct SetupTokenFile: Decodable {
    let token: String
}

struct SetupGrantResponse: Decodable {
    let bootstrap_url: String
}

func discoverControlPort() -> Int {
    if let envPort = ProcessInfo.processInfo.environment["FLOWWATCH_CONTROL_PORT"],
       let p = Int(envPort), p > 0, p <= 65535 {
        return p
    }
    let plistPath = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/LaunchAgents/com.flowwatch.web-control.plist")
    if let data = try? Data(contentsOf: plistPath),
       let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
       let args = plist["ProgramArguments"] as? [String],
       let idx = args.firstIndex(of: "--addr"),
       idx + 1 < args.count {
        let addr = args[idx + 1]
        if let colon = addr.lastIndex(of: ":"),
           let p = Int(addr[addr.index(after: colon)...]), p > 0, p <= 65535 {
            return p
        }
    }
    return 8080
}

func storeDirectory() -> URL {
    if let envStore = ProcessInfo.processInfo.environment["FLOWWATCH_STORE_DIR"], !envStore.isEmpty {
        return URL(fileURLWithPath: envStore)
    }
    return FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/FlowWatch/store")
}

func syncRequest(_ request: URLRequest, timeout: TimeInterval = 2.0) -> (Data?, HTTPURLResponse?, Error?) {
    var resultData: Data?
    var resultResp: HTTPURLResponse?
    var resultErr: Error?
    let sem = DispatchSemaphore(value: 0)
    let config = URLSessionConfiguration.ephemeral
    config.timeoutIntervalForRequest = timeout
    config.timeoutIntervalForResource = timeout
    config.httpCookieStorage = nil
    let session = URLSession(configuration: config)
    let task = session.dataTask(with: request) { data, resp, err in
        resultData = data
        resultResp = resp as? HTTPURLResponse
        resultErr = err
        sem.signal()
    }
    task.resume()
    _ = sem.wait(timeout: .now() + timeout + 0.5)
    session.invalidateAndCancel()
    return (resultData, resultResp, resultErr)
}

func fetchSession(port: Int) -> SessionResponse? {
    guard let url = URL(string: "http://127.0.0.1:\(port)/api/v1/auth/session") else { return nil }
    var req = URLRequest(url: url)
    req.cachePolicy = .reloadIgnoringLocalCacheData
    let (data, resp, err) = syncRequest(req, timeout: 2.0)
    guard err == nil, let http = resp, http.statusCode == 200, let body = data else { return nil }
    return try? JSONDecoder().decode(SessionResponse.self, from: body)
}

func readSetupToken(store: URL) -> String? {
    let tokenURL = store.appendingPathComponent("setup-token")
    guard let data = try? Data(contentsOf: tokenURL),
          let rec = try? JSONDecoder().decode(SetupTokenFile.self, from: data),
          !rec.token.isEmpty else {
        return nil
    }
    return rec.token
}

func refreshSetupToken(store: URL) -> Bool {
    let binPath = "/Library/Application Support/FlowWatch/bin/opensurge-control"
    guard FileManager.default.isExecutableFile(atPath: binPath) else { return false }
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: binPath)
    proc.arguments = ["--refresh-setup-token", "--store", store.path]
    proc.standardOutput = Pipe()
    proc.standardError = Pipe()
    do {
        try proc.run()
        proc.waitUntilExit()
        return proc.terminationStatus == 0
    } catch {
        return false
    }
}

func requestSetupBootstrapURL(port: Int, token: String) -> URL? {
    guard let url = URL(string: "http://127.0.0.1:\(port)/api/v1/auth/setup/grant") else { return nil }
    var req = URLRequest(url: url)
    req.httpMethod = "POST"
    req.setValue(token, forHTTPHeaderField: "X-Setup-Token")
    req.setValue("application/json", forHTTPHeaderField: "Content-Type")
    let (data, resp, err) = syncRequest(req, timeout: 3.0)
    guard err == nil, let http = resp, http.statusCode == 201, let body = data,
          let parsed = try? JSONDecoder().decode(SetupGrantResponse.self, from: body),
          let bootstrapURL = URL(string: parsed.bootstrap_url),
          bootstrapURL.scheme == "http",
          bootstrapURL.host == "127.0.0.1" else {
        return nil
    }
    return bootstrapURL
}

func resolveOpenURL(port: Int, store: URL) -> (url: URL?, status: String) {
    var session: SessionResponse?
    for attempt in 0..<6 {
        session = fetchSession(port: port)
        if session != nil { break }
        if attempt < 5 { Thread.sleep(forTimeInterval: 0.5) }
    }
    guard let sess = session else {
        return (nil, "service_unavailable")
    }
    let homeURL = URL(string: "http://127.0.0.1:\(port)/")!
    if sess.needs_setup == true {
        if let token = readSetupToken(store: store),
           let grantURL = requestSetupBootstrapURL(port: port, token: token) {
            return (grantURL, "setup_ready")
        }
        if refreshSetupToken(store: store),
           let token = readSetupToken(store: store),
           let grantURL = requestSetupBootstrapURL(port: port, token: token) {
            return (grantURL, "setup_ready")
        }
        return (homeURL, "setup_token_unavailable")
    }
    return (homeURL, "ready")
}

func showAlert(title: String, message: String, primary: String, secondary: String?) -> NSApplication.ModalResponse {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    app.activate(ignoringOtherApps: true)
    let alert = NSAlert()
    alert.alertStyle = .informational
    alert.messageText = title
    alert.informativeText = message
    alert.addButton(withTitle: primary)
    if let sec = secondary {
        alert.addButton(withTitle: sec)
    }
    return alert.runModal()
}

let args = CommandLine.arguments
let checkOnly = args.contains("--check-only")
let port = discoverControlPort()
let store = storeDirectory()

if checkOnly {
    let result = resolveOpenURL(port: port, store: store)
    print("status=\(result.status)")
    print("port=\(port)")
    exit(result.url != nil ? 0 : 1)
}

while true {
    let result = resolveOpenURL(port: port, store: store)
    if result.status == "setup_ready" || result.status == "ready" {
        if let url = result.url {
            NSWorkspace.shared.open(url)
        }
        exit(0)
    }
    if result.status == "setup_token_unavailable" {
        let resp = showAlert(
            title: "需要重新打开初始化授权",
            message: "FlowWatch 服务已运行，但未能取得本机一次性初始化令牌。\n\n请确认您使用安装 FlowWatch 的同一 macOS 账户登录，或点击「打开管理页」查看状态。",
            primary: "重新检测",
            secondary: "打开管理页"
        )
        if resp == .alertFirstButtonReturn {
            continue
        }
        if let url = result.url {
            NSWorkspace.shared.open(url)
        }
        exit(0)
    }
    let resp = showAlert(
        title: "FlowWatch 管理服务尚未就绪",
        message: "无法连接到 http://127.0.0.1:\(port)/。\n\n请确认安装已完成并等待几秒钟后重试。",
        primary: "重新检测",
        secondary: "关闭"
    )
    if resp == .alertFirstButtonReturn {
        continue
    }
    exit(0)
}
