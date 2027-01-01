import Foundation

// Настоящие HTTP, JSON-RPC, очередь и проверка ГОСТ. Только выбор пользователя
// и результат его работы на USB имитируются внутри тестового процесса.
// Передаём в сеть исключительно созданные Tests/check.sh примеры.
@MainActor
final class MCPFlow {
    typealias Object = MCPProtocol.Object
    let inbox = MCPInbox()
    private var offered: MCPSubmission?
    private var count = 0
    private let access = UUID().uuidString
    private var port: UInt16 = 0
    private let session = URLSession(configuration: .ephemeral)

    func receive(_ action: MCPAction) -> MCPReply {
        inbox.receive(action) { batch in
            self.offered = batch
            self.count += 1
            return true
        }
    }

    func rpc(_ method: String, _ params: Object = [:], notify: Bool = false) async throws -> Object {
        let rpcID = UUID().uuidString
        var envelope: Object = ["jsonrpc": "2.0", "method": method, "params": params]
        if !notify { envelope["id"] = rpcID }
        var request = URLRequest(url: URL(string: "http://127.0.0.1:\(port)/mcp")!)
        request.httpMethod = "POST"
        request.setValue("Bearer " + access, forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json, text/event-stream", forHTTPHeaderField: "Accept")
        request.setValue("2025-11-25", forHTTPHeaderField: "MCP-Protocol-Version")
        request.httpBody = try JSONSerialization.data(withJSONObject: envelope)
        let (data, response) = try await session.data(for: request)
        precondition((response as! HTTPURLResponse).statusCode == (notify ? 202 : 200))
        if notify { precondition(data.isEmpty); return [:] }
        let answer = try JSONSerialization.jsonObject(with: data) as! Object
        precondition(answer["id"] as? String == rpcID)
        return answer["result"] as! Object
    }

    @discardableResult
    func call(_ tool: String, _ args: Object, _ state: String?) async throws -> Object {
        let result = try await rpc("tools/call", ["name": tool, "arguments": args])
        if let state {
            let payload = result["structuredContent"] as! Object
            precondition(payload["status"] as? String == state)
            if tool != "get_signatures" { precondition(payload["signatures"] == nil) }
            let text = (result["content"] as! [[String: String]])[0]["text"]!
            let mirror = try JSONSerialization.jsonObject(with: Data(text.utf8)) as! NSDictionary
            precondition(mirror.isEqual(payload as NSDictionary))
            return payload
        }
        precondition(result["isError"] as? Bool == true && result["structuredContent"] == nil)
        return [:]
    }

    func check(_ detached: [Delivery], _ attached: [Delivery]) async throws {
        let server = try MCPHTTP(port: 0, secret: access) { data, answer in
            Task.detached {
                let output = await MCPProtocol.handle(data) { action in await self.receive(action) }
                answer(output)
            }
        }
        defer { server.stop(); session.invalidateAndCancel() }
        port = try await withCheckedThrowingContinuation { continuation in
            server.start { state in continuation.resume(with: state) }
        }
        let initResult = try await rpc("initialize", ["protocolVersion": "2025-11-25",
            "capabilities": Object(), "clientInfo": ["name": "flow", "version": "1"]])
        precondition(initResult["protocolVersion"] as? String == "2025-11-25")
        _ = try await rpc("notifications/initialized", notify: true)
        _ = try await rpc("ping")
        let list = try await rpc("tools/list")
        precondition((list["tools"] as! [Object]).map { $0["name"] as! String } ==
                     ["request_signature", "signature_status", "get_signatures"])
        let id = UUID()
        let key = ["requestId": id.uuidString]
        let inputs = detached.map { ["name": $0.source.name, "dataBase64": $0.source.bytes.base64EncodedString()] }
        let submit: Object = ["requestId": id.uuidString, "files": inputs]
        for name in ["а.SiG", "../a", "/a", "x\\a", "a:b", ".", "..", "a\nb", "a\u{202E}gpj"] {
            try await call("request_signature", ["requestId": id.uuidString,
                "files": [["name": name, "dataBase64": "QQ=="]]], nil)
        }
        for extra in ["pin", "path", "confirm", "touchId"] {
            var altered = submit
            altered[extra] = true
            try await call("request_signature", altered, nil)
        }
        _ = try await rpc("tools/call", ["name": "request_signature", "arguments": submit], notify: true)
        precondition(count == 0)
        try await call("request_signature", submit, "pending")
        try await call("request_signature", submit, "pending")
        var altered = submit
        altered["format"] = "attached"
        try await call("request_signature", altered, nil)
        altered["requestId"] = UUID().uuidString
        try await call("request_signature", altered, nil)
        let waiting = try await call("get_signatures", key, "pending")
        precondition(count == 1 && waiting["signatures"] == nil)
        inbox.decline(id)
        try await call("signature_status", key, "declined")
        try await call("request_signature", submit, "declined")
        precondition(count == 1)

        for (pairs, embedded, expected) in [(detached, false, "signed"), (attached, true, "signed"),
                                            (Array(detached.prefix(1)), false, "partial"), ([], false, "failed")] {
            let ref = UUID()
            let onlyID = ["requestId": ref.uuidString]
            let args: Object = ["requestId": ref.uuidString, "files": inputs,
                                "format": embedded ? "attached" : "detached"]
            try await call("request_signature", args, "pending")
            let docs = offered!.documents
            precondition(docs.allSatisfy { $0.original == nil })
            precondition(!inbox.begin(ref, documents: docs.reversed(), attached: embedded))
            precondition(!inbox.begin(ref, documents: docs, attached: !embedded))
            precondition(inbox.begin(ref, documents: docs, attached: embedded))
            precondition(!inbox.begin(ref, documents: docs, attached: embedded))
            try await call("request_signature", args, "signing")
            let verified = try zip(docs, pairs).map { doc, pair in
                let report = try Work.check(pair.signature, doc.bytes, expected: pair.report.certificate)
                return Delivery(source: doc, signature: pair.signature, report: report)
            }
            // Чужая подпись от другого ручного пакета отбрасывается даже
            // при полном совпадении содержимого и имён с исходным запросом.
            inbox.complete(ref, verified: verified + detached)
            try await call("signature_status", onlyID, expected)
            let final = try await call("get_signatures", onlyID, expected)
            let returned = (final["signatures"] as? [[String: String]]) ?? []
            precondition(returned.count == pairs.count)
            for (file, pair) in zip(returned, pairs) {
                precondition(file["name"] == pair.source.name + ".sig")
                precondition(Data(base64Encoded: file["dataBase64"]!) == pair.signature)
            }
            try await call("request_signature", args, expected)
        }
        precondition(count == 5)
        let short = MCPInbox(retention: .zero)
        _ = short.receive(.submit(offered!)) { _ in true }
        short.decline(offered!.id)
        guard case .problem = short.receive(.submit(offered!), offer: { _ in fatalError("Повтор") }) else {
            preconditionFailure("После срока остался доступ к заявке")
        }
        try await checkCommand(detached[0], attached[0])
        print("MCP. HTTP, три инструмента, запрет PIN и путей, идемпотентность, отказ, частичный ответ и обе формы ГОСТ с побайтной сверкой.")
    }
}

// Используем реальный разбор параметров --agent и реальный AgentHTTP.
// Подставляем только адрес тестового слушателя вместо открытия программы.
// Весь сетевой вызов уходит с MainActor, где работает очередь пользователя.
private extension MCPFlow {
    func command(_ arguments: [String]) async throws -> Object {
        let client = AgentHTTP(pid: getpid(), port: port, key: access)
        return try await Task.detached {
            var id: String?
            let answer = try AgentCommand.execute(arguments, id: &id) { launch in
                precondition(launch == (arguments.first == "submit"))
                try client.ready()
                return client
            }
            // Ответ для stdout содержит только метаданные. Ни ключ, ни
            // документы, ни содержимое подписей агенту в JSON не выводятся.
            precondition(Set(answer.keys).isSubset(of: ["ok", "requestId", "status", "saved"]))
            precondition(answer["ok"] as? Bool == true && answer["requestId"] as? String == id)
            return answer
        }.value
    }

    func checkCommand(_ detached: Delivery, _ attached: Delivery) async throws {
        let root = URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true)
        let source = root.appendingPathComponent("first/sample.txt")
        let fm = FileManager.default

        // Исключаем подписание только начала при нескольких порциях чтения.
        let large = root.appendingPathComponent("agent.bin")
        var bytes = Data(repeating: 0x8C, count: 1024 * 1024)
        bytes.append(Data("хвост".utf8))
        try bytes.write(to: large, options: .withoutOverwriting)
        let inputs = try AgentCommand.files([large.path])
        precondition(inputs == [["name": "agent.bin", "dataBase64": bytes.base64EncodedString()]])
        for paths in [["relative"], [source.appendingPathExtension("sig").path],
                      [source.path, root.appendingPathComponent("second/sample.txt").path]] {
            do {
                _ = try AgentCommand.files(paths)
                preconditionFailure("CLI принял недопустимые исходные файлы")
            } catch BridgeFailure.files { }
        }

        for (format, pair) in [("detached", detached), ("attached", attached)] {
            let request = UUID()
            let token = request.uuidString
            let previous = count
            let output = root.appendingPathComponent("agent-" + format)
            let submit = ["submit", "--id", token, "--format", format, "--", source.path]
            let status = ["status", token.lowercased()]
            let fetch = ["fetch", token, "--output", output.path]
            for _ in 0..<2 {
                let submitted = try await command(submit)
                precondition(submitted["requestId"] as? String == token.lowercased())
                precondition(submitted["status"] as? String == "pending")
            }
            precondition(count == previous + 1 && offered?.id == request)
            let batch = offered!
            precondition(batch.documents.count == 1 && batch.attached == (format == "attached"))
            let document = batch.documents[0]
            precondition(document.original == nil && document.name == source.lastPathComponent)
            precondition(document.bytes == pair.source.bytes)
            let early = try await command(fetch)
            precondition(early["saved"] as? Int == 0 && !fm.fileExists(atPath: output.path))

            // Ввод PIN или доступ к устройству тесту не нужны. Решение
            // принимается в модели. В очередь попадает проверенная тестовая
            // подпись именно полученного документа, с его уникальным id.
            precondition(inbox.begin(request, documents: batch.documents, attached: batch.attached))
            let signing = try await command(status)
            precondition(signing["status"] as? String == "signing")
            let verified = try Work.check(pair.signature, document.bytes, expected: pair.report.certificate)
            inbox.complete(request, verified: [Delivery(source: document, signature: pair.signature, report: verified)])
            let finished = try await command(fetch)
            precondition(finished["saved"] as? Int == 1 && finished["status"] as? String == "signed")
            let list = try fm.contentsOfDirectory(atPath: output.path)
            precondition(list == ["sample.txt.sig"])
            let saved = output.appendingPathComponent("sample.txt.sig")
            let data = try Data(contentsOf: saved)
            precondition(data == pair.signature)
            do {
                _ = try await command(fetch)
                preconditionFailure("CLI перезаписал ранее выгруженный файл")
            } catch BridgeFailure.output { }
            let unchanged = try Data(contentsOf: saved)
            precondition(unchanged == data && count == previous + 1)
        }
        print("--agent. submit, status, fetch, чтение до конца, повтор UUID, решение в приложении, обе формы ГОСТ и запрет перезаписи.")
    }
}
