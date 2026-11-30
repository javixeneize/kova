#!/usr/bin/env python3
"""Live -javaagent E2E verification for Kova's Java AWS Lambda RequestHandler instrumentation (#29).

Compiles an unmodified class implementing com.amazonaws.services.lambda.runtime.RequestHandler
using AWS Lambda SDK-compatible event/response types, launches it with
JAVA_TOOL_OPTIONS="-javaagent:agents/java/target/kova-agent.jar" and AWS_LAMBDA_FUNCTION_NAME,
and verifies report + block modes, typed 403 responses, route reporting, and freeze-safe flush.
"""

from __future__ import annotations

import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
AGENT_JAR = os.path.join(ROOT, "agents", "java", "target", "kova-agent.jar")

SOURCES = {
    "com/amazonaws/services/lambda/runtime/Context.java": """
package com.amazonaws.services.lambda.runtime;
public interface Context {
    String getFunctionName();
}
""",
    "com/amazonaws/services/lambda/runtime/RequestHandler.java": """
package com.amazonaws.services.lambda.runtime;
public interface RequestHandler<I, O> {
    O handleRequest(I input, Context context);
}
""",
    "com/amazonaws/services/lambda/runtime/events/APIGatewayV2HTTPEvent.java": """
package com.amazonaws.services.lambda.runtime.events;
import java.util.*;
public class APIGatewayV2HTTPEvent {
    public static class Http {
        private String method;
        private String path;
        public String getMethod() { return method; }
        public void setMethod(String m) { this.method = m; }
        public String getPath() { return path; }
        public void setPath(String p) { this.path = p; }
    }
    public static class RequestContext {
        private String domainName;
        private Http http;
        public String getDomainName() { return domainName; }
        public void setDomainName(String d) { this.domainName = d; }
        public Http getHttp() { return http; }
        public void setHttp(Http h) { this.http = h; }
    }
    private String version = "2.0";
    private String routeKey;
    private String rawPath;
    private String rawQueryString;
    private Map<String, String> headers;
    private Map<String, String> queryStringParameters;
    private RequestContext requestContext;
    public String getVersion() { return version; }
    public String getRouteKey() { return routeKey; }
    public void setRouteKey(String r) { this.routeKey = r; }
    public String getRawPath() { return rawPath; }
    public void setRawPath(String p) { this.rawPath = p; }
    public String getRawQueryString() { return rawQueryString; }
    public void setRawQueryString(String q) { this.rawQueryString = q; }
    public Map<String, String> getHeaders() { return headers; }
    public void setHeaders(Map<String, String> h) { this.headers = h; }
    public Map<String, String> getQueryStringParameters() { return queryStringParameters; }
    public void setQueryStringParameters(Map<String, String> q) { this.queryStringParameters = q; }
    public RequestContext getRequestContext() { return requestContext; }
    public void setRequestContext(RequestContext rc) { this.requestContext = rc; }
}
""",
    "com/amazonaws/services/lambda/runtime/events/APIGatewayV2HTTPResponse.java": """
package com.amazonaws.services.lambda.runtime.events;
import java.util.*;
public class APIGatewayV2HTTPResponse {
    private int statusCode;
    private Map<String, String> headers;
    private String body;
    private boolean isBase64Encoded;
    public int getStatusCode() { return statusCode; }
    public void setStatusCode(int c) { this.statusCode = c; }
    public Map<String, String> getHeaders() { return headers; }
    public void setHeaders(Map<String, String> h) { this.headers = h; }
    public String getBody() { return body; }
    public void setBody(String b) { this.body = b; }
    public boolean getIsBase64Encoded() { return isBase64Encoded; }
    public void setIsBase64Encoded(boolean b) { this.isBase64Encoded = b; }
}
""",
    "com/example/lambda/FilesLambdaHandler.java": """
package com.example.lambda;
import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.RequestHandler;
import com.amazonaws.services.lambda.runtime.events.APIGatewayV2HTTPEvent;
import com.amazonaws.services.lambda.runtime.events.APIGatewayV2HTTPResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

public class FilesLambdaHandler implements RequestHandler<APIGatewayV2HTTPEvent, APIGatewayV2HTTPResponse> {
    @Override
    public APIGatewayV2HTTPResponse handleRequest(APIGatewayV2HTTPEvent event, Context context) {
        String name = event.getQueryStringParameters() != null
                ? event.getQueryStringParameters().getOrDefault("name", "readme.txt")
                : "readme.txt";
        APIGatewayV2HTTPResponse resp = new APIGatewayV2HTTPResponse();
        try {
            String content = Files.readString(Path.of("/srv/public/" + name));
            resp.setStatusCode(200);
            resp.setBody(content);
        } catch (Exception e) {
            resp.setStatusCode(404);
            resp.setBody("missing");
        }
        return resp;
    }

    public static void main(String[] args) {
        FilesLambdaHandler handler = new FilesLambdaHandler();
        APIGatewayV2HTTPEvent.Http http = new APIGatewayV2HTTPEvent.Http();
        http.setMethod("GET");
        http.setPath("/files/42");
        APIGatewayV2HTTPEvent.RequestContext rc = new APIGatewayV2HTTPEvent.RequestContext();
        rc.setDomainName("fn.example.com");
        rc.setHttp(http);

        APIGatewayV2HTTPEvent ev = new APIGatewayV2HTTPEvent();
        ev.setRouteKey("GET /files/{id}");
        ev.setRawPath("/files/42");
        ev.setHeaders(Map.of("host", "fn.example.com"));
        ev.setRequestContext(rc);
        ev.setQueryStringParameters(Map.of("name", args[0]));

        APIGatewayV2HTTPResponse out = handler.handleRequest(ev, () -> "java-lambda-e2e");
        System.out.println("RESULT=" + out.getStatusCode() + ":" + out.getBody().replace("\\n", " "));
    }
}
""",
}


class _Collector(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"null")
        with self.server.lock:
            self.server.received.setdefault(self.path, []).append(body)
        reply = b"{}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *args):
        pass


def main() -> int:
    if not os.path.isfile(AGENT_JAR):
        raise SystemExit(f"Missing shaded agent JAR: {AGENT_JAR} (run mvn -f agents/java/pom.xml package first)")

    tmp = tempfile.mkdtemp(prefix="kova-java-lambda-e2e-")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Collector)
    srv.received = {}
    srv.lock = threading.Lock()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"

    try:
        src_dir = os.path.join(tmp, "src")
        cls_dir = os.path.join(tmp, "classes")
        os.makedirs(cls_dir, exist_ok=True)
        java_files = []
        for rel, code in SOURCES.items():
            full = os.path.join(src_dir, rel)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as fh:
                fh.write(code.lstrip())
            java_files.append(full)

        subprocess.run(["javac", "-d", cls_dir, *java_files], check=True)

        env = dict(
            os.environ,
            JAVA_TOOL_OPTIONS=f"-javaagent:{AGENT_JAR}",
            AWS_LAMBDA_FUNCTION_NAME="java-lambda-e2e",
            IAST_COLLECTOR=url,
            IAST_MODE="block",
            IAST_QUIET="1",
            IAST_OUTPUT="/dev/null",
        )
        # 1. Benign request -> not blocked (404 missing file, vulnerable finding reported)
        res_benign = subprocess.run(
            ["java", "-cp", cls_dir, "com.example.lambda.FilesLambdaHandler", "hello.txt"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert res_benign.returncode == 0, res_benign.stdout + res_benign.stderr
        assert "RESULT=404:missing" in res_benign.stdout, res_benign.stdout + res_benign.stderr

        # 2. Path traversal exploit -> blocked with typed APIGatewayV2HTTPResponse 403 even though handler caught Exception
        res_attack = subprocess.run(
            ["java", "-cp", cls_dir, "com.example.lambda.FilesLambdaHandler", "../../etc/passwd"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert res_attack.returncode == 0, res_attack.stdout + res_attack.stderr
        assert "RESULT=403:Request blocked by Kova RASP." in res_attack.stdout, res_attack.stdout + res_attack.stderr

        with srv.lock:
            routes = srv.received.get("/api/routes", [])
            findings = [f for batch in srv.received.get("/api/findings", []) for f in batch]
            hits = srv.received.get("/api/hits", [])

        assert any(r["service"] == "java-lambda-e2e" and r["framework"] == "aws-lambda"
                   and any(rt["path"] == "/files/{id}" for rt in r["routes"]) for r in routes), routes
        assert any(f["rule"] == "path-traversal" and f["kind"] == "vulnerable" and not f["blocked"]
                   and "(aws-lambda)" in f["runtime"] for f in findings), findings
        assert any(f["rule"] == "path-traversal" and f["kind"] == "exploit" and f["blocked"] is True
                   and f["service"] == "java-lambda-e2e" for f in findings), findings
        assert any(h["service"] == "java-lambda-e2e"
                   and any(item["path"] == "/files/{id}" for item in h["hits"]) for h in hits), hits

        print("PASS: Java AWS Lambda -javaagent E2E verified (typed APIGatewayV2HTTPResponse 403, routeKey discovery, freeze-safe flush)")
        return 0
    finally:
        srv.shutdown()
        srv.server_close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
