"""OpenAPI 3.1 文档（/api/v1 手写规格 → /openapi.json + /docs 入口）。"""

OPENAPI_SPEC = {
    "openapi": "3.1.0",
    "info": {
        "title": "SM9 Kerberos V9 Platform API",
        "version": "9.0.0",
        "description":
            "容器化安全服务平台：生物门控 + 设备 DID + ST 准入 + MCP 双票据授权链。"
            "所有模拟组件（SimulatedBioTEE / simulated P2P）均为接口级模拟，"
            "不代表真实硬件 TEE 或公网 NAT 穿透。",
    },
    "servers": [{"url": "/", "description": "gateway or s-node"}],
    "tags": [
        {"name": "system"}, {"name": "auth"}, {"name": "biometric"},
        {"name": "devices"}, {"name": "network"}, {"name": "mcp"},
        {"name": "audit"}, {"name": "flows"},
    ],
    "paths": {
        "/healthz": {"get": {"tags": ["system"],
                             "summary": "存活探针",
                             "responses": {"200": {"$ref": "#/x/Ok"}}}},
        "/readyz": {"get": {"tags": ["system"], "summary": "就绪探针",
                            "responses": {"200": {"$ref": "#/x/Ok"}}}},
        "/metrics": {"get": {"tags": ["system"], "summary": "Prometheus 指标",
                             "responses": {"200": {"description": "text"}}}},
        "/api/v1/system/capabilities": {
            "get": {"tags": ["system"], "summary": "节点能力与生物模式",
                    "responses": {"200": {"$ref": "#/x/Ok"}}}},
        "/api/v1/system/topology": {
            "get": {"tags": ["system"], "summary": "拓扑（节点列表+模式）",
                    "responses": {"200": {"$ref": "#/x/Ok"}}}},
        "/api/v1/system/nodes": {
            "get": {"tags": ["system"], "summary": "S 节点注册表与心跳",
                    "responses": {"200": {"$ref": "#/x/Ok"}}}},
        "/api/v1/system/metrics-summary": {
            "get": {"tags": ["system"], "summary": "工程指标汇总",
                    "responses": {"200": {"$ref": "#/x/Ok"}}}},

        "/api/v1/sessions": {
            "post": {"tags": ["auth"], "summary": "创建会话",
                     "requestBody": {"content": {
                         "application/json": {"schema": {
                             "type": "object", "required": ["user_id"],
                             "properties": {
                                 "user_id": {"type": "string"},
                                 "fixture_subject_id": {"type": "string"}}}}}},
                     "responses": {"200": {"$ref": "#/x/Ok"}}}},

        "/api/v1/auth/challenges": {
            "post": {"tags": ["auth"], "summary": "签发一次性 challenge",
                     "responses": {"200": {"$ref": "#/x/Ok"}}}},
        "/api/v1/biometric/enroll": {
            "post": {"tags": ["biometric"], "summary": "生物注册",
                     "requestBody": {"content": {"application/json": {
                         "schema": {"$ref": "#/x/BioInput"}}}},
                     "responses": {"200": {"$ref": "#/x/Ok"}}}},
        "/api/v1/auth/verify": {
            "post": {"tags": ["auth"], "summary": "生物验证并签发会话令牌",
                     "requestBody": {"content": {"application/json": {
                         "schema": {"allOf": [
                             {"$ref": "#/x/BioInput"},
                             {"type": "object", "properties": {
                                 "challenge_id": {"type": "string"}}}]}}}},
                     "responses": {"200": {"$ref": "#/x/Ok"}}}},
        "/api/v1/auth/logout": {
            "post": {"tags": ["auth"], "summary": "注销会话",
                     "responses": {"200": {"$ref": "#/x/Ok"}}}},
        "/api/v1/auth/sessions/{session_id}": {
            "get": {"tags": ["auth"], "summary": "会话状态（非敏感摘要）",
                    "parameters": [{"name": "session_id", "in": "path",
                                    "required": True, "schema":
                                    {"type": "string"}}],
                    "responses": {"200": {"$ref": "#/x/Ok"}}}},

        "/api/v1/devices/register": {
            "post": {"tags": ["devices"], "summary": "注册设备 Agent DID",
                     "parameters": [{"$ref": "#/x/IdemKey"}],
                     "responses": {"200": {"$ref": "#/x/Ok"}}}},
        "/api/v1/devices/{agent_did}": {
            "get": {"tags": ["devices"], "summary": "查询设备绑定",
                    "parameters": [{"name": "agent_did", "in": "path",
                                    "required": True, "schema":
                                    {"type": "string"}}],
                    "responses": {"200": {"$ref": "#/x/Ok"}}}},

        "/api/v1/network/admissions": {
            "post": {"tags": ["network"], "summary": "发起 ST 准入（模拟 P2P）",
                     "parameters": [{"$ref": "#/x/IdemKey"}],
                     "responses": {"200": {"$ref": "#/x/Ok"}}}},
        "/api/v1/network/admissions/{admission_id}": {
            "get": {"tags": ["network"], "summary": "准入结果",
                    "parameters": [{"name": "admission_id", "in": "path",
                                    "required": True, "schema":
                                    {"type": "string"}}],
                    "responses": {"200": {"$ref": "#/x/Ok"}}}},
        "/api/v1/network/topology": {
            "get": {"tags": ["network"], "summary": "网络拓扑（自视角）",
                    "responses": {"200": {"$ref": "#/x/Ok"}}}},

        "/api/v1/mcp/grants": {
            "post": {"tags": ["mcp"], "summary": "申请 MCP 授权 grant",
                     "parameters": [{"$ref": "#/x/IdemKey"}],
                     "requestBody": {"content": {"application/json": {
                         "schema": {"type": "object", "properties": {
                             "tools": {"type": "array",
                                       "items": {"type": "string"}},
                             "ttl": {"type": "number"}}}}}},
                     "responses": {"200": {"$ref": "#/x/Ok"}}}},
        "/api/v1/mcp/grants/{grant_id}": {
            "get": {"tags": ["mcp"], "summary": "查询 grant",
                    "parameters": [{"name": "grant_id", "in": "path",
                                    "required": True, "schema":
                                    {"type": "string"}}],
                    "responses": {"200": {"$ref": "#/x/Ok"}}}},
        "/api/v1/mcp/grants/{grant_id}/revoke": {
            "post": {"tags": ["mcp"], "summary": "撤销 grant",
                     "parameters": [{"name": "grant_id", "in": "path",
                                     "required": True, "schema":
                                     {"type": "string"}}],
                     "responses": {"200": {"$ref": "#/x/Ok"}}}},

        "/api/v1/audit/events": {
            "get": {"tags": ["audit"], "summary": "审计事件查询",
                    "parameters": [
                        {"name": "session_id", "in": "query",
                         "schema": {"type": "string"}},
                        {"name": "ticket_id", "in": "query",
                         "schema": {"type": "string"}},
                        {"name": "limit", "in": "query",
                         "schema": {"type": "integer"}}],
                    "responses": {"200": {"$ref": "#/x/Ok"}}}},
        "/api/v1/audit/chains/{ticket_id}": {
            "get": {"tags": ["audit"], "summary": "SM3 哈希链验链",
                    "parameters": [{"name": "ticket_id", "in": "path",
                                    "required": True, "schema":
                                    {"type": "string"}}],
                    "responses": {"200": {"$ref": "#/x/Ok"}}}},

        "/api/v1/flows/bootstrap": {
            "post": {"tags": ["flows"], "summary":
                     "一键：enroll→verify→device→admission→grant",
                     "parameters": [{"$ref": "#/x/IdemKey"}],
                     "requestBody": {"content": {"application/json": {
                         "schema": {"type": "object", "properties": {
                             "user_id": {"type": "string"},
                             "session_id": {"type": "string"},
                             "fixture_subject_id": {"type": "string"},
                             "images_b64": {"type": "array", "items":
                                            {"type": "string"}},
                             "tools": {"type": "array", "items":
                                       {"type": "string"}}}}}}},
                     "responses": {"200": {"$ref": "#/x/Ok"}}}},

        "/mcp/v1": {
            "post": {"tags": ["mcp"], "summary":
                     "MCP JSON-RPC 2.0（initialize/tools/list/tools/call）",
                     "requestBody": {"content": {"application/json": {
                         "schema": {"$ref": "#/x/McpRequest"}}}},
                     "responses": {"200": {"description": "JSON-RPC response"}}}},
    },
    "x": {
        "Ok": {"description": "统一成功响应",
               "content": {"application/json": {"schema": {
                   "type": "object", "properties": {
                       "ok": {"type": "boolean"}}}}}},
        "BioInput": {"type": "object", "properties": {
            "fixture_subject_id": {"type": "string"},
            "images_b64": {"type": "array", "items": {"type": "string"},
                           "maxItems": 5,
                           "description": "image 模式必填；simulated 模式忽略"}},
        },
        "IdemKey": {"name": "Idempotency-Key", "in": "header",
                    "schema": {"type": "string"}},
        "McpRequest": {"type": "object", "required": ["jsonrpc", "method"],
                       "properties": {
                           "jsonrpc": {"type": "string",
                                       "enum": ["2.0"]},
                           "id": {},
                           "method": {"type": "string"},
                           "params": {"type": "object"}},
                       },
        "Error": {"type": "object", "properties": {
            "ok": {"type": "boolean", "enum": [False]},
            "error": {"type": "object", "properties": {
                "code": {"type": "string"},
                "message": {"type": "string"},
                "stage": {"type": "string"},
                "trace_id": {"type": "string"},
                "retryable": {"type": "boolean"},
                "details": {"type": "object"}}}},
        },
    },
}

DOCS_HTML = """<!doctype html><html><head><meta charset="utf-8">
<title>V9 API Docs</title>
<link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css">
</head><body>
<div id="swagger-ui"></div>
<script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js">
</script>
<script>
window.addEventListener('load', () => window.ui = SwaggerUIBundle({
  url: '/openapi.json', dom_id: '#swagger-ui'}));
</script></body></html>"""
