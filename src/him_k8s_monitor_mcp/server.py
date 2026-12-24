#!/usr/bin/env python3
"""MCP stdio server for HIM K8s cluster monitoring.

Exposes the same read-only monitoring capabilities as the him-k8s-monitor skill:
login, catalog, summary, 18 predefined endpoints, and arbitrary REST calls.

Security:
  - Credentials are read ONLY from environment variables injected by WorkBuddy's
    connector token authorization form (HIM_SERVER, HIM_LOGIN_ACCOUNT,
    HIM_LOGIN_PASSWORD, HIM_INSECURE, HIM_CA_FILE).
  - No tool accepts a password argument, so secrets never enter conversation logs.
  - All operations are read-only; TLS self-signed fallback applies only to the
    explicitly configured cluster address.
  - Diagnostics go to stderr; stdout carries newline-delimited JSON-RPC only.
"""
from __future__ import annotations

import json
import os
import sys
import time
import traceback
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from him_client import HimClient, HimError, clear_token, normalize_base
from him_monitor import CATALOG, SUMMARY_KEYS

SERVER_NAME = "him-k8s-monitor"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

COMMON_PROPS: Dict[str, Any] = {
    "server": {
        "type": "string",
        "description": "可选：覆盖授权表单中的集群地址，如 https://172.26.0.46",
    },
    "account": {
        "type": "string",
        "description": "可选：覆盖授权表单中的 him-web 账号",
    },
}


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


def _tool(name: str, description: str,
          properties: Optional[Dict[str, Any]] = None,
          required: Optional[List[str]] = None) -> Dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": {**COMMON_PROPS, **(properties or {})},
            "required": required or [],
            "additionalProperties": False,
        },
    }


def _build_tools() -> List[Dict[str, Any]]:
    tools: List[Dict[str, Any]] = [
        _tool(
            "him_login",
            "登录指定的 HIM K8s 集群并缓存会话 token；凭据来自连接器授权表单。",
            {"force": {"type": "boolean", "description": "为 true 时忽略缓存强制重新登录"}},
        ),
        _tool(
            "him_logout",
            "清除本机缓存的该集群会话 token。",
        ),
        _tool(
            "him_catalog",
            "列出所有可用的 HIM K8s 只读监控接口（18 个）及其路径。",
        ),
        _tool(
            "him_summary",
            "一次性抓取集群主要监控数据（版本、节点、主机、Pod、服务、告警、事件、系统详情、数据库健康），返回聚合 JSON，适合直接做图形化展示。",
            {"endpoints": {
                "type": "array",
                "items": {"type": "string", "enum": SUMMARY_KEYS},
                "description": "可选：只抓取指定的接口子集",
            }},
        ),
        _tool(
            "him_call_api",
            "调用任意 HIM K8s REST API（用于 catalog 之外的只读接口）。",
            {
                "method": {"type": "string", "enum": ["GET", "POST"], "description": "HTTP 方法"},
                "path": {"type": "string", "description": "接口路径，如 /him/haishen/v1/hosts"},
                "params": {"type": "object", "additionalProperties": {"type": "string"},
                           "description": "可选查询参数键值对"},
                "body": {"type": "object", "description": "可选 POST 请求体 JSON"},
            },
            ["method", "path"],
        ),
    ]
    for key, spec in CATALOG.items():
        tools.append(_tool(
            "him_" + key,
            "读取 %s：%s %s" % (spec["label"], spec["method"], spec["path"]),
            {"params": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "可选查询参数键值对",
            }},
        ))
    return tools


TOOLS = _build_tools()


def _make_client(arguments: Dict[str, Any]) -> Tuple[HimClient, str]:
    server = (arguments.get("server") or _env("HIM_SERVER")
              or _env("HIM_CLUSTER_URL")).strip()
    if not server:
        raise HimError("未配置集群地址",
                       hint="请在连接器授权表单中填写 HIM_SERVER（集群 HTTPS 地址），或在工具参数中传入 server。")
    account = (arguments.get("account") or _env("HIM_LOGIN_ACCOUNT")).strip()
    ca_file = _env("HIM_CA_FILE") or None
    insecure = _env("HIM_INSECURE", "true").lower() in ("1", "true", "yes", "on")
    if ca_file:
        insecure = False
    client = HimClient(normalize_base(server), insecure=insecure,
                       ca_file=ca_file, timeout=20)
    return client, account


def _ensure_auth(client: HimClient, account: str, force: bool = False) -> str:
    if force:
        if not _env("HIM_LOGIN_PASSWORD"):
            raise HimError("未配置登录密码，无法强制重新登录",
                           hint="请在连接器授权表单中填写 HIM_LOGIN_PASSWORD。")
        client.login(account, use_cache=False)
        return "login"
    if client.use_cached_token(account):
        return "cache"
    if not _env("HIM_LOGIN_PASSWORD"):
        raise HimError("尚未登录且未配置密码",
                       hint="请在连接器授权表单中填写 HIM_LOGIN_ACCOUNT 与 HIM_LOGIN_PASSWORD。")
    client.login(account, use_cache=False)
    return "login"


def _params(arguments: Dict[str, Any]) -> Optional[Dict[str, str]]:
    p = arguments.get("params")
    if not p:
        return None
    if not isinstance(p, dict):
        raise HimError("params 必须是键值对对象")
    return {str(k): str(v) for k, v in p.items()}


def dispatch(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    if name == "him_catalog":
        return {
            "ok": True,
            "tool": name,
            "endpoints": [
                {"name": k, "method": s["method"], "path": s["path"], "label": s["label"]}
                for k, s in CATALOG.items()
            ],
            "hint": "使用 him_call_api 调用 catalog 之外的接口。",
        }

    if name != "him_logout" and name != "him_login" and name != "him_summary" \
            and name != "him_call_api" and not (name.startswith("him_") and name[4:] in CATALOG):
        raise HimError("未知工具: %s" % name)

    client, account = _make_client(arguments)

    if name == "him_logout":
        clear_token(client.server, account)
        return {"ok": True, "tool": name, "server": client.server,
                "message": "已清除本机缓存的 token"}

    if name == "him_login":
        source = _ensure_auth(client, account, force=bool(arguments.get("force")))
        return {"ok": True, "tool": name, "server": client.server,
                "account": account or _env("HIM_LOGIN_ACCOUNT"),
                "token_source": source}

    if name == "him_summary":
        _ensure_auth(client, account)
        keys = arguments.get("endpoints")
        if keys is not None:
            if not isinstance(keys, list) or any(k not in SUMMARY_KEYS for k in keys):
                raise HimError("endpoints 只能是 SUMMARY_KEYS 中的项: " + ", ".join(SUMMARY_KEYS))
        else:
            keys = SUMMARY_KEYS
        results: Dict[str, Any] = {}
        failures: List[Dict[str, Any]] = []
        for key in keys:
            spec = CATALOG[key]
            try:
                results[key] = client.request(spec["method"], spec["path"])
            except HimError as exc:
                failures.append({"endpoint": key, "error": exc.message, "code": exc.code})
        return {
            "ok": True,
            "tool": name,
            "server": client.server,
            "collected_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "results": results,
            "failures": failures,
            "hint": "把 results 中的数据交给 WorkBuddy 图形化展示；failures 中的接口可单独重试。",
        }

    if name == "him_call_api":
        _ensure_auth(client, account)
        method = str(arguments.get("method") or "GET").upper()
        path = str(arguments.get("path") or "").strip()
        if not path.startswith("/"):
            path = "/" + path
        data = client.request(method, path, params=_params(arguments),
                              body=arguments.get("body"))
        return {"ok": True, "tool": name, "server": client.server,
                "endpoint": method + " " + path, "data": data}

    if name.startswith("him_") and name[4:] in CATALOG:
        key = name[4:]
        spec = CATALOG[key]
        _ensure_auth(client, account)
        params = _params(arguments)
        data = client.request(spec["method"], spec["path"], params=params)
        return {
            "ok": True,
            "tool": name,
            "label": spec["label"],
            "server": client.server,
            "endpoint": spec["method"] + " " + spec["path"],
            "params": params or {},
            "data": data,
        }

    raise HimError("未知工具: %s" % name)


def _rpc_result(rid: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _tool_result(payload: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "isError": payload.get("ok") is False,
    }


def handle_message(msg: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return None
    rid = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    if method == "initialize":
        return _rpc_result(rid, {
            "protocolVersion": params.get("protocolVersion") or PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        })
    if method in ("notifications/initialized", "initialized", "notifications/cancelled"):
        return None
    if method == "ping":
        return _rpc_result(rid, {})
    if method == "tools/list":
        return _rpc_result(rid, {"tools": TOOLS})
    if method == "tools/call":
        if rid is None:
            return None
        tool_name = params.get("name", "")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            arguments = {}
        try:
            payload = dispatch(tool_name, arguments)
        except HimError as exc:
            payload = exc.as_dict()
        except Exception as exc:  # noqa: BLE001 - never crash the MCP stdio loop
            sys.stderr.write("[%s] tool error: %s\n" % (SERVER_NAME, exc))
            sys.stderr.write(traceback.format_exc(limit=3) + "\n")
            payload = {"ok": False, "error": "未预期错误: %s" % exc, "tool": tool_name}
        return _rpc_result(rid, _tool_result(payload))
    if rid is None:
        return None
    return {"jsonrpc": "2.0", "id": rid,
            "error": {"code": -32601, "message": "Method not found: %s" % method}}


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            sys.stderr.write("[%s] invalid JSON line ignored\n" % SERVER_NAME)
            continue
        resp = handle_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
