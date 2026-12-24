#!/usr/bin/env python3
"""HIM K8s cluster monitor CLI.

Outputs one JSON object on stdout for every run; diagnostics go to stderr.
WorkBuddy reads the stdout JSON and renders charts/tables from it.

Usage:
  python3 him_monitor.py --server https://<host> login
  python3 him_monitor.py --server https://<host> summary
  python3 him_monitor.py --server https://<host> hosts
  python3 him_monitor.py --server https://<host> pods
  python3 him_monitor.py --server https://<host> alerts
  python3 him_monitor.py --server https://<host> api GET /him/haishen/v1/query-range-metric --params 'query=cpu,range=1h'
  python3 him_monitor.py --server https://<host> api POST /him/haishen/v1/get-alerts --data '{"page":1}'
"""
from __future__ import annotations

import argparse
import json
import sys
import traceback
from typing import Any, Dict, List, Optional

from him_client import (BASE_API, UNDERLY_API, HimClient, HimError,
                        clear_token, normalize_base)

# Friendly command -> (method, path, description). Path placeholders use {arg}.
CATALOG: Dict[str, Dict[str, Any]] = {
    "version":  {"method": "GET",  "path": BASE_API + "/system-version",      "label": "系统版本"},
    "hosts":    {"method": "GET",  "path": UNDERLY_API + "/hosts",            "label": "主机列表"},
    "pods":     {"method": "GET",  "path": UNDERLY_API + "/pods",             "label": "容器(Pod)列表"},
    "services": {"method": "GET",  "path": BASE_API + "/services",            "label": "服务列表"},
    "alerts":   {"method": "GET",  "path": UNDERLY_API + "/get-latest-alerts","label": "最新告警"},
    "events":   {"method": "GET",  "path": UNDERLY_API + "/get-system-event-info", "label": "系统事件"},
    "audit":    {"method": "GET",  "path": UNDERLY_API + "/get-audit-logs",    "label": "审计日志"},
    "nodes":    {"method": "GET",  "path": BASE_API + "/query-node-state",    "label": "节点状态"},
    "zones":    {"method": "GET",  "path": BASE_API + "/himzoneinfo",         "label": "可用区信息"},
    "domains":  {"method": "GET",  "path": BASE_API + "/sc/domain",           "label": "域信息"},
    "system":   {"method": "GET",  "path": UNDERLY_API + "/system-details",   "label": "系统详情"},
    "role":     {"method": "GET",  "path": UNDERLY_API + "/role",             "label": "主机角色"},
    "metrics":  {"method": "GET",  "path": UNDERLY_API + "/query-range-metric","label": "区间性能指标"},
    "db-health":{"method": "GET",  "path": UNDERLY_API + "/check-db-health",  "label": "数据库健康"},
    "license":  {"method": "GET",  "path": UNDERLY_API + "/license-info",     "label": "许可信息"},
    "nlb":      {"method": "GET",  "path": UNDERLY_API + "/show-nlb-info",    "label": "NLB 信息"},
    "sniff":    {"method": "GET",  "path": UNDERLY_API + "/query-sniff-status","label": "抓包状态"},
    "forward":  {"method": "GET",  "path": UNDERLY_API + "/query-forward-status", "label": "端口转发状态"},
}

SUMMARY_KEYS = ["version", "nodes", "hosts", "pods", "services", "alerts", "events", "system", "db-health"]


def parse_kv(items: Optional[List[str]]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for item in items or []:
        if "=" not in item:
            raise HimError("参数格式错误: %s（应为 key=value）" % item)
        k, v = item.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def make_client(args: argparse.Namespace) -> HimClient:
    return HimClient(args.server, insecure=args.insecure,
                     ca_file=args.ca_file, timeout=args.timeout)


def ensure_auth(client: HimClient, args: argparse.Namespace) -> None:
    if client.use_cached_token(getattr(args, "account", None)):
        return
    client.login(getattr(args, "account", None), use_cache=False)


def do_login(client: HimClient, args: argparse.Namespace) -> Dict[str, Any]:
    result = client.login(args.account, use_cache=not args.force_login)
    return {"ok": True, "command": "login", "server": client.server, **result}


def do_catalog(client: HimClient, args: argparse.Namespace) -> Dict[str, Any]:
    return {
        "ok": True,
        "command": "catalog",
        "endpoints": [
            {"name": name, "method": spec["method"], "path": spec["path"], "label": spec["label"]}
            for name, spec in CATALOG.items()
        ],
        "hint": "使用 `api <METHOD> <PATH>` 调用 catalog 之外的接口。",
    }


def do_fetch(client: HimClient, name: str, args: argparse.Namespace) -> Dict[str, Any]:
    spec = CATALOG[name]
    ensure_auth(client, args)
    params = parse_kv(args.params)
    data = client.request(spec["method"], spec["path"], params=params or None)
    return {
        "ok": True,
        "command": name,
        "label": spec["label"],
        "server": client.server,
        "endpoint": spec["method"] + " " + spec["path"],
        "params": params,
        "data": data,
    }


def do_api(client: HimClient, args: argparse.Namespace) -> Dict[str, Any]:
    ensure_auth(client, args)
    params = parse_kv(args.params)
    body: Optional[Any] = None
    if args.data:
        try:
            body = json.loads(args.data)
        except ValueError:
            raise HimError("--data 不是合法 JSON: %s" % args.data)
    data = client.request(args.method, args.path, params=params or None, body=body)
    return {
        "ok": True,
        "command": "api",
        "server": client.server,
        "endpoint": args.method.upper() + " " + args.path,
        "params": params,
        "request_body": body,
        "data": data,
    }


def do_summary(client: HimClient, args: argparse.Namespace) -> Dict[str, Any]:
    ensure_auth(client, args)
    results: Dict[str, Any] = {}
    failures: List[Dict[str, Any]] = []
    for name in SUMMARY_KEYS:
        spec = CATALOG[name]
        try:
            results[name] = client.request(spec["method"], spec["path"])
        except HimError as exc:
            failures.append({"endpoint": name, "error": exc.message, "code": exc.code})
    return {
        "ok": True,
        "command": "summary",
        "server": client.server,
        "collected_at": __import__("time").strftime("%Y-%m-%d %H:%M:%S"),
        "results": results,
        "failures": failures,
        "hint": "把 results 中的 data 交给 WorkBuddy 图形化展示；failures 中的接口可单独重试。",
    }


def do_logout(args: argparse.Namespace) -> Dict[str, Any]:
    clear_token(args.server, args.account or "")
    return {"ok": True, "command": "logout", "server": normalize_base(args.server),
            "message": "已清除本机缓存的 token"}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="HIM K8s 集群监控数据读取工具（输出 JSON）")
    p.add_argument("--server", help="集群地址，如 https://172.26.0.46 或 172.26.0.46:8443")
    p.add_argument("--account", help="him-web 账号（也可设 HIM_LOGIN_ACCOUNT）")
    p.add_argument("--insecure", action="store_true", help="跳过 TLS 证书校验（自签证书场景）")
    p.add_argument("--ca-file", help="自定义 CA 证书路径")
    p.add_argument("--timeout", type=int, default=20, help="请求超时秒数，默认 20")
    p.add_argument("--force-login", action="store_true", help="忽略缓存 token 强制重新登录")
    sub = p.add_subparsers(dest="command", required=True)

    login_sp = sub.add_parser("login", help="登录并缓存 token")
    login_sp.add_argument("--force-login", action="store_true", dest="force_login_sub",
                          help="忽略缓存 token 强制重新登录")
    sub.add_parser("catalog", help="列出可用监控接口")
    sub.add_parser("summary", help="一次性抓取主要监控数据")
    sub.add_parser("logout", help="清除本机缓存的 token")

    for name, spec in CATALOG.items():
        sp = sub.add_parser(name, help=spec["label"])
        sp.add_argument("--params", action="append", metavar="K=V", help="查询参数，可重复")
    ap = sub.add_parser("api", help="调用任意 REST 接口")
    ap.add_argument("method", help="HTTP 方法，如 GET / POST")
    ap.add_argument("path", help="接口路径，如 /him/haishen/v1/hosts")
    ap.add_argument("--params", action="append", metavar="K=V", help="查询参数，可重复")
    ap.add_argument("--data", help="请求体 JSON 字符串")
    return p


def main() -> int:
    args = build_parser().parse_args()
    if getattr(args, "force_login_sub", False):
        args.force_login = True
    if args.command == "logout":
        if not args.server:
            print(json.dumps(HimError("logout 需要 --server").as_dict(), ensure_ascii=False))
            return 2
        result = do_logout(args)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    if not args.server:
        print(json.dumps(HimError("缺少 --server 集群地址",
                                  hint="示例：--server https://172.26.0.46").as_dict(),
                         ensure_ascii=False))
        return 2
    try:
        client = make_client(args)
        if args.command == "login":
            result = do_login(client, args)
        elif args.command == "catalog":
            result = do_catalog(client, args)
        elif args.command == "summary":
            result = do_summary(client, args)
        elif args.command == "api":
            result = do_api(client, args)
        else:
            result = do_fetch(client, args.command, args)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except HimError as exc:
        print(json.dumps(exc.as_dict(), ensure_ascii=False))
        return 1
    except Exception as exc:  # noqa: BLE001 - keep stdout JSON contract
        print(json.dumps({"ok": False, "error": "未预期错误: %s" % exc,
                          "trace": traceback.format_exc(limit=3)}, ensure_ascii=False))
        return 3


if __name__ == "__main__":
    sys.exit(main())
