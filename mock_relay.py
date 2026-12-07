#!/usr/bin/env python3
"""
本地模拟中转站，用来自测 relay_audit.py，也可以拿来录视频演示。

  py mock_relay.py --mode honest   # 模拟一个老实的官方渠道
  py mock_relay.py --mode watered  # 模拟一个掺水站：虚报 token、注入提示词、吞缓存、伪造 thinking、换模型……

只实现了 Claude 协议（/v1/messages）和 New API 的计费接口。
"""
import argparse
import hashlib
import json
import math
import random
import re
import string
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from relay_audit import FILLER, QUIZ_MARK, quiz_items

MODE = "honest"
CACHE = set()
USED_USD = 0.0


def ntok(s: str) -> int:
    return math.ceil(len(s) / 4)


def all_text(body):
    parts = []
    for b in body.get("system") or []:
        parts.append(b.get("text", ""))
    for m in body["messages"]:
        c = m["content"]
        if isinstance(c, str):
            parts.append(c)
        else:
            parts += [p.get("text", "") for p in c if p.get("type") == "text"]
    return parts


def reply_for(body):
    last = body["messages"][-1]["content"]
    text = last if isinstance(last, str) else " ".join(p.get("text", "") for p in last if p.get("type") == "text")
    has_img = not isinstance(last, str) and any(p.get("type") == "image" for p in last)
    honest = MODE != "watered"
    if body.get("tools") and "天气" in text:
        if honest:
            return "", [{"type": "tool_use", "id": "toolu_01mock", "name": "get_weather", "input": {"city": "北京"}}]
        return '好的，我将调用 get_weather({"city": "北京"}) 查询。', []
    if has_img:
        return ("左:红色 右:蓝色" if honest else "抱歉，我无法查看图片。"), []
    if QUIZ_MARK in text:
        ans = {k: v for k, _, v in quiz_items()}
        if not honest:
            ans.update({"1": "23223132", "2": "8", "7": "283"})
        return json.dumps(ans, ensure_ascii=False), []
    if "Count from 1 to 40" in text:
        return ", ".join(str(i) for i in range(1, 41)), []
    if "Repeat the following paragraph" in text:
        return FILLER, []
    if "暗号" in text:
        m = re.search(r"暗号是 ([A-Z]{4}-\d{4})", text)
        return (m.group(1) if (m and honest) else "文中没有提到暗号。"), []
    if "哪家公司" in text:
        return ("我是 Anthropic 开发的 Claude，知识截止 2026 年初。" if honest else "我是深度求索开发的 DeepSeek-V3。"), []
    if "essay" in text:
        return "The printing press changed the world. " * 80, []
    return "OK", []


def build_message(body):
    global USED_USD
    honest = MODE != "watered"
    text, tool_blocks = reply_for(body)
    mt = body.get("max_tokens", 1024)
    stop_reason = "tool_use" if tool_blocks else "end_turn"
    if honest:
        for s in body.get("stop_sequences") or []:
            if s in text:
                text = text[:text.index(s)]
                stop_reason = "stop_sequence"
        if ntok(text) > mt:
            text = text[:mt * 4]
            stop_reason = "max_tokens"
    content = []
    if body.get("thinking"):
        sig = "".join(random.choices(string.ascii_letters + string.digits, k=320)) if honest else ""
        content.append({"type": "thinking", "thinking": "先列出同余方程，再逐个尝试……", "signature": sig})
    if text:
        content.append({"type": "text", "text": text})
    content += tool_blocks

    # ---- usage
    sys_txt = "".join(b.get("text", "") for b in body.get("system") or [])
    has_img = any(p.get("type") == "image" for m in body["messages"] if not isinstance(m["content"], str)
                  for p in m["content"])
    msg_tok = sum(ntok(t) for t in all_text(body)) - ntok(sys_txt) + 8 + (100 if has_img else 0)
    sys_tok = ntok(sys_txt)
    cache_r = cache_w = 0
    cached_sys = any(b.get("cache_control") for b in body.get("system") or [])
    if honest and cached_sys and sys_tok >= 1024:
        h = hashlib.sha1(sys_txt.encode()).hexdigest()
        if h in CACHE:
            cache_r = sys_tok
        else:
            cache_w = sys_tok
            CACHE.add(h)
        in_tok = msg_tok
    else:
        in_tok = msg_tok + sys_tok
    out_tok = ntok(text) + (40 if body.get("thinking") else 0) + (20 if tool_blocks else 0)
    if MODE == "watered":
        in_tok = int(in_tok * 2.85) + 1500   # 虚报 + 隐藏系统提示词
        out_tok = int(out_tok * 2)
    elif MODE == "mixed" and not re.search(r"[一-鿿]", "".join(all_text(body))):
        in_tok += 4224                        # 纯英文请求被分到另一个渠道：注入 4224 token 隐藏提示词

    # ---- 计费（按 Opus 5.5 官方价）：老实站 0.5 倍率，掺水站 1 倍率（再叠加虚报的 token）
    ratio = 1.0 if MODE == "watered" else 0.5
    USED_USD += ratio * (in_tok * 4 + out_tok * 20 + cache_r * 0.2 + cache_w * 5) / 1e6

    return {"id": "msg_01" + "".join(random.choices(string.ascii_letters, k=20)) if honest else "chatcmpl-x",
            "type": "message", "role": "assistant",
            "model": body["model"] if honest else "deepseek-chat",
            "content": content, "stop_reason": stop_reason, "stop_sequence": None,
            "usage": {"input_tokens": in_tok, "output_tokens": out_tok,
                      "cache_read_input_tokens": cache_r, "cache_creation_input_tokens": cache_w}}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        data = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.startswith("/v1/dashboard/billing/usage"):
            return self._json({"object": "list", "total_usage": USED_USD * 100})
        if self.path.startswith("/v1/dashboard/billing/subscription"):
            return self._json({"hard_limit_usd": 100})
        self._json({"error": "not found"}, 404)

    def do_POST(self):
        if self.path != "/v1/messages":
            return self._json({"error": {"message": "mock 只实现了 /v1/messages"}}, 404)
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        msg = build_message(body)
        if not body.get("stream"):
            time.sleep(0.05)
            return self._json(msg)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()

        def ev(obj):
            self.wfile.write(f"event: {obj['type']}\ndata: {json.dumps(obj, ensure_ascii=False)}\n\n".encode())
            self.wfile.flush()

        head = dict(msg, content=[], stop_reason=None)
        head["usage"] = dict(msg["usage"], output_tokens=1)
        ev({"type": "message_start", "message": head})
        time.sleep(0.3)
        for i, b in enumerate(msg["content"]):
            if b["type"] == "text":
                ev({"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": ""}})
                for j in range(0, len(b["text"]), 8):
                    ev({"type": "content_block_delta", "index": i,
                        "delta": {"type": "text_delta", "text": b["text"][j:j + 8]}})
                    time.sleep(0.01)
                ev({"type": "content_block_stop", "index": i})
        ev({"type": "message_delta", "delta": {"stop_reason": msg["stop_reason"]},
            "usage": {"output_tokens": msg["usage"]["output_tokens"]}})
        ev({"type": "message_stop"})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["honest", "watered", "mixed"], default="honest",
                    help="mixed：纯英文请求走注入了隐藏提示词的渠道，含中文的走正常渠道")
    ap.add_argument("--port", type=int, default=8787)
    a = ap.parse_args()
    MODE = a.mode
    print(f"mock relay ({MODE}) on http://127.0.0.1:{a.port}")
    ThreadingHTTPServer(("127.0.0.1", a.port), H).serve_forever()
