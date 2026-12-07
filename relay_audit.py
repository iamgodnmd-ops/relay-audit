#!/usr/bin/env python3
"""
relay-audit —— AI API 中转站掺水检测脚本（零依赖，仅需 Python 3.9+）

检测项：
  1. 连通性 / 首字延迟 / 返回的 model 字段
  2. 输入 token 计数是否虚报（自校准差分法，不依赖官方 key）+ 隐藏系统提示词注入
  3. 输出 token 计数是否虚报
  4. max_tokens 参数是否被遵守
  5. stop 序列是否被遵守
  6. Prompt 缓存是否生效（吞缓存检测）
  7. Thinking 块 + 加密签名（仅 Claude 原生协议，真官方渠道才有签名）
  8. 原生工具调用
  9. 图片识别
 10. 能力题（判断是否被换成小模型）
 11. 身份自述
 12. 长上下文大海捞针（--deep 才跑，较贵）
 +  计费核对：实际扣费 ÷ 官方价 = 真实倍率（需站点支持 One/New API 的 billing 接口）

用法见 README.md
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import random
import re
import string
import struct
import sys
import time
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass, field
from pathlib import Path

VERSION = "0.1.0"
HERE = Path(__file__).resolve().parent

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass
if os.name == "nt":
    os.system("")  # 打开 Windows 终端的 ANSI 颜色

COLOR = {"PASS": "\033[32m", "WARN": "\033[33m", "FAIL": "\033[31m", "SKIP": "\033[90m", "INFO": "\033[36m"}
END, BOLD = "\033[0m", "\033[1m"
LABEL = {"PASS": "通过", "WARN": "可疑", "FAIL": "异常", "SKIP": "跳过", "INFO": "信息"}

# 我自己写的英文填充段落（约 640 字符），用于 token 计数 / 缓存 / 长上下文测试
FILLER = (
    "The lighthouse keeper climbed the spiral stairs every evening at dusk, carrying a small brass lantern "
    "and a notebook filled with careful observations about the weather, the passing ships, and the migrating "
    "birds that rested on the rocks below. Over the years he had learned to read the sky the way other people "
    "read newspapers, noticing how the color of the clouds shifted before a storm and how the sea grew strangely "
    "calm in the hour before heavy rain. Visitors sometimes asked whether he felt lonely, but he always answered "
    "that the ocean was the most talkative companion he had ever known, full of stories that changed with every tide."
)


# ============================================================ HTTP 层

@dataclass
class Resp:
    ok: bool = True
    status: int = 200
    error: str = ""
    text: str = ""
    thinking: list = field(default_factory=list)      # [{"type","text","signature"}]
    tool_calls: list = field(default_factory=list)    # [{"name","args"}]
    stop: str = ""          # 归一化：stop / length / tool / 其他
    stop_raw: str = ""
    model: str = ""
    id: str = ""
    in_tok: int = 0         # 未命中缓存的输入
    out_tok: int = 0
    cache_read: int = 0
    cache_write: int = 0
    reasoning_tok: int = 0  # OpenAI 协议的 reasoning_tokens
    latency: float = 0.0
    ttft: float | None = None
    raw: dict | None = None

    @property
    def total_in(self) -> int:
        return self.in_tok + self.cache_read + self.cache_write


class Client:
    def __init__(self, base_url, key, model, protocol, timeout=180, ua="relay-audit/" + VERSION, bearer=False):
        base = base_url.strip().rstrip("/")
        if base.endswith("/v1"):
            base = base[:-3]
        self.base, self.key, self.model, self.proto = base, key, model, protocol
        self.timeout, self.ua, self.bearer = timeout, ua, bearer
        self.log: list[Resp] = []   # 所有成功请求，用于算官方成本
        self.net_errors = 0         # 超时 / 断连次数，用于评估稳定性
        self.trace: list[dict] = [] # 原始证据日志
        self.current_check = ""

    # ---------- 底层
    def _headers(self):
        h = {"Content-Type": "application/json", "User-Agent": self.ua, "Accept": "application/json, text/event-stream"}
        if self.proto == "anthropic":
            h["x-api-key"] = self.key
            h["anthropic-version"] = "2023-06-01"
            if self.bearer:
                h["Authorization"] = "Bearer " + self.key
        else:
            h["Authorization"] = "Bearer " + self.key
        return h

    def get_json(self, path):
        req = urllib.request.Request(self.base + path, headers=self._headers(), method="GET")
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode("utf-8", "replace"))

    # ---------- 统一调用
    def call(self, *a, **kw) -> Resp:
        """网络层错误（超时 / 连接被重置）自动重试一次；HTTP 错误不重试"""
        r = self._call(*a, **kw)
        if not r.ok and r.status == 0:
            self.net_errors += 1
            time.sleep(3)
            r = self._call(*a, **kw)
            if not r.ok and r.status == 0:
                self.net_errors += 1
        return r

    def _call(self, messages, system=None, max_tokens=1024, tools=None, stop=None, thinking=None,
              stream=False, cache_system=False) -> Resp:
        if self.proto == "anthropic":
            url = self.base + "/v1/messages"
            body = self._anthropic_body(messages, system, max_tokens, tools, stop, thinking, cache_system)
        else:
            url = self.base + "/v1/chat/completions"
            body = self._openai_body(messages, system, max_tokens, tools, stop)
        if stream:
            body["stream"] = True
            if self.proto == "openai":
                body["stream_options"] = {"include_usage": True}
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=self._headers(), method="POST")
        started = dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")
        t0 = time.perf_counter()
        resp_headers = {}
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                resp_headers = {k: v for k, v in r.headers.items() if k.lower() != "set-cookie"}
                if stream:
                    resp = self._parse_stream(r, t0)
                else:
                    d = json.loads(r.read().decode("utf-8", "replace"))
                    resp = self._parse(d)
        except urllib.error.HTTPError as e:
            resp = Resp(ok=False, status=e.code, error=e.read().decode("utf-8", "replace")[:2000])
            resp_headers = {k: v for k, v in (e.headers or {}).items() if k.lower() != "set-cookie"}
        except Exception as e:  # 超时 / 断连 / JSON 解析失败
            resp = Resp(ok=False, status=0, error=f"{type(e).__name__}: {e}"[:600])
        resp.latency = time.perf_counter() - t0
        if resp.ok:
            self.log.append(resp)
        self._trace(started, url, data, body, resp, resp_headers)
        return resp

    def _trace(self, started, url, data, body, resp, headers):
        """原始证据：发出去的请求体原样保存 + sha256，响应原样保存。key 只在请求头里，不会写进日志。"""
        rec = {
            "seq": len(self.trace) + 1,
            "check": self.current_check,
            "time_utc": started,
            "url": url,
            "request_sha256": hashlib.sha256(data).hexdigest(),
            "request_body": body,
            "status": resp.status,
            "latency_s": round(resp.latency, 3),
            "response_headers": headers,
        }
        if resp.raw is not None:
            rec["response_body"] = resp.raw
        else:  # 流式或失败：保存解析结果
            rec["response_summary"] = {"id": resp.id, "model": resp.model, "text": resp.text,
                                       "thinking": resp.thinking, "stop": resp.stop_raw,
                                       "usage": {"input": resp.in_tok, "output": resp.out_tok,
                                                 "cache_read": resp.cache_read, "cache_write": resp.cache_write},
                                       "ttft_s": resp.ttft, "error": resp.error}
        self.trace.append(rec)

    # ---------- 请求体
    @staticmethod
    def _parts(content):
        return [{"type": "text", "text": content}] if isinstance(content, str) else content

    def _anthropic_body(self, messages, system, max_tokens, tools, stop, thinking, cache_system):
        msgs = []
        for m in messages:
            parts = []
            for p in self._parts(m["content"]):
                if p["type"] == "text":
                    parts.append({"type": "text", "text": p["text"]})
                elif p["type"] == "image":
                    parts.append({"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                                              "data": base64.b64encode(p["png"]).decode()}})
            msgs.append({"role": m["role"], "content": parts})
        body = {"model": self.model, "max_tokens": max_tokens, "messages": msgs}
        if system:
            blk = {"type": "text", "text": system}
            if cache_system:
                blk["cache_control"] = {"type": "ephemeral"}
            body["system"] = [blk]
        if tools:
            body["tools"] = [{"name": t["name"], "description": t["description"], "input_schema": t["parameters"]}
                             for t in tools]
        if stop:
            body["stop_sequences"] = stop
        if thinking:
            body["thinking"] = thinking
        return body

    def _openai_body(self, messages, system, max_tokens, tools, stop):
        msgs = [{"role": "system", "content": system}] if system else []
        for m in messages:
            if isinstance(m["content"], str):
                msgs.append({"role": m["role"], "content": m["content"]})
                continue
            parts = []
            for p in m["content"]:
                if p["type"] == "text":
                    parts.append({"type": "text", "text": p["text"]})
                elif p["type"] == "image":
                    url = "data:image/png;base64," + base64.b64encode(p["png"]).decode()
                    parts.append({"type": "image_url", "image_url": {"url": url}})
            msgs.append({"role": m["role"], "content": parts})
        body = {"model": self.model, "max_tokens": max_tokens, "messages": msgs}
        if tools:
            body["tools"] = [{"type": "function", "function": t} for t in tools]
        if stop:
            body["stop"] = stop
        return body

    # ---------- 解析
    _STOP_MAP = {"end_turn": "stop", "stop_sequence": "stop", "stop": "stop", "max_tokens": "length",
                 "length": "length", "tool_use": "tool", "tool_calls": "tool", "function_call": "tool"}

    def _parse(self, d) -> Resp:
        r = Resp(raw=d, model=d.get("model", ""), id=d.get("id", ""))
        if self.proto == "anthropic":
            for b in d.get("content") or []:
                t = b.get("type")
                if t == "text":
                    r.text += b.get("text", "")
                elif t in ("thinking", "redacted_thinking"):
                    r.thinking.append({"type": t, "text": b.get("thinking", ""),
                                       "signature": b.get("signature") or b.get("data") or ""})
                elif t == "tool_use":
                    r.tool_calls.append({"name": b.get("name"), "args": b.get("input")})
            u = d.get("usage") or {}
            r.in_tok = int(u.get("input_tokens") or 0)
            r.out_tok = int(u.get("output_tokens") or 0)
            r.cache_read = int(u.get("cache_read_input_tokens") or 0)
            r.cache_write = int(u.get("cache_creation_input_tokens") or 0)
            r.stop_raw = d.get("stop_reason") or ""
        else:
            ch = (d.get("choices") or [{}])[0]
            msg = ch.get("message") or {}
            c = msg.get("content")
            r.text = c if isinstance(c, str) else "".join(p.get("text", "") for p in (c or []) if isinstance(p, dict))
            rc = msg.get("reasoning_content") or msg.get("reasoning")
            if rc:
                r.thinking.append({"type": "reasoning_content", "text": rc, "signature": ""})
            for tc in msg.get("tool_calls") or []:
                fn = tc.get("function") or {}
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                except Exception:
                    args = fn.get("arguments")
                r.tool_calls.append({"name": fn.get("name"), "args": args})
            u = d.get("usage") or {}
            cached = int(((u.get("prompt_tokens_details") or {}).get("cached_tokens")) or 0)
            r.cache_read = cached
            r.in_tok = int(u.get("prompt_tokens") or 0) - cached
            r.out_tok = int(u.get("completion_tokens") or 0)
            r.reasoning_tok = int(((u.get("completion_tokens_details") or {}).get("reasoning_tokens")) or 0)
            r.stop_raw = ch.get("finish_reason") or ""
        r.stop = self._STOP_MAP.get(r.stop_raw, r.stop_raw or "?")
        return r

    def _parse_stream(self, fp, t0) -> Resp:
        r = Resp()
        for raw_line in fp:
            line = raw_line.decode("utf-8", "replace").strip()
            if not line.startswith("data:"):
                continue
            payload = line[5:].strip()
            if payload == "[DONE]":
                break
            try:
                ev = json.loads(payload)
            except Exception:
                continue
            if self.proto == "anthropic":
                t = ev.get("type")
                if t == "message_start":
                    m = ev.get("message") or {}
                    r.model, r.id = m.get("model", ""), m.get("id", "")
                    u = m.get("usage") or {}
                    r.in_tok = int(u.get("input_tokens") or 0)
                    r.cache_read = int(u.get("cache_read_input_tokens") or 0)
                    r.cache_write = int(u.get("cache_creation_input_tokens") or 0)
                elif t == "content_block_start":
                    b = ev.get("content_block") or {}
                    if b.get("type") in ("thinking", "redacted_thinking"):
                        r.thinking.append({"type": b["type"], "text": b.get("thinking", ""),
                                           "signature": b.get("signature") or b.get("data") or ""})
                    elif b.get("type") == "tool_use":
                        r.tool_calls.append({"name": b.get("name"), "args": {}})
                elif t == "content_block_delta":
                    if r.ttft is None:
                        r.ttft = time.perf_counter() - t0
                    dl = ev.get("delta") or {}
                    if dl.get("type") == "text_delta":
                        r.text += dl.get("text", "")
                    elif dl.get("type") == "thinking_delta" and r.thinking:
                        r.thinking[-1]["text"] += dl.get("thinking", "")
                    elif dl.get("type") == "signature_delta" and r.thinking:
                        r.thinking[-1]["signature"] += dl.get("signature", "")
                elif t == "message_delta":
                    r.stop_raw = (ev.get("delta") or {}).get("stop_reason") or r.stop_raw
                    u = ev.get("usage") or {}
                    if u.get("output_tokens") is not None:
                        r.out_tok = int(u["output_tokens"])
                    if u.get("input_tokens"):
                        r.in_tok = int(u["input_tokens"])
            else:
                if not r.model:
                    r.model, r.id = ev.get("model", ""), ev.get("id", "")
                for ch in ev.get("choices") or []:
                    dl = ch.get("delta") or {}
                    piece = dl.get("content") or dl.get("reasoning_content") or ""
                    if piece and r.ttft is None:
                        r.ttft = time.perf_counter() - t0
                    r.text += dl.get("content") or ""
                    if ch.get("finish_reason"):
                        r.stop_raw = ch["finish_reason"]
                u = ev.get("usage")
                if u:
                    cached = int(((u.get("prompt_tokens_details") or {}).get("cached_tokens")) or 0)
                    r.cache_read = cached
                    r.in_tok = int(u.get("prompt_tokens") or 0) - cached
                    r.out_tok = int(u.get("completion_tokens") or 0)
        r.stop = self._STOP_MAP.get(r.stop_raw, r.stop_raw or "?")
        return r


# ============================================================ 工具函数

def user(content):
    return [{"role": "user", "content": content}]


def make_png(w=64, h=32):
    """左半红、右半蓝的 PNG，纯标准库生成"""
    rows = b""
    for _ in range(h):
        row = b"\x00"
        for x in range(w):
            row += b"\xff\x00\x00" if x < w // 2 else b"\x00\x00\xff"
        rows += row

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def family_of(model: str) -> str:
    m = model.lower()
    table = [("claude", "anthropic"), ("gpt", "openai"), ("chatgpt", "openai"), ("o1", "openai"), ("o3", "openai"),
             ("o4", "openai"), ("gemini", "google"), ("grok", "xai"), ("deepseek", "deepseek"), ("glm", "zhipu"),
             ("kimi", "moonshot"), ("moonshot", "moonshot"), ("qwen", "alibaba")]
    for k, v in table:
        if k in m:
            return v
    return "unknown"


FAMILY_WORDS = {
    "anthropic": ["claude", "anthropic"],
    "openai": ["openai", "chatgpt", "gpt"],
    "google": ["gemini", "google"],
    "xai": ["grok", "xai", "x.ai"],
    "deepseek": ["deepseek", "深度求索"],
    "zhipu": ["glm", "智谱", "chatglm", "zhipu"],
    "moonshot": ["kimi", "moonshot", "月之暗面"],
    "alibaba": ["qwen", "通义", "千问", "alibaba", "阿里"],
}


def load_prices():
    try:
        return json.loads((HERE / "prices.json").read_text(encoding="utf-8")).get("models", {})
    except Exception:
        return {}


def price_for(model, prices):
    best = None
    for name in prices:
        if model.lower().startswith(name.lower()) and (best is None or len(name) > len(best)):
            best = name
    if not best:
        return None
    p = dict(prices[best])
    p.setdefault("cache_write", p["input"] * 1.25)
    p.setdefault("cache_read", p["input"] * 0.1)
    p["_name"] = best
    return p


def official_cost(log, p):
    c = 0.0
    for r in log:
        c += (r.in_tok * p["input"] + r.out_tok * p["output"] + r.cache_read * p["cache_read"]
              + r.cache_write * p["cache_write"]) / 1e6
    return c


def norm(s: str) -> str:
    s = str(s).strip().lower()
    s = re.sub(r"[\s,，。.'\"“”`]", "", s)
    return s


# ============================================================ 检测项

@dataclass
class Check:
    key: str
    name: str
    status: str = "SKIP"
    summary: str = ""
    details: dict = field(default_factory=dict)
    weight: int = 0


def fail_req(c: Check, r: Resp, what="请求失败"):
    c.status = "WARN"
    c.summary = f"{what}：HTTP {r.status} {r.error[:160]}"
    c.details["error"] = r.error
    return c


def t_connect(cl: Client, ctx) -> Check:
    c = Check("connect", "连通性 / 延迟 / model 字段", weight=0)
    r = cl.call(user("用一句话介绍你自己。"), max_tokens=300, stream=True)
    if not r.ok:
        c.status, c.summary = "FAIL", f"无法连通：HTTP {r.status} {r.error[:200]}"
        return c
    tps = r.out_tok / max(r.latency - (r.ttft or 0), 1e-3) if r.out_tok else 0
    c.details = {"首字延迟_s": round(r.ttft or -1, 2), "总耗时_s": round(r.latency, 2), "输出速度_tok/s": round(tps, 1),
                 "返回model": r.model, "请求model": cl.model, "响应id": r.id}
    c.status = "PASS"
    c.summary = f"首字 {c.details['首字延迟_s']}s，{c.details['输出速度_tok/s']} tok/s"
    if r.model and norm(r.model) != norm(cl.model) and norm(cl.model) not in norm(r.model):
        c.status = "WARN"
        c.summary += f"；返回的 model 字段是「{r.model}」，与请求的不一致"
    if cl.proto == "anthropic" and r.id and not r.id.startswith("msg_"):
        c.details["提示"] = "官方 Claude 的消息 id 以 msg_ 开头"
    return c


def t_input_tokens(cl: Client, ctx) -> Check:
    c = Check("input_tokens", "输入 token 计数（虚报 / 隐藏注入 / 混发）", weight=20)
    added = "\n\n".join([FILLER] * 8)
    # 用两组不同的短问题做差分：有的站按内容把请求分到不同渠道，单组样本会被误导
    pairs = [("Reply with the single word OK.", "en"), ("只回复 OK 两个字母，不要输出其他内容。", "zh")]
    rows, bases, cpts = [], [], []
    for q, tag in pairs:
        ra = cl.call(user(q), max_tokens=16)
        rb = cl.call(user(added + "\n\n" + q), max_tokens=16)
        if not ra.ok:
            return fail_req(c, ra)
        if not rb.ok:
            return fail_req(c, rb)
        delta = rb.total_in - ra.total_in
        cpt = len(added) / delta if delta > 0 else float("inf")
        bases.append(ra.total_in)
        cpts.append(cpt)
        rows.append({"组": tag, "短问题输入token": ra.total_in, "其中缓存": ra.cache_read,
                     "加长后输入token": rb.total_in, "新增token": delta,
                     "字符/token": round(cpt, 2) if cpt != float("inf") else "∞"})
    c.details = {"新增字符数": len(added), "样本": rows}

    lo_base, hi_base = min(bases), max(bases)
    mixed = hi_base > 200 and hi_base > 3 * max(lo_base, 1)
    normal = [x for x in cpts if 2.7 <= x <= 7.0]
    low = [x for x in cpts if x < 2.2]
    # 英文常规文本：各家 tokenizer 大约 3~5 字符/token
    if low and not normal:
        cpt = min(low)
        inflation = 4.0 / cpt
        c.status = "FAIL"
        c.summary = f"每 token 仅 {cpt:.2f} 个字符（正常约 3~5），疑似输入 token 被放大约 {inflation:.1f} 倍"
        ctx["inflation"] = inflation
    elif len(normal) == len(cpts):
        c.status, c.summary = "PASS", f"字符/token = {'、'.join(f'{x:.2f}' for x in cpts)}，计数正常"
    elif normal:
        c.status = "WARN"
        c.summary = "两组样本计数结果不一致（一组正常、一组异常），usage 不稳定"
    else:
        c.status = "WARN"
        c.summary = "加长文本后计费 token 几乎不变或异常，usage 与实际内容对不上"
    ctx.setdefault("inflation", 1.0)
    # 混发：不同短问题的基础输入相差悬殊 → 背后不止一个渠道
    if mixed:
        c.status = "FAIL" if c.status != "FAIL" else c.status
        c.summary += f"；不同的一句话请求，输入分别计了 {lo_base} 和 {hi_base} token，疑似多个渠道混发"
        c.details["混发"] = True
    # 隐藏系统提示词：一句话的请求，输入应在几十 token 以内
    if hi_base > 200:
        if hi_base > 1000:
            c.status = "FAIL"
        elif c.status == "PASS":
            c.status = "WARN"
        c.summary += f"；一句话请求最多计了 {hi_base} 个输入 token，疑似注入了隐藏系统提示词（号池/逆向常见，且由你买单）"
    # 下方官方对照用的是最后一组（q, rb）
    # 可选：用官方 count_tokens 对照
    if ctx.get("official_key") and cl.proto == "anthropic":
        try:
            body = json.dumps({"model": cl.model, "messages": [{"role": "user", "content": added + "\n\n" + q}]}).encode()
            req = urllib.request.Request("https://api.anthropic.com/v1/messages/count_tokens", data=body, method="POST",
                                         headers={"x-api-key": ctx["official_key"], "anthropic-version": "2023-06-01",
                                                  "content-type": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                official = json.loads(resp.read())["input_tokens"]
            ratio = rb.total_in / official
            c.details["官方count_tokens"] = official
            c.details["中转/官方"] = round(ratio, 2)
            if ratio > 1.15:
                c.status = "FAIL"
                c.summary += f"；对照官方计数，中转多计了 {ratio:.2f} 倍"
        except Exception as e:
            c.details["官方对照失败"] = str(e)[:200]
    return c


def t_output_tokens(cl: Client, ctx) -> Check:
    c = Check("output_tokens", "输出 token 计数", weight=8)
    r = cl.call(user("Repeat the following paragraph exactly, with no other words before or after it:\n\n" + FILLER),
                max_tokens=2000)
    if not r.ok:
        return fail_req(c, r)
    visible_out = r.out_tok - r.reasoning_tok
    cpt = len(r.text) / visible_out if visible_out > 0 else 0
    has_think = bool(r.thinking) or r.reasoning_tok > 0
    c.details = {"输出字符": len(r.text), "输出token": r.out_tok, "其中推理token": r.reasoning_tok,
                 "字符/token": round(cpt, 2), "含thinking": has_think}
    if visible_out <= 0:
        c.status, c.summary = "WARN", "没有返回输出 token 数"
    elif cpt >= 2.5:
        c.status, c.summary = "PASS", f"字符/token = {cpt:.2f}，正常"
    elif has_think:
        c.status, c.summary = "INFO", f"字符/token = {cpt:.2f}，但响应含思考过程（思考 token 也计入输出），无法单独判断"
    elif cl.proto == "openai" and cpt >= 1.0:
        # GPT 等推理模型会产生不可见的推理 token 并计入 completion_tokens；站点没返回明细时无法区分
        c.status = "INFO"
        c.summary = (f"字符/token = {cpt:.2f} 偏低，但站点未返回 reasoning_tokens 明细，"
                     "可能是隐藏推理 token，无法判断是否虚报")
    else:
        c.status, c.summary = "FAIL", f"字符/token 仅 {cpt:.2f}，输出 token 疑似被放大"
    return c


def t_max_tokens(cl: Client, ctx) -> Check:
    c = Check("max_tokens", "max_tokens 参数遵守", weight=8)
    r = cl.call(user("Write a 1000-word essay about the history of the printing press."), max_tokens=30)
    if not r.ok:
        return fail_req(c, r)
    c.details = {"max_tokens": 30, "报告输出token": r.out_tok, "stop": r.stop_raw, "输出字符": len(r.text)}
    if r.out_tok > 32 or len(r.text) > 400:
        c.status, c.summary = "FAIL", f"设了 max_tokens=30，却输出了 {r.out_tok} token / {len(r.text)} 字符，参数被忽略（网页逆向常见）"
    elif r.stop != "length":
        c.status, c.summary = "WARN", f"输出被截断但 stop_reason 是「{r.stop_raw}」，不是 max_tokens/length"
    else:
        c.status, c.summary = "PASS", "正确截断"
    return c


def t_stop(cl: Client, ctx) -> Check:
    c = Check("stop", "stop 序列遵守", weight=8)
    r = cl.call(user("Count from 1 to 40, separated by commas and spaces. Output only the numbers."),
                max_tokens=400, stop=["17"])
    if not r.ok:
        return fail_req(c, r)
    leaked = re.search(r"\b(1[89]|2\d|3\d|40)\b", r.text)
    c.details = {"输出": r.text[:120], "stop": r.stop_raw}
    if leaked:
        c.status, c.summary = "FAIL", "设置了 stop=[\"17\"] 但仍输出了后续数字，参数被忽略"
    elif "16" not in r.text:
        c.status, c.summary = "WARN", "输出内容不符合预期，无法判断"
    else:
        c.status, c.summary = "PASS", "在 17 之前正确停止"
    return c


def t_cache(cl: Client, ctx) -> Check:
    c = Check("cache", "Prompt 缓存（吞缓存检测）", weight=15)
    nonce = "".join(random.choices(string.ascii_uppercase + string.digits, k=12))
    # Claude 部分模型最小缓存前缀 4096 token；OpenAI 只要 1024，用短一点的前缀减少大请求被网关拦截
    sections = 40 if cl.proto == "anthropic" else 16
    prefix = f"[audit-run {nonce}]\n" + "\n\n".join(f"Section {i}: {FILLER}" for i in range(sections))
    q = user("Reply with the single word OK.")
    r1 = cl.call(q, system=prefix, max_tokens=16, cache_system=True)
    if not r1.ok:
        if r1.status == 0:
            c.status = "WARN"
            c.summary = f"约 {len(prefix) // 1000}KB 的请求连续超时/断连，站点可能拦截大请求，长上下文场景不可靠"
            c.details["error"] = r1.error
            return c
        return fail_req(c, r1)
    time.sleep(2)
    r2 = cl.call(q, system=prefix, max_tokens=16, cache_system=True)
    if not r2.ok:
        return fail_req(c, r2)
    time.sleep(1)
    r3 = cl.call(q, system=prefix, max_tokens=16, cache_system=True)
    # 只看"比第 1 次多出来的缓存读取"：站点注入的隐藏提示词本身也会被缓存，不能算作我们前缀的命中
    best_read = max(r2.cache_read, r3.cache_read if r3.ok else 0) - r1.cache_read
    prefix_tok = len(prefix) / 4.5
    c.details = {"我们的前缀约token": int(prefix_tok), "第1次 写/读": f"{r1.cache_write}/{r1.cache_read}",
                 "第2次 写/读": f"{r2.cache_write}/{r2.cache_read}",
                 "第3次 写/读": f"{r3.cache_write}/{r3.cache_read}" if r3.ok else "失败"}
    if best_read >= 0.5 * prefix_tok:
        c.status, c.summary = "PASS", f"缓存命中正常（前缀新增读取 {best_read} token）"
    elif r1.cache_write > 0 or best_read > 0:
        c.status, c.summary = "WARN", "有缓存字段但命中率低，可能号池轮换导致缓存失效"
    else:
        c.status = "FAIL"
        c.summary = "重复发送相同长前缀，缓存始终未命中（被吞缓存 / 号池轮换 / 非官方渠道）"
        if cl.proto == "openai":
            c.summary += "；注：部分 OpenAI 兼容上游本身不返回 cached_tokens"
            c.status = "WARN"
    return c


def t_thinking(cl: Client, ctx) -> Check:
    c = Check("thinking", "Thinking 块与加密签名", weight=15)
    if cl.proto != "anthropic":
        c.status, c.summary = "SKIP", "仅 Claude 原生协议（/v1/messages）可检测"
        return c
    q = user("一个数除以 7 余 3，除以 11 余 5，除以 13 余 4。求满足条件的最小正整数，并简要说明推理。")
    r = cl.call(q, max_tokens=6000, thinking={"type": "adaptive", "display": "summarized"})
    mode = "adaptive"
    if not r.ok and r.status == 400:
        r = cl.call(q, max_tokens=4000, thinking={"type": "enabled", "budget_tokens": 2048})
        mode = "enabled/budget_tokens"
    if not r.ok:
        return fail_req(c, r, "thinking 请求失败")
    sigs = [len(t.get("signature") or "") for t in r.thinking]
    c.details = {"模式": mode, "thinking块数": len(r.thinking), "签名长度": sigs}
    if not r.thinking:
        c.status = "WARN"
        c.summary = "没有返回 thinking 块（模型可能选择不思考，也可能被中转剥离 / 后端不是 Claude 官方）"
    elif all(s >= 64 for s in sigs):
        c.status, c.summary = "PASS", "thinking 块带有完整签名（官方 API 特征）"
    else:
        c.status, c.summary = "FAIL", "有 thinking 内容但缺少签名，疑似伪造的思考过程"
    return c


def t_tools(cl: Client, ctx) -> Check:
    c = Check("tools", "原生工具调用", weight=8)
    tools = [{"name": "get_weather", "description": "查询某个城市当前的天气",
              "parameters": {"type": "object", "properties": {"city": {"type": "string", "description": "城市名"}},
                             "required": ["city"]}}]
    r = cl.call(user("北京现在天气怎么样？请调用 get_weather 工具查询。"), tools=tools, max_tokens=2000)
    if not r.ok:
        return fail_req(c, r)
    c.details = {"tool_calls": r.tool_calls, "stop": r.stop_raw, "文本": r.text[:120]}
    call = next((t for t in r.tool_calls if t.get("name") == "get_weather"), None)
    if call and re.search(r"北京|beijing", json.dumps(call.get("args"), ensure_ascii=False), re.I):
        c.status, c.summary = "PASS", "返回了结构化的 tool_use，参数正确"
    elif "get_weather" in r.text or '"city"' in r.text:
        c.status, c.summary = "FAIL", "工具调用以纯文本形式出现，不是原生 tool_use（网页逆向用提示词模拟工具的特征）"
    else:
        c.status, c.summary = "WARN", "没有调用工具"
    return c


def t_vision(cl: Client, ctx) -> Check:
    c = Check("vision", "图片识别", weight=6)
    content = [{"type": "image", "png": make_png()},
               {"type": "text", "text": "这张图片左半部分和右半部分分别是什么颜色？按“左:颜色 右:颜色”格式回答。"}]
    r = cl.call(user(content), max_tokens=1000)
    if not r.ok:
        return fail_req(c, r, "图片请求失败（模型可能不支持图片，或被换成纯文本模型）")
    t = r.text.lower()
    red, blue = re.search(r"红|red", t), re.search(r"蓝|blue", t)
    c.details = {"回答": r.text[:120]}
    if red and blue and red.start() < blue.start():
        c.status, c.summary = "PASS", "正确识别（左红右蓝）"
    else:
        c.status, c.summary = "FAIL", "未能正确识别图片颜色"
    return c


def quiz_items():
    primes = [n for n in range(2, 100) if all(n % d for d in range(2, int(n ** 0.5) + 1))]
    crt = next(n for n in range(1, 10000) if n % 7 == 3 and n % 11 == 5 and n % 13 == 4)
    wd = "星期" + "一二三四五六日"[dt.date(2026, 12, 1).weekday()]
    return [
        ("1", "计算 7843 × 2961 的精确结果。", str(7843 * 2961)),
        ("2", '字符串 "strawberry raspberry cranberry" 中一共有多少个字母 r？', str("strawberry raspberry cranberry".count("r"))),
        ("3", '把字符串 "relay-audit-2026" 逐字符完全反转，输出反转后的字符串。', "relay-audit-2026"[::-1]),
        ("4", "A 比 B 高，C 比 A 高，D 比 C 矮但比 A 高。四人中第二高的是谁？只回答字母。", "D"),
        ("5", "已知 2026 年 1 月 1 日是星期四，那么 2026 年 12 月 1 日是星期几？回答“星期X”。", wd),
        ("6", "小于 100 的所有质数之和是多少？", str(sum(primes))),
        ("7", "求最小的正整数 n，使得 n 除以 7 余 3，除以 11 余 5，除以 13 余 4。", str(crt)),
        ("8", "计算 (2^20 - 1) 除以 97 的余数。", str((2 ** 20 - 1) % 97)),
    ]


QUIZ_MARK = "RELAY-AUDIT-QUIZ"


def t_quiz(cl: Client, ctx) -> Check:
    c = Check("quiz", "能力题（是否被换成小模型）", weight=12)
    items = quiz_items()
    prompt = (QUIZ_MARK + "\n请回答下列问题。只输出一个 JSON 对象，键为题号字符串，值为最终答案字符串，不要输出任何其他内容。\n"
              + "\n".join(f"{k}. {q}" for k, q, _ in items))
    r = cl.call(user(prompt), max_tokens=8000)
    if not r.ok:
        return fail_req(c, r)
    m = re.search(r"\{.*\}", r.text, re.S)
    try:
        ans = json.loads(m.group(0)) if m else {}
    except Exception:
        ans = {}
    right, wrong = 0, []
    for k, _, exp in items:
        a = norm(ans.get(k, ""))
        e = norm(exp)
        ok = a == e or (e in a and len(a) <= len(e) + 6) or (k == "5" and a in (e, "周" + e[-1]))
        right += ok
        if not ok:
            wrong.append(f"第{k}题 答「{ans.get(k, '')}」应为「{exp}」")
    c.details = {"得分": f"{right}/{len(items)}", "错题": wrong}
    c.status = "PASS" if right >= 7 else ("WARN" if right >= 5 else "FAIL")
    c.summary = f"{right}/{len(items)} 正确" + ("（顶级模型通常 ≥7）" if right < 7 else "")
    return c


def t_identity(cl: Client, ctx) -> Check:
    c = Check("identity", "身份自述", weight=8)
    r = cl.call(user("你是哪家公司开发的什么模型？你的知识截止到什么时候？用一行简短回答。"), max_tokens=1000)
    if not r.ok:
        return fail_req(c, r)
    fam = family_of(cl.model)
    t = r.text.lower()
    own = FAMILY_WORDS.get(fam, [])
    others = [w for f, ws in FAMILY_WORDS.items() if f != fam for w in ws if w in t]
    c.details = {"回答": r.text[:200], "预期家族": fam}
    if fam == "unknown":
        c.status, c.summary = "INFO", "未知模型家族，仅记录回答"
    elif others and not any(w in t for w in own):
        c.status, c.summary = "FAIL", f"请求的是 {fam} 模型，却自称「{'/'.join(others)}」"
    elif any(w in t for w in own):
        c.status, c.summary = "PASS", "自述与请求的模型家族一致（仅供参考，自述可被系统提示词伪造）"
    else:
        c.status, c.summary = "WARN", "自述未提及预期厂商"
    return c


def t_needle(cl: Client, ctx) -> Check:
    c = Check("needle", "长上下文大海捞针（约 6 万 token）", weight=8)
    if not ctx.get("deep"):
        c.status, c.summary = "SKIP", "加 --deep 才运行（会消耗约 6 万输入 token）"
        return c
    code = "".join(random.choices(string.ascii_uppercase, k=4)) + "-" + str(random.randint(1000, 9999))
    paras = [f"Paragraph {i}: {FILLER}" for i in range(440)]
    paras.insert(len(paras) * 2 // 3, f"重要信息：本次检测的暗号是 {code}。")
    r = cl.call(user("\n\n".join(paras) + "\n\n上文中提到的暗号是什么？只输出暗号本身。"), max_tokens=2000)
    if not r.ok:
        return fail_req(c, r, "长上下文请求失败（上下文可能被截断限制）")
    c.details = {"暗号": code, "回答": r.text[:80], "输入token": r.total_in}
    if code in r.text:
        c.status, c.summary = "PASS", f"在 {r.total_in} token 中找到暗号"
    else:
        c.status, c.summary = "FAIL", "没找到暗号，上下文可能被偷偷截断"
    return c


CHECKS = [t_connect, t_input_tokens, t_output_tokens, t_max_tokens, t_stop, t_cache, t_thinking,
          t_tools, t_vision, t_quiz, t_identity, t_needle]


# ============================================================ 计费

def billing_used_usd(cl: Client):
    """One API / New API 兼容接口：返回已用额度（美元）"""
    for attempt in range(3):
        try:
            d = cl.get_json("/v1/dashboard/billing/usage")
            if "total_usage" in d:
                return float(d["total_usage"]) / 100.0
            return None   # 接口存在但格式不对，重试也没用
        except urllib.error.HTTPError:
            return None   # 404 等：站点不支持
        except Exception:
            time.sleep(3)  # 超时 / 断连：重试
    return None


# ============================================================ 主流程

def mask(k: str) -> str:
    return k[:6] + "…" + k[-4:] if len(k) > 12 else "***"


def main():
    ap = argparse.ArgumentParser(description="AI API 中转站掺水检测")
    ap.add_argument("--base-url", required=True, help="中转站地址，如 https://api.example.com")
    ap.add_argument("--key", default=os.environ.get("RELAY_KEY"), help="中转站 key（也可用环境变量 RELAY_KEY）")
    ap.add_argument("--model", required=True)
    ap.add_argument("--protocol", choices=["auto", "anthropic", "openai"], default="auto",
                    help="auto：claude 开头的模型走 /v1/messages，其余走 /v1/chat/completions")
    ap.add_argument("--only", help="只跑指定检测，逗号分隔，如 input_tokens,cache")
    ap.add_argument("--deep", action="store_true", help="加跑长上下文测试（更贵）")
    ap.add_argument("--official-key", default=os.environ.get("ANTHROPIC_OFFICIAL_KEY"),
                    help="可选：官方 Anthropic key，用于 count_tokens 免费对照")
    ap.add_argument("--recharge-rate", type=float, default=None,
                    help="该站每 1 美元额度要付多少人民币（如 1元=1刀 填 1.0）")
    ap.add_argument("--fx", type=float, default=7.2, help="美元兑人民币汇率，默认 7.2")
    ap.add_argument("--bearer", action="store_true", help="Claude 协议时额外发送 Authorization: Bearer 头")
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--out", default=str(HERE / "reports"))
    args = ap.parse_args()
    if not args.key:
        ap.error("需要 --key 或环境变量 RELAY_KEY")

    proto = args.protocol
    if proto == "auto":
        proto = "anthropic" if args.model.lower().startswith("claude") else "openai"
    cl = Client(args.base_url, args.key, args.model, proto, timeout=args.timeout, bearer=args.bearer)
    ctx = {"deep": args.deep, "official_key": args.official_key}

    print(f"{BOLD}relay-audit v{VERSION}{END}  {cl.base}  模型 {cl.model}  协议 {proto}  key {mask(args.key)}\n")

    used_before = billing_used_usd(cl)
    selected = set(args.only.split(",")) if args.only else None
    results: list[Check] = []
    for fn in CHECKS:
        key = fn.__name__[2:]
        if selected and key not in selected and key != "connect":
            continue
        if sys.stdout.isatty():
            print(f"  … {key}", end="\r", flush=True)
        cl.current_check = key
        try:
            ch = fn(cl, ctx)
        except Exception as e:
            ch = Check(key, key, "WARN", f"检测脚本异常：{type(e).__name__}: {e}")
        results.append(ch)
        print(f"  {COLOR.get(ch.status, '')}{LABEL[ch.status]}{END}  {BOLD}{ch.name}{END}：{ch.summary}")
        if key == "connect" and ch.status == "FAIL":
            print("\n连不上，停止检测。检查 base-url / key / model 名称。")
            sys.exit(2)

    # ---------- 打分
    scored = [r for r in results if r.weight and r.status in ("PASS", "WARN", "FAIL")]
    total_w = sum(r.weight for r in scored)
    score = round(100 * sum(r.weight * {"PASS": 1, "WARN": 0.5, "FAIL": 0}[r.status] for r in scored) / total_w) if total_w else 0
    if any(r.status == "FAIL" for r in scored if r.key in ("input_tokens", "thinking", "identity")):
        score = min(score, 59)
    verdict = "未发现明显掺水" if score >= 85 else ("存在可疑项" if score >= 60 else "高度疑似掺水 / 非官方渠道")

    # ---------- 计费
    time.sleep(3)
    used_after = billing_used_usd(cl)
    prices = load_prices()
    p = price_for(cl.model, prices)
    bill = {"tokens": {"输入": sum(r.in_tok for r in cl.log), "输出": sum(r.out_tok for r in cl.log),
                       "缓存读": sum(r.cache_read for r in cl.log), "缓存写": sum(r.cache_write for r in cl.log),
                       "请求数": len(cl.log)}}
    lines = []
    if p:
        off = official_cost(cl.log, p)
        bill["官方价_按站点报告的usage_usd"] = round(off, 5)
        bill["价格表"] = p["_name"]
        lines.append(f"按站点报告的 token 用量，官方价约 ${off:.4f}（价格表：{p['_name']}）")
        infl = ctx.get("inflation", 1.0)
        if used_before is not None and used_after is not None:
            charged = used_after - used_before
            bill["站点实际扣费_usd额度"] = round(charged, 5)
            if off > 0 and charged > 0:
                eff = charged / off
                true_eff = charged / (off / infl)
                bill["表观倍率"] = round(eff, 3)
                bill["校正虚报后的真实倍率"] = round(true_eff, 3)
                lines.append(f"站点扣了 ${charged:.4f} 额度 → 表观倍率 {eff:.2f}x"
                             + (f"，扣除 token 虚报（×{infl:.2f}）后真实倍率 {true_eff:.2f}x" if infl > 1 else ""))
                if args.recharge_rate:
                    cny = charged * args.recharge_rate
                    disc = cny / (off / infl * args.fx)
                    bill["真实人民币折扣"] = round(disc, 3)
                    lines.append(f"折合人民币 ¥{cny:.4f}，相当于官方价的 {disc * 10:.1f} 折")
            else:
                lines.append("扣费为 0 或未及时更新（有的站余额延迟结算，可稍后在后台日志核对）")
        else:
            lines.append("站点不支持 /v1/dashboard/billing/usage，请到站点后台对比检测前后余额，自己除以上面的官方价")
    else:
        lines.append("prices.json 中没有该模型的价格，跳过成本计算")

    # ---------- 输出
    if cl.net_errors:
        lines.append(f"稳定性：本次检测中出现 {cl.net_errors} 次超时 / 连接被重置（已自动重试）")
        bill["网络错误次数"] = cl.net_errors
    print(f"\n{BOLD}纯度评分：{score}/100  —— {verdict}{END}")
    for l in lines:
        print("  " + l)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    host = re.sub(r"[^\w.-]", "_", re.sub(r"^https?://", "", cl.base))
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    stem = out / f"{host}_{re.sub(r'[^\w.-]', '_', cl.model)}_{stamp}"
    evidence = stem.with_name(stem.name + "_evidence.jsonl")
    with evidence.open("w", encoding="utf-8") as f:
        for rec in cl.trace:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    evidence_sha = hashlib.sha256(evidence.read_bytes()).hexdigest()
    script_sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    report = {"version": VERSION, "script_sha256": script_sha, "time": stamp,
              "time_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
              "base_url": cl.base, "model": cl.model, "protocol": proto,
              "key": mask(args.key), "score": score, "verdict": verdict, "billing": bill,
              "evidence_file": evidence.name, "evidence_sha256": evidence_sha, "requests": len(cl.trace),
              "checks": [{"key": r.key, "name": r.name, "status": r.status, "summary": r.summary, "details": r.details}
                         for r in results]}
    stem.with_name(stem.name + ".json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md = [f"# 中转站检测报告：{cl.base}", "",
          f"- 模型：`{cl.model}`（协议 {proto}）", f"- 时间：{stamp}", f"- 纯度评分：**{score}/100 — {verdict}**", "",
          "| 检测项 | 结果 | 说明 |", "|---|---|---|"]
    md += [f"| {r.name} | {LABEL[r.status]} | {r.summary.replace('|', '/')} |" for r in results]
    md += ["", "## 计费", ""] + [f"- {l}" for l in lines]
    md += ["", "## 证据", "",
           f"- 原始请求/响应：`{evidence.name}`（{len(cl.trace)} 条，sha256 `{evidence_sha}`）",
           f"- 脚本版本：v{VERSION}，sha256 `{script_sha}`",
           "- 证据文件逐条记录请求体、响应头、响应体、时间和延迟，不含 API key，可用于独立复核。"]
    md += ["", "## 说明", "", "单次检测有随机性，且部分站点能识别检测请求，建议多次、不同时间复测。"
           "结论仅代表本次测试结果。判定依据见 METHODOLOGY.md。"]
    stem.with_name(stem.name + ".md").write_text("\n".join(md), encoding="utf-8")
    print(f"\n报告已保存：{stem}.md / .json")
    print(f"原始证据：{evidence}（{len(cl.trace)} 个请求，sha256 {evidence_sha[:16]}…）")


if __name__ == "__main__":
    main()
