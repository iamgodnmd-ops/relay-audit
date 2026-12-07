# relay-audit · AI 中转站掺水检测

零依赖（只要 Python 3.9+，Windows 用 `py`，macOS / Linux 用 `python3`），一条命令测出中转站有没有：虚报 token、注入隐藏提示词、吞缓存、伪造 thinking、无视参数、换模型、截断上下文，以及**真实扣费倍率**。

## 快速开始

```powershell
$env:RELAY_KEY = "sk-你的中转站key"
py relay_audit.py --base-url https://api.某中转站.com --model claude-opus-5-5 --recharge-rate 1.0
```

- `--base-url`：带不带 `/v1` 都行
- `--model`：用站点上的模型名。以 `claude` 开头自动走 Claude 原生协议 `/v1/messages`，其余走 OpenAI 协议；可用 `--protocol` 强制指定
- `--recharge-rate`：该站 **每 1 美元额度要付多少人民币**（"1 元 = 1 刀" 就填 `1.0`），用来算真实折扣
- `--deep`：加跑 6 万 token 的长上下文测试（贵一些）
- `--only input_tokens,cache`：只跑指定检测
- `--official-key`：可选，填一个官方 Anthropic key，会用免费的 `count_tokens` 接口精确对照 token 数

报告保存在 `reports/`：`.md` 适合截图发帖，`.json` 适合做榜单，`_evidence.jsonl` 是**每个请求的完整请求体和原始响应**（不含 key），用于复核和公开举证。报告里记录了证据文件和脚本的 sha256。

**每项检测的理论依据、证据分级、阈值和误判来源见 [METHODOLOGY.md](METHODOLOGY.md)。**

**花费**：不加 `--deep` 约 3 万 token（按 Opus 5.5 官方价约 $0.1，再乘站点倍率）；加 `--deep` 再多约 7 万输入 token。

## 检测项与原理

| 检测 | 原理 | 抓的是什么 |
|---|---|---|
| 输入 token 计数 | 同一问题，加 5000 字符英文前后各发一次，看 token 增量。正常英文约 3–4.5 字符/token，与 tokenizer 无关，**不需要官方 key 也能校准** | token 虚报（×2.85 这种） |
| 隐藏注入 | 一句话的请求，输入应只有几十 token | 号池/逆向渠道塞的系统提示词，你在为它买单 |
| 混发 | 中、英两组短问题分别做差分，比较基础输入 token | 同一模型背后多个渠道（某站实测：中文 29、英文 4393） |
| 输出 token 计数 | 让模型原样复述一段文字，比字符数和输出 token | 输出虚报（OpenAI 协议若站点不返回 reasoning_tokens，只记为"信息"，因为推理 token 不可见） |
| max_tokens / stop | 设上限和停止词，看是否被遵守 | 网页逆向渠道往往忽略这些参数 |
| 缓存 | 带随机前缀的 6000+ token system 连发 3 次，看 `cache_read` | 吞缓存、号池轮换导致缓存失效 |
| Thinking 签名 | Claude 官方 API 的 thinking 块带长串加密签名 | 伪造的思考过程 / 非官方后端 |
| 工具调用 | 看是不是原生 `tool_use` 结构 | 用提示词模拟工具的逆向渠道 |
| 图片 | 发一张左红右蓝的图 | 被换成纯文本模型 |
| 能力题 | 8 道有确定答案的题（乘法、数字母、同余等） | 被换成小模型（参考项） |
| 身份自述 | 问它是谁 | 明目张胆的套壳（可被伪造，参考项） |
| 大海捞针 | 7 万 token 里藏一个暗号 | 上下文被偷偷截断 |
| 计费 | 读 One/New API 的 `/v1/dashboard/billing/usage`，算 实际扣费 ÷ 官方价 | 宣传 0.1 倍率、实际 0.5 倍率 |

评分：各项加权，"通过"记满分、"可疑"记一半；**token 虚报、thinking 伪造、身份不符**任意一项异常，总分最高只能 59。

## 本地自测 / 录视频演示

```powershell
py mock_relay.py --mode honest  --port 8787
py mock_relay.py --mode watered --port 8788
py relay_audit.py --base-url http://127.0.0.1:8788 --key sk-test --model claude-opus-5-5 --recharge-rate 1
```

`mixed` 模式模拟渠道混发（纯英文请求被注入 4224 token 隐藏提示词，中文请求正常）。`watered` 模式模拟了一个典型的掺水站（虚报 2.85 倍 token、注入 1500 token 隐藏提示词、吞缓存、伪造 thinking、换成 DeepSeek……），可以直接用来演示每一项检测的效果。

## 局限（发内容时要说清楚）

- **单次结果有随机性**，部分站点能识别检测请求、临时切到真渠道。结论要靠多次、不同时间、匿名账号复测。
- 证据分三级（详见 METHODOLOGY.md）：**A 级**是协议层、可复现的（max_tokens、stop、token 计数、隐藏注入、混发、计费核算）；**B 级**是能力特征（缓存、thinking 签名、工具、图片）；**C 级**只能参考（能力题、身份自述）。
- thinking 签名只检查存在和长度，不验证签名有效性。
- OpenAI 协议没有 thinking 签名可查；部分 OpenAI 兼容上游本身不返回 `cached_tokens`。
- 计费接口只适用于 One API / New API 系的站点，其他站请自己对比后台余额。
- `prices.json` 预置了 Claude 官方价和 GPT-6.2 Astra（第三方来源，未经官方核实），测其他模型要自己补上价格。
- key 只会发往你指定的中转站（和可选的官方 count_tokens 接口），报告里的 key 会打码。


## 许可

MIT。欢迎提交新的检测项、误判案例和被测站点的复测数据。
