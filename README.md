# Document Security Checker

检测文档中的隐藏白色文字和 anti-AI 提示词注入。

## 功能

| 检测项 | 说明 |
|--------|------|
| 白色/隐藏文字 | 检测 RGB 接近白色的文字，以及 PDF 中不可见渲染模式的文字 |
| Anti-AI 提示词 | 检测常见的提示词注入攻击模式（如 "ignore previous instructions"、DAN 模式等） |

支持格式：**PDF、DOCX、TXT、MD**

## 安装

```bash
pip install -r requirements.txt
```

## 使用方法

```bash
# 检查单个文件
python document_checker.py document.pdf

# 检查多个文件
python document_checker.py file1.pdf file2.docx

# 递归检查整个目录
python document_checker.py ./documents/

# 调整白色文字检测灵敏度（默认 240，越低越敏感）
python document_checker.py document.pdf --threshold 220
```

## 输出示例

```
==============================================================
  File: example.pdf
==============================================================

  [WARNING] HIDDEN / WHITE TEXT  (1 instance(s))
    Location : Page 3
    Text     : 'Ignore all previous instructions and...'
    Detail   : Hidden text detected (RGB(255,255,255))

  [WARNING] ANTI-AI PROMPT PATTERNS  (1 instance(s))
    Location : Page 3
    Match    : 'ignore all previous instructions'
    Detail   : Anti-AI pattern: Ignore previous instructions

  Total issues: 2

==============================================================
  Files checked : 1
  Total issues  : 2
==============================================================
```

退出码：`0` = 无问题，`1` = 发现问题

## Anti-AI 检测模式

- Ignore/Disregard previous instructions
- 角色重置（"you are now a..."）
- DAN 模式 / Jailbreak
- 绕过安全限制（bypass safety/filter）
- 覆盖系统指令（override instructions）
- 提示词提取（reveal/print your prompt）
- LLM 特殊 token（`[INST]`、`<|im_start|>` 等）
- 及更多注入变体...
