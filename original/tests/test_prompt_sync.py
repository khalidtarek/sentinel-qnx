#!/usr/bin/env python3
"""The benchmark must measure the prompt the advisor really sends."""
import os, re, sys
root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
h = open(os.path.join(root, "original", "apps", "advisor", "advisor_core.h")).read()
block = h[h.index("#define ADV_SYSTEM_PROMPT"):]; block = block[:block.index("\n\n")]
c = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', block)).replace('\\"', '"')
ns = {}
src = open(os.path.join(root, "original", "workflows", "llm-bench.py")).read()
exec(next(l for l in src.splitlines() if l.startswith("SYSTEM = ")), ns)
sys.exit(0 if c == ns["SYSTEM"] else "advisor prompt and llm-bench SYSTEM differ")
