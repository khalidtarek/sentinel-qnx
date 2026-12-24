#!/bin/bash
# Download the models and check each against the pinned SHA-256 (original/config/models.sha256). No account is needed: all the
# sources below are public and ungated. Read each model's licence before use (THIRD_PARTY_NOTICES.md).
#   original/workflows/get-models.sh [set] [directory]        directory default: ~/models
# sets: demo      the watcher alone (3.3 GB)
#       pipeline  event pipeline on the Pi: watcher, embedder, analyst, specialist (13.5 GB)
#       vm        event pipeline on the 8 GB QEMU VM: watcher, embedder, stand-in analyst (5.9 GB)
#       bench     every model that was compared (about 34 GB)
set -eu
cd "$(dirname "$0")/../.."
SET=${1:-demo}; DIR=${2:-$HOME/models}
E2B="google/gemma-4-E2B-it-qat-q4_0-gguf gemma-4-E2B_q4_0-it.gguf"
E4B="google/gemma-4-E4B-it-qat-q4_0-gguf gemma-4-E4B_q4_0-it.gguf"
BGE="ggml-org/bge-small-en-v1.5-Q8_0-GGUF bge-small-en-v1.5-q8_0.gguf"
FSEC="fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q4_K_M-GGUF foundation-sec-1.1-8b-instruct-q4_k_m.gguf"
Q4B="unsloth/Qwen3-4B-Instruct-2507-GGUF Qwen3-4B-Instruct-2507-Q4_K_M.gguf"
Q30="byteshape/Qwen3-30B-A3B-Instruct-2507-GGUF Qwen3-30B-A3B-Instruct-2507-Q3_K_S-2.70bpw.gguf"
L="bartowski/Llama-3.2-1B-Instruct-GGUF Llama-3.2-1B-Instruct-Q4_K_M.gguf
bartowski/Llama-3.2-1B-Instruct-GGUF Llama-3.2-1B-Instruct-Q4_0.gguf
bartowski/Llama-3.2-3B-Instruct-GGUF Llama-3.2-3B-Instruct-Q4_K_M.gguf
bartowski/Llama-3.2-3B-Instruct-GGUF Llama-3.2-3B-Instruct-Q4_0.gguf"
case $SET in
    demo)     list=$E2B ;;
    pipeline) list=$(printf '%s\n' "$E2B" "$BGE" "$E4B" "$FSEC") ;;
    vm)       list=$(printf '%s\n' "$E2B" "$BGE" "$Q4B") ;;
    bench)    list=$(printf '%s\n' "$E2B" "$E4B" "$BGE" "$FSEC" "$Q4B" "$Q30" "$L") ;;
    *) sed -n '2,11p' "$0"; exit 2 ;;
esac
mkdir -p "$DIR"; bad=0
while read -r repo file; do
    want=$(grep " $file\$" original/config/models.sha256 | cut -d' ' -f1)
    [ -n "$want" ] || { echo "FAIL $file is not in original/config/models.sha256"; bad=1; continue; }
    if [ ! -f "$DIR/$file" ] || [ "$(sha256sum "$DIR/$file" | cut -d' ' -f1)" != "$want" ]; then
        echo "downloading $file from $repo"
        curl -fL --retry 3 -C - -o "$DIR/$file" "https://huggingface.co/$repo/resolve/main/$file" < /dev/null || { echo "FAIL download $file"; bad=1; continue; }
    fi
    if [ "$(sha256sum "$DIR/$file" | cut -d' ' -f1)" = "$want" ]; then echo "OK   $DIR/$file"
    else echo "FAIL $file: the file does not match the pinned hash (changed upstream, or a broken download)"; bad=1; fi
done <<< "$list"
exit $bad
