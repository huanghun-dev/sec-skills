#!/usr/bin/env bash
# 安装 sec-skills 到 ~/.workbuddy/skills（playbooks + skills），同名先备份。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
DST="$HOME/.workbuddy/skills"
mkdir -p "$DST"

n=0
for sub in playbooks skills; do
    SRC="$ROOT/$sub"
    [ -d "$SRC" ] || { echo "  跳过 $sub（不存在）"; continue; }
    echo "[$sub]"
    for d in "$SRC"/*/; do
        [ -d "$d" ] || continue
        name="$(basename "$d")"
        target="$DST/$name"
        if [ -e "$target" ]; then
            bak="$name.bak-$(date +%Y%m%d%H%M%S)"
            mv "$target" "$DST/$bak"
            echo "  备份 $name -> $bak"
        fi
        cp -R "$d" "$target"
        echo "  + $name"
        n=$((n + 1))
    done
done

echo
echo "已安装 $n 个技能到 $DST"
