#!/usr/bin/env bash
# 安装 sec-skills 到 ~/.workbuddy/skills，同名先备份。
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)/skills"
DST="$HOME/.workbuddy/skills"

[ -d "$SRC" ] || { echo "找不到 skills 目录: $SRC" >&2; exit 1; }
mkdir -p "$DST"

n=0
for d in "$SRC"/*/; do
    name="$(basename "$d")"
    target="$DST/$name"
    if [ -e "$target" ]; then
        mv "$target" "$target.bak-$(date +%Y%m%d%H%M%S)"
        echo "  备份 $name"
    fi
    cp -R "$d" "$target"
    echo "  + $name"
    n=$((n + 1))
done

echo
echo "已安装 $n 个技能到 $DST"
