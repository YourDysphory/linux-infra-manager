#!/usr/bin/env bash
# Живой прогон модулей ULIM на тестовой машине по SSH.
#
# Для каждого модуля: apply → verify → повторный apply (идемпотентность).
# Отчёт пишется в docs/live-test-<дата>.md, код выхода 0 — если ни одного FAIL.
#
# Использование:
#   ULIM_HOST=root@127.0.0.1 ULIM_PORT=2240 ULIM_KEY=~/.ssh/ulim_test \
#       scripts/live-test.sh [модуль ...]
#
# Переменные:
#   ULIM_HOST        (обязательно) адрес SSH, например root@192.168.1.10
#   ULIM_PORT        порт SSH (22)
#   ULIM_KEY         ключ SSH
#   ULIM_REMOTE_DIR  каталог проекта на машине (/tmp/ulim-live)
#   ULIM_TIMEOUT     таймаут одного шага в секундах (600)
#   ULIM_EXCLUDE     модули через запятую, которые пропустить
#   ULIM_EXTRA_ARGS  дополнительные аргументы для модуля, формат
#                    "модуль:аргументы" (например
#                    "nfs-client:--set nfs-client:server=127.0.0.1").
#                    Пароли сюда не пишите в файл — только через окружение.
set -euo pipefail

HOST=${ULIM_HOST:?задайте ULIM_HOST=user@адрес}
PORT=${ULIM_PORT:-22}
KEY=${ULIM_KEY:-}
REMOTE_DIR=${ULIM_REMOTE_DIR:-/tmp/ulim-live}
STEP_TIMEOUT=${ULIM_TIMEOUT:-600}
EXCLUDE=${ULIM_EXCLUDE:-}
EXTRA_ARGS=${ULIM_EXTRA_ARGS:-}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
STAMP=$(date +%Y%m%d-%H%M%S)
REPORT="$ROOT/docs/live-test-$STAMP.md"
LOG_DIR="$ROOT/docs/live-test-$STAMP"

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -p "$PORT")
if [ -n "$KEY" ]; then
    SSH_OPTS+=(-i "$KEY")
fi

remote() { ssh "${SSH_OPTS[@]}" "$HOST" "$@"; }
step() { timeout "$STEP_TIMEOUT" ssh "${SSH_OPTS[@]}" "$HOST" "$@"; }
# Итог применения: код 0 и строка «Итог: OK» в выводе.
verdict() {
    local rc=$1 out=$2
    if [ "$rc" -eq 0 ] && grep -q "Итог: OK" <<<"$out"; then
        echo OK
    else
        echo FAIL
    fi
}

echo "копирую проект на $HOST:$REMOTE_DIR"
tar czf - -C "$ROOT" --exclude=.git --exclude=__pycache__ --exclude='*.pyc' \
    --exclude=conf/inventory.conf . \
    | remote "mkdir -p '$REMOTE_DIR' && tar xzf - -C '$REMOTE_DIR' && chmod +x '$REMOTE_DIR/bin/ulim'"

if [ "$#" -gt 0 ]; then
    MODULES=("$@")
else
    mapfile -t MODULES < <(remote "'$REMOTE_DIR/bin/ulim' modules" \
        | awk '/^[a-z0-9-]+ /{print $1}')
fi

excluded() {
    case ",$EXCLUDE," in *",$1,"*) return 0 ;; esac
    return 1
}

{
    echo "# Живой прогон ULIM"
    echo
    echo "- машина: \`$HOST\`"
    echo "- код: \`$(cd "$ROOT" && ./bin/ulim --version 2>/dev/null || echo '?')\`"
    echo "- дата: $STAMP"
    echo
    echo "| модуль | apply | verify | повтор | примечание |"
    echo "|---|---|---|---|---|"
} >"$REPORT"

fails=0
for m in "${MODULES[@]}"; do
    if excluded "$m"; then
        echo "| $m | SKIP | - | - | исключён |" >>"$REPORT"
        continue
    fi
    echo "=== $m"
    extra=""
    case "$EXTRA_ARGS" in
        "$m:"*) extra=${EXTRA_ARGS#"$m:"} ;;
    esac
    apply_rc=0
    apply_out=$(step "cd '$REMOTE_DIR' && ./bin/ulim apply '$m' --yes $extra" 2>&1) || apply_rc=$?
    a=$(verdict "$apply_rc" "$apply_out")
    verify_rc=0
    verify_out=$(step "cd '$REMOTE_DIR' && ./bin/ulim verify '$m'" 2>&1) || verify_rc=$?
    v=$([ "$verify_rc" -eq 0 ] && echo OK || echo FAIL)
    again_rc=0
    again_out=$(step "cd '$REMOTE_DIR' && ./bin/ulim apply '$m' --yes" 2>&1) || again_rc=$?
    r=$(verdict "$again_rc" "$again_out")
    note_src=$apply_out
    if [ "$v" = FAIL ]; then
        note_src+=$'\n'$verify_out
    fi
    note=$(grep -E "\[FAIL\]|проверка не пройдена|не найден|not found|код: [1-9]" <<<"$note_src" \
        | head -2 | tr '\n' ' ' | cut -c1-160 | sed 's/|/\\|/g') || note=""
    # pipefail: grep без совпадений даёт 1 — это не ошибка, примечание просто пустое
    echo "| $m | $a | $v | $r | $note |" >>"$REPORT"
    if [ "$a" = FAIL ] || [ "$v" = FAIL ] || [ "$r" = FAIL ]; then
        fails=$((fails + 1))
        mkdir -p "$LOG_DIR"
        {
            echo "## apply (rc=$apply_rc)"
            echo "$apply_out"
            echo
            echo "## verify (rc=$verify_rc)"
            echo "$verify_out"
            echo
            echo "## повторный apply (rc=$again_rc)"
            echo "$again_out"
        } >"$LOG_DIR/$m.log"
    fi
done

echo
echo "отчёт: $REPORT"
if [ -d "$LOG_DIR" ]; then
    echo "логи упавших модулей: $LOG_DIR"
fi
echo "с проблемами: $fails"
[ "$fails" -eq 0 ]
