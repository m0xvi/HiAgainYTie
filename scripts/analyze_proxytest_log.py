#!/usr/bin/env python3
"""
Анализатор логов «Подбора стратегий» (TestActivity) и «Анализа ТСПУ» (DpiDiagnosticsActivity).

Использование:
    python3 scripts/analyze_proxytest_log.py testlast testStrat.txt [--csv out.csv] [--resolve]
    python3 scripts/analyze_proxytest_log.py proxytest_YYYYMMDD-HHMMSS.json   # отчёт 1.8+ (подробнее)

Что делает:
  1. Разбирает блоки вида
         <команда>
         host - k/n
         ...
         X/Y
         -------------
  2. Классифицирует хосты по ВСЕМ прогонам:
       dead    — ни разу не открылся ни одной стратегией (кандидат на удаление из списка,
                 с --resolve дополнительно проверяется DNS: NXDOMAIN = хоста не существует);
       canary  — открывается почти любой «безвредной» стратегией (не блокируется DPI).
                 Такие хосты НЕ должны влиять на рейтинг, но служат детектором вреда:
                 если стратегия «роняет» canary-хост, она ломает нормальный трафик;
       blocked — всё остальное: именно по ним и нужно ранжировать стратегии.
  3. Для каждой стратегии считает: blocked-score, canary-score, вердикт
     (TOP / OK / NO-EFFECT / HARMFUL), сравнивает одинаковые команды между прогонами.
  4. Эвристический линтер команд ByeDPI (отменённые шаги, бесполезные флаги и т.п.).
"""
from __future__ import annotations

import argparse
import collections
import csv
import re
import shlex
import socket
import statistics
import sys

SEP = "-------------"
HOST_RE = re.compile(r"^(\S+)\s+-\s+(\d+)/(\d+)\s*$")
TOTAL_RE = re.compile(r"^(\d+)/(\d+)\s*$")

# Опции ByeDPI, создающие «части» (позиции должны идти по возрастанию, иначе
# desync.c делает `split cancel` и ВСЕ последующие части группы молча отбрасываются).
PART_OPTS = {"-s": "split", "-d": "disorder", "-o": "oob", "-q": "disoob", "-f": "fake",
             "--split": "split", "--disorder": "disorder", "--oob": "oob",
             "--disoob": "disoob", "--fake": "fake"}

# Грубая модель TLS ClientHello Android/Conscrypt для линтера (только эвристика!)
CH_LEN = 520
SNI_OFF = 127
SNI_LEN = 16


def _clean(text: str) -> str:
    # Markdown-экранирование, которое появляется при копировании отчёта в GitHub
    return (text.replace("\\[", "[").replace("\\]", "]").replace("&gt;", ">")
                .replace("&lt;", "<").replace("\r", ""))


HEADER_CLASS_RE = re.compile(r"^#\s*hosts\s+(dead|canary|blocked)\s+\(\d+\):\s*(.*)$")
HEADER_CLASSES: dict[str, set[str]] = {}


def parse_log(path: str):
    """Строки, начинающиеся с «#» (формат v2 приложения 1.8+), содержат метаданные.
    Из них берутся классы хостов, определённые базовым прогоном на устройстве."""
    text = _clean(open(path, encoding="utf-8").read())
    out = []
    for raw in text.split("\n"):
        hm = HEADER_CLASS_RE.match(raw.strip())
        if hm:
            hosts = {h.strip() for h in hm.group(2).split(",") if h.strip()}
            HEADER_CLASSES.setdefault(hm.group(1), set()).update(hosts)
    for block in text.split(SEP):
        lines = [l.strip() for l in block.strip().split("\n") if l.strip() and not l.strip().startswith("#")]
        if not lines or "ЗАПУСК" in lines[0]:
            continue
        cmd = lines[0]
        # если в первую строку файла случайно попал текст вопроса — отрезаем до первой опции
        m = re.search(r"(?:^|\s)(-{1,2}[a-zA-Z].*)$", cmd)
        if m and not cmd.startswith("-"):
            cmd = m.group(1).strip()
        hosts: dict[str, tuple[int, int]] = {}
        total = None
        for l in lines[1:]:
            if "ЗАПУСК" in l:
                break
            hm = HOST_RE.match(l)
            if hm:
                hosts[hm.group(1)] = (int(hm.group(2)), int(hm.group(3)))
                continue
            tm = TOTAL_RE.match(l)
            if tm:
                total = (int(tm.group(1)), int(tm.group(2)))
        if hosts:
            out.append({"cmd": cmd, "hosts": hosts, "total": total, "src": path,
                        "order": list(hosts.keys())})
    return out


def classify_hosts(runs, canary_share=0.6):
    ok = collections.Counter()
    seen = collections.Counter()
    for r in runs:
        for h, (k, n) in r["hosts"].items():
            seen[h] += 1
            ok[h] += 1 if k > 0 else 0
    dead = {h for h in seen if ok[h] == 0}
    # canary = хост открывается в большинстве прогонов, включая «пустые» стратегии
    canary = {h for h in seen if h not in dead and ok[h] / seen[h] >= canary_share}
    blocked = set(seen) - dead - canary
    return dead, canary, blocked, ok, seen


# ------------------------- линтер команд ByeDPI -------------------------

def _pos(value: str) -> float | None:
    """Грубая оценка абсолютного смещения позиции ByeDPI (offset[:rep:skip][+flags])."""
    m = re.match(r"^(-?\d+)(?::(\d+)(?::(\d+))?)?(?:\+([a-z]+))?$", value)
    if not m:
        return None
    off = int(m.group(1))
    flags = m.group(4) or ""
    base = 0
    # +h для TLS указывает на то же место, что и +s (gen_offset берёт host_pos = позиция SNI)
    if "s" in flags or "h" in flags:
        base = SNI_OFF
        if "e" in flags:
            base += SNI_LEN
        elif "m" in flags:
            base += SNI_LEN // 2
    elif "n" in flags:
        base = 0
    if off < 0 and "s" not in flags:
        return CH_LEN + off
    return base + off


def lint(cmd: str) -> list[str]:
    warn: list[str] = []
    try:
        argv = shlex.split(cmd)
    except ValueError:
        return ["не удалось разобрать кавычки"]
    groups: list[list[tuple[str, str]]] = [[]]
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("-A") or a == "--auto":
            groups.append([])
            i += 1 if a.startswith("-A") and len(a) > 2 else 2
            continue
        m = re.match(r"^(-[a-zA-Z])(.+)$", a)
        if m:
            groups[-1].append((m.group(1), m.group(2)))
            i += 1
        elif a.startswith("-") and i + 1 < len(argv) and not argv[i + 1].startswith("-"):
            groups[-1].append((a, argv[i + 1]))
            i += 2
        else:
            groups[-1].append((a, ""))
            i += 1

    for gi, g in enumerate(groups):
        tag = f"гр.{gi + 1}: " if len(groups) > 1 else ""
        opts = [o for o, _ in g]

        # 1) порядок позиций -> какие части реально выполнятся (desync.c: split cancel = break)
        effective: list[tuple[str, str]] = []
        last = -1.0
        for o, v in g:
            if o not in PART_OPTS:
                continue
            p = _pos(v)
            if p is not None and p < last:
                dropped = [f"{oo}{vv}" for oo, vv in g[g.index((o, v)):] if oo in PART_OPTS]
                warn.append(tag + f"{o}{v} (≈{int(p)}) меньше предыдущей позиции (≈{int(last)}) -> "
                                  f"'split cancel': не выполнятся {' '.join(dropped)}")
                break
            if p is not None:
                last = p
            effective.append((o, v))

        kinds = [PART_OPTS[o] for o, _ in effective]
        fake_vals = [v for o, v in effective if PART_OPTS[o] == "fake"]
        has_fake = bool(fake_vals)
        if any(o in ("-n", "--fake-sni") for o in opts) and not has_fake:
            warn.append(tag + "-n (fake-sni) без выполняемого -f: опция ни на что не влияет")
        if any(o in ("-t", "--ttl") for o in opts) and not has_fake:
            warn.append(tag + "-t без выполняемого -f: TTL фейков не используется")
        if any(o in ("-S", "--md5sig") for o in opts):
            if has_fake:
                warn.append(tag + "-S (md5sig): во многих Android-ядрах нет TCP_MD5SIG — byedpi рвёт все соединения")
            else:
                warn.append(tag + "-S (md5sig) без выполняемого -f: применяется только к фейкам")
        # -f1 шлёт 1 байт фейка, совпадающий с настоящим (0x16) — безвреден при любом TTL
        if has_fake and any(v not in ("1", "1+s") for v in fake_vals):
            ttls = [v for o, v in g if o in ("-t", "--ttl")]
            ttl = int(ttls[-1]) if ttls and ttls[-1].isdigit() else 8
            has_md5 = any(o in ("-S", "--md5sig") for o in opts)
            if ttl >= 8 and not has_md5:
                warn.append(tag + f"фейк с TTL={ttl}{' (по умолчанию)' if not ttls else ''}: "
                                  "в логах такие фейки ломают даже незаблокированные хосты")
            if len(ttls) > 1:
                warn.append(tag + f"несколько -t ({', '.join(ttls)}): действует только последний")
        oob = [k for k in kinds if k in ("oob", "disoob")]
        if "disoob" in oob and oob.index("disoob") < len(oob) - 1:
            warn.append(tag + "после -q (disoob) идёт ещё одна OOB-часть (-o/-q): в логах = 0/32, "
                              "ломает даже незаблокированные хосты")
        if any(o in ("-m", "--tlsminor") for o in opts):
            warn.append(tag + "-m (tlsminor): в логах часто роняет незаблокированные хосты")
        if (gi == 0 and kinds == ["split"] and ":" not in effective[0][1]
                and not any(o in ("-r", "--tlsrec") for o in opts)):
            warn.append("единственный сплит без -r/-o/-d: в логах не даёт эффекта")
    has_t = any(a == "--timeout" or a.startswith("-T") for a in argv)
    triggered = any(a.startswith("-A") and len(a) > 2 and any(c in "trsc" for c in a[2:]) for a in argv)
    if len(groups) > 1 and triggered and not has_t:
        warn.append(f"{len(groups) - 1} авто-групп(ы) (-A) без -T: при «тихом» дропе переключение ждёт "
                    "системный таймаут (тест 1.8.0: 59% без -T, 88% с -T3)")
    if re.search(r"(^|\s)-a\d", cmd):
        pass  # -a = UDP-фейки (QUIC); в TCP-тесте не проверяется — см. отчёт
    return warn


# ------------------------------ отчёт ------------------------------

def verdict(blocked_ok, blocked_n, canary_ok, canary_n):
    if canary_n and canary_ok < canary_n * 0.75:
        return "HARMFUL"
    if blocked_n and blocked_ok >= blocked_n * 0.85:
        return "TOP"
    if blocked_n and blocked_ok >= blocked_n * 0.4:
        return "OK"
    return "NO-EFFECT"


# ---------------------------------------------------------------------------
# JSON-отчёт приложения 1.8+ («Поделиться отчётом»): все попытки, классы хостов, окружение
# ---------------------------------------------------------------------------

def _wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return max(0.0, c - h), min(1.0, c + h)


def report_json(path: str, show_matrix: bool = True) -> int:
    import json
    d = json.load(open(path, encoding="utf-8"))
    env = d.get("environment") or {}
    print(f"== {path}")
    keys = ["time", "app_version", "device", "android", "operator_name", "operator_mccmnc", "network",
            "link_down_kbps", "ipv6", "private_dns_active", "app_mode", "dns_ip"]
    print(" окружение: " + ", ".join(f"{k}={env.get(k)}" for k in keys if k in env))
    st = d.get("settings") or {}
    print(" настройки: " + ", ".join(f"{k}={st.get(k)}" for k in
                                     ["requests", "timeout_s", "concurrency", "delay_s", "shuffle_seed", "control_cmd"]))
    if d.get("drift"):
        print(" дрейф: " + d["drift"])

    runs = sorted(d.get("strategies", []), key=lambda s: s.get("runOrder", 0))
    cls = {h["host"]: h["hostClass"] for h in d.get("hosts", [])}
    work = [r for r in runs if r.get("kind") != "baseline"]

    # заблокированные, не открывшиеся ни разу — вне знаменателя
    never = [h for h, c in cls.items() if c == "blocked" and len(work) >= 5 and
             all(next((x["successCount"] for x in r["siteResults"] if x["site"] == h), 0) == 0 for r in work)]
    for h in never:
        cls[h] = "unreachable"
    by = collections.defaultdict(list)
    for h, c in cls.items():
        by[c].append(h)
    for c in ("dead", "canary", "blocked", "unreachable"):
        if by.get(c):
            print(f" {c} ({len(by[c])}): " + ", ".join(by[c]))

    def errs_of(h):
        e = collections.Counter()
        for r in work:
            for x in r["siteResults"]:
                if x["site"] == h:
                    for a in x.get("attempts") or []:
                        if not a.get("ok"):
                            e[(a.get("error") or "?") + (": " + a["message"][:70] if a.get("message") else "")] += 1
        return e

    for h in by.get("unreachable", []):
        print(f"   {h}: " + "; ".join(f"{k} ×{v}" for k, v in errs_of(h).most_common(2)))

    blocked = set(by.get("blocked", []))
    canary = set(by.get("canary", []))
    rows = []
    for r in runs:
        sr = {x["site"]: x for x in r["siteResults"]}
        bS = sum(sr[h]["successCount"] for h in blocked if h in sr)
        bT = sum(sr[h]["totalCount"] for h in blocked if h in sr)
        cS = sum(sr[h]["successCount"] for h in canary if h in sr)
        cT = sum(sr[h]["totalCount"] for h in canary if h in sr)
        broken = [h for h in canary if h in sr and sr[h]["successCount"] == 0]
        lo, hi = _wilson(bS, bT)
        ttfb = [a["ttfbMs"] for x in sr.values() for a in (x.get("attempts") or []) if a.get("ok")]
        v = "BASE" if r.get("kind") == "baseline" else verdict(bS, bT, cS, cT)
        rows.append(dict(order=r.get("runOrder"), kind=r.get("kind"), cmd=r["command"], v=v, bS=bS, bT=bT,
                         lo=lo, hi=hi, cS=cS, cT=cT, broken=broken,
                         ttfb=int(statistics.median(ttfb)) if ttfb else 0, sr=sr))

    print("\n== Стратегии (вердикт по классам; ДИ — 95% Вилсона; TTFB — медиана) ==")
    rank = {"TOP": 0, "OK": 1, "NO-EFFECT": 2, "HARMFUL": 3, "BASE": 4}
    for x in sorted(rows, key=lambda x: (rank.get(x["v"], 2), -(x["bS"] / x["bT"] if x["bT"] else 0), x["ttfb"])):
        pct = 100 * x["bS"] // x["bT"] if x["bT"] else 0
        br = (" ломает: " + ",".join(sorted(x["broken"]))) if x["broken"] else ""
        print(f" #{x['order']:<2} {x['kind'][:5]:5s} [{x['v']:9s}] blk {x['bS']:3d}/{x['bT']:<3d} {pct:3d}% "
              f"({100*x['lo']:.0f}–{100*x['hi']:.0f}) can {x['cS']}/{x['cT']} ttfb {x['ttfb']:4d}  {x['cmd']}{br}")

    # повторяемость: одна команда в нескольких прогонах (контроль, финал)
    rep = collections.defaultdict(list)
    for x in rows:
        if x["kind"] != "baseline":
            rep[x["cmd"]].append(x)
    multi = {c: v for c, v in rep.items() if len(v) > 1}
    if multi:
        print("\n== Повторяемость (одна команда — несколько прогонов) ==")
        for c, v in multi.items():
            series = " → ".join("%d%%/%d" % (100 * x["bS"] // max(1, x["bT"]), x["cS"]) for x in v)
            print(f" {series}  {c}")

    # трудные хосты: какие стратегии их открывают
    print("\n== Трудные заблокированные хосты (открыты < 60% стратегий) ==")
    for h in sorted(blocked):
        opened = [x for x in rows if x["kind"] != "baseline" and h in x["sr"] and x["sr"][h]["successCount"] > 0]
        share = len(opened) / max(1, len([x for x in rows if x["kind"] != "baseline"]))
        if share < 0.6:
            cmds_ = sorted({x["cmd"] for x in opened})[:6]
            print(f" {h} ({len(opened)}/{len(work)}): " + " | ".join(cmds_))

    # кто ломает канарейки и как
    print("\n== Канарейки: какие стратегии их роняют и с какой ошибкой ==")
    for h in sorted(canary):
        bad = []
        for x in rows:
            s_ = x["sr"].get(h)
            if s_ and s_["successCount"] == 0:
                e = collections.Counter(a.get("error") for a in s_.get("attempts") or [] if not a.get("ok"))
                bad.append(f"{x['cmd']} [{','.join(k for k in e if k)}]")
        if bad:
            print(f" {h}: {len(bad)} стратегий: " + " | ".join(bad[:8]))

    if show_matrix:
        print("\n== Матрица хост × прогон (успехи из N; столбцы — порядок прогона) ==")
        print(" " * 44 + " ".join(f"{x['order']:>2}" for x in rows))
        for h in cls:
            line = []
            for x in rows:
                s_ = x["sr"].get(h)
                line.append(f"{s_['successCount'] if s_ else '-':>2}")
            print(f" {h[:34]:34} {cls[h][:8]:8} " + " ".join(line))
    return 0



def check_logcat(path):
    """Целостность прогона по logcat: с какой командой реально работал прокси в каждом прогоне.

    В 1.8.1 «Подбор стратегий» целиком прошёл в UI-режиме (-o1): все 22 прогона —
    «starting proxy with 12 args» и DESYNC_OOB pos=0-1, при разных тестируемых командах.
    """
    run_re = re.compile(r"=== run #(\d+) \[(\w+)\] (.*)$")
    args_re = re.compile(r"ProxyArgs.*mode=(\w+) args=(.*)$")
    nargs_re = re.compile(r"starting proxy with (\d+) args")
    desync_re = re.compile(r"m: (DESYNC_[A-Z]+)")
    runs = []
    pending_args, pending_mode, pending_n = None, None, None
    cur = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = nargs_re.search(line)
            if m:
                pending_n = int(m.group(1))
                continue
            m = args_re.search(line)
            if m:
                pending_mode, pending_args = m.group(1), m.group(2).strip()
                continue
            m = run_re.search(line)
            if m:
                cur = {"n": int(m.group(1)), "kind": m.group(2), "cmd": m.group(3).strip(),
                       "mode": pending_mode, "args": pending_args, "nargs": pending_n, "desync": collections.Counter()}
                runs.append(cur)
                pending_args = pending_mode = pending_n = None
                continue
            if cur is not None:
                m = desync_re.search(line)
                if m:
                    cur["desync"][m.group(1)] += 1
    print(f"\n=== Целостность прогона по logcat: {path}")
    if not runs:
        print("  строк «=== run #» не найдено")
        return
    bad = []
    for r in runs:
        tag = ""
        if r["mode"] == "ui":
            tag = "⛔ UI-режим, а не тестируемая команда"
        elif r["args"] is not None and not r["args"].endswith(r["cmd"]):
            tag = "⛔ аргументы не совпадают с командой"
        if tag:
            bad.append(r["n"])
        d = ",".join(f"{k[7:]}:{v}" for k, v in r["desync"].most_common(3)) or "—"
        print(f"  #{r['n']:>2} [{r['kind']}] {r['cmd'][:60]:<60} nargs={r['nargs']} desync={d} {tag}")
    sigs = {(r["nargs"], tuple(sorted(r["desync"]))) for r in runs}
    cmds = {r["cmd"] for r in runs}
    if len(cmds) > 2 and len(sigs) == 1:
        print("  ⛔ У ВСЕХ прогонов одинаковое число аргументов и одинаковые методы десинхронизации —"
              " прокси, скорее всего, работал с одной и той же командой. Результаты недействительны.")
    elif bad:
        print(f"  ⛔ Подменённые прогоны: {bad}")
    else:
        print("  ✓ команды прокси различаются от прогона к прогону")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("logs", nargs="*")
    ap.add_argument("--csv")
    ap.add_argument("--resolve", action="store_true", help="проверить DNS для dead-хостов")
    ap.add_argument("--lint-only", action="store_true")
    ap.add_argument("--no-matrix", action="store_true")
    ap.add_argument("--logcat", action="append", default=[], help="logcat прогона: проверить, с какой командой работал прокси")
    args = ap.parse_args()

    for p in args.logcat:
        check_logcat(p)
    jsons = [p for p in args.logs if p.endswith(".json")]
    for p in jsons:
        report_json(p, show_matrix=not args.no_matrix)
    args.logs = [p for p in args.logs if not p.endswith(".json")]
    if not args.logs:
        return 0

    runs = []
    for p in args.logs:
        runs.extend(parse_log(p))
    if not runs:
        print("Не найдено ни одного блока результатов", file=sys.stderr)
        return 1

    dead, canary, blocked, ok, seen = classify_hosts(runs)
    if HEADER_CLASSES.get("canary") or HEADER_CLASSES.get("blocked"):
        # классы из базового прогона на устройстве точнее эвристики по итогам
        dead = HEADER_CLASSES.get("dead", set()) | dead
        canary = HEADER_CLASSES.get("canary", set()) - dead
        blocked = set(seen) - dead - canary
        print("Классы хостов взяты из базового прогона (заголовок лога v2)")
    print(f"Прогонов стратегий: {len(runs)} из {len(args.logs)} файл(ов)")
    print(f"\n== Хосты ==\n dead ({len(dead)}): " + ", ".join(sorted(dead)))
    if args.resolve:
        for h in sorted(dead):
            try:
                socket.getaddrinfo(h, 443)
                print(f"   {h}: резолвится (возможно, сервер недоступен/выключен)")
            except socket.gaierror:
                print(f"   {h}: NXDOMAIN — хоста не существует, удалить из списка")
    print(f" canary ({len(canary)}): " + ", ".join(sorted(canary)))
    print(f" blocked ({len(blocked)}): ранжирование только по ним")
    for h in sorted(blocked, key=lambda h: ok[h] / seen[h]):
        print(f"   {ok[h]:3d}/{seen[h]:<3d} {h}")

    # средняя позиция в выводе = порядок завершения запроса (быстрый отказ/успех выше)
    pos = collections.defaultdict(list)
    for r in runs:
        for i, h in enumerate(r["order"]):
            pos[h].append(i)

    rows = []
    for r in runs:
        b_ok = sum(1 for h, (k, _) in r["hosts"].items() if h in blocked and k > 0)
        b_n = sum(1 for h in r["hosts"] if h in blocked)
        c_ok = sum(1 for h, (k, _) in r["hosts"].items() if h in canary and k > 0)
        c_n = sum(1 for h in r["hosts"] if h in canary)
        rows.append({
            "src": r["src"], "cmd": r["cmd"],
            "raw": f"{r['total'][0]}/{r['total'][1]}" if r["total"] else "",
            "blocked": f"{b_ok}/{b_n}", "canary": f"{c_ok}/{c_n}",
            "verdict": verdict(b_ok, b_n, c_ok, c_n),
            "lint": " | ".join(lint(r["cmd"])),
            "_b": b_ok, "_c": c_ok,
        })

    if not args.lint_only:
        print("\n== Стратегии (сортировка: blocked ↓, canary ↓) ==")
        for row in sorted(rows, key=lambda x: (-x["_b"], -x["_c"])):
            print(f" [{row['verdict']:9s}] blocked {row['blocked']:>5s} canary {row['canary']:>4s} "
                  f"raw {row['raw']:>5s}  {row['cmd']}")
        cnt = collections.Counter(r["verdict"] for r in rows)
        print("\n Итого: " + ", ".join(f"{k}={v}" for k, v in cnt.most_common()))

        # стабильность одинаковых команд между файлами
        by_cmd = collections.defaultdict(list)
        for row in rows:
            by_cmd[row["cmd"]].append(row["_b"])
        rep = {c: v for c, v in by_cmd.items() if len(v) > 1}
        if rep:
            diffs = [max(v) - min(v) for v in rep.values()]
            print(f"\n== Повторяемость ==\n {len(rep)} команд встречаются в нескольких прогонах; "
                  f"разброс blocked-score: среднее {statistics.mean(diffs):.1f}, максимум {max(diffs)}")

    print("\n== Линтер ==")
    for row in rows:
        if row["lint"]:
            print(f" • {row['cmd']}\n     -> {row['lint']}")

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=[k for k in rows[0] if not k.startswith("_")])
            w.writeheader()
            for row in rows:
                w.writerow({k: v for k, v in row.items() if not k.startswith("_")})
        print(f"\nCSV сохранён: {args.csv}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
