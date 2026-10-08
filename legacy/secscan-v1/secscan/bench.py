"""선택적 분석 vs 전수 분석 성능 비교 (이슈 #11) + 벤치마크용 합성 저장소 생성기."""

from __future__ import annotations

import random
import statistics
from pathlib import Path

from secscan.scanner import normalize_changed, scan

VULN_SNIPPETS = {
    "py": [
        'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")',  # secscan:ignore (벤치마크 픽스처)
        "os.system('ping -c 1 ' + host)",  # secscan:ignore (벤치마크 픽스처)
        'DB_PASSWORD = "Pr0d-Passw0rd-2026"',  # secscan:ignore (벤치마크 픽스처)
        "return open('/srv/files/' + name).read()",  # secscan:ignore (벤치마크 픽스처)
    ],
    "js": [
        "el.innerHTML = location.hash.slice(1);",
        "child_process.exec(`convert ${req.query.file} out.png`);",  # secscan:ignore
        "fs.readFileSync('./uploads/' + req.params.name);",  # secscan:ignore
    ],
    "java": [
        'stmt.executeQuery("SELECT * FROM orders WHERE id = " + orderId);',  # secscan:ignore
        "Runtime.getRuntime().exec(cmd);",  # secscan:ignore
    ],
}
CLEAN_BODY = {
    "py": "def handler_{i}(items):\n    total = 0\n    for it in items:\n        total += it.price * it.qty\n    return total\n",
    "js": "export function handler{i}(items) {{\n  return items.reduce((a, it) => a + it.price * it.qty, 0);\n}}\n",
    "java": "public class Handler{i} {{\n  public int total(int[] xs) {{ int t = 0; for (int x : xs) t += x; return t; }}\n}}\n",
}


def generate_repo(out: Path, files: int = 2000, vuln_ratio: float = 0.05, changed: int = 20, seed: int = 7) -> list[str]:
    """합성 저장소를 만들고 '이번 PR 변경 파일' 목록을 반환한다 (out/.secscan-changed에도 기록)."""
    rng = random.Random(seed)
    out.mkdir(parents=True, exist_ok=True)
    paths: list[str] = []
    for i in range(files):
        ext = rng.choice(["py", "py", "js", "java"])
        rel = f"module_{i // 100:02d}/file_{i:05d}.{ext}"
        body = CLEAN_BODY[ext].format(i=i) * 8  # 파일당 수십 줄
        if rng.random() < vuln_ratio:
            body += "\n" + rng.choice(VULN_SNIPPETS[ext]) + "\n"
        p = out / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
        paths.append(rel)
    picked = sorted(rng.sample(paths, min(changed, len(paths))))
    (out / ".secscan-changed").write_text("\n".join(picked) + "\n", encoding="utf-8")
    return picked


def run_bench(root: Path, changed: list[str], repeat: int = 3, exclude: tuple[str, ...] = ()) -> dict:
    full_ms, sel_ms = [], []
    full = sel = None
    for _ in range(repeat):
        full = scan(root, None, exclude=exclude, fail_on="none")
        sel = scan(root, changed, exclude=exclude, fail_on="none")
        full_ms.append(full.elapsed_ms)
        sel_ms.append(sel.elapsed_ms)
    targets = set(normalize_changed(changed, root, exclude)[0])
    expected = {f.fingerprint for f in full.findings if f.file in targets}
    f_med, s_med = statistics.median(full_ms), statistics.median(sel_ms)
    return {
        "repeat": repeat,
        "full": {"median_ms": round(f_med, 1), "files": full.files_scanned, "findings": len(full.findings)},
        "selective": {"median_ms": round(s_med, 1), "files": sel.files_scanned, "findings": len(sel.findings)},
        "speedup": round(f_med / s_med, 1) if s_med else None,
        "time_reduction_pct": round((1 - s_med / f_med) * 100, 1) if f_med else None,
        "noise_filtered": len(full.findings) - len(sel.findings),
        # 선택적 분석이 변경 파일 안의 취약점을 하나도 놓치지 않았는지 (전수 결과와 대조)
        "consistent": expected == {f.fingerprint for f in sel.findings},
    }
