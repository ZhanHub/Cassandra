"""Which checks fire on normal mail and which on phishing? (aggregate numbers only)

    python -m app.phishing.diagnose --eml-legit data\\train\\legit --eml-phish ..\\phishing_pot-main\\phishing_pot-main\\email

Runs the whole engine with the CURRENT model and prints, for every kind of
evidence, in how many normal letters and in how many phishing letters it
fired. No subjects, senders or texts are printed — only rule names and counts,
so the output is safe to share.
"""
import argparse
import os
import random

from .message import from_eml
from .scanner import analyze


def _files(folder, limit, seed=7):
    names = sorted(f for f in os.listdir(folder) if f.lower().endswith(".eml"))
    if limit and len(names) > limit:
        random.Random(seed).shuffle(names)
        names = names[:limit]
    return [os.path.join(folder, n) for n in names]


def run(paths):
    stats, verdicts, ml_scores, n = {}, {}, [], 0
    for i, path in enumerate(paths, 1):
        try:
            with open(path, "rb") as fh:
                r = analyze(from_eml(fh.read()))
        except Exception:
            continue
        n += 1
        verdicts[r["verdict"]] = verdicts.get(r["verdict"], 0) + 1
        if r.get("ml"):
            ml_scores.append(r["ml"].get("score", 0))
        seen = set()
        for e in r["evidence"]:
            if e.get("weight", 0) <= 0:
                continue
            key = f"{e.get('layer')}: {e.get('title')}"
            if key in seen:
                continue
            seen.add(key)
            s = stats.setdefault(key, [0, 0])
            s[0] += 1
            s[1] += e.get("weight", 0)
        if i % 200 == 0:
            print(f"    {i}/{len(paths)}")
    return n, stats, verdicts, ml_scores


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--eml-legit", required=True)
    p.add_argument("--eml-phish", required=True)
    p.add_argument("--limit", type=int, default=800)
    args = p.parse_args()

    print("Normal mail...")
    nl, sl, vl, ml_l = run(_files(args.eml_legit, args.limit))
    print("Phishing...")
    np_, sp, vp, ml_p = run(_files(args.eml_phish, args.limit))

    def pct(a, b):
        return f"{100 * a / b:5.1f}%" if b else "  -  "

    keys = sorted(set(sl) | set(sp), key=lambda k: -(sl.get(k, [0])[0] / max(nl, 1)))
    print("\n================ ДИАГНОСТИКА (пришли весь блок) ================")
    print(f"normal letters: {nl}  verdicts {vl}")
    print(f"phishing      : {np_}  verdicts {vp}")
    for name, arr, total in (("normal", ml_l, nl), ("phish", ml_p, np_)):
        if arr:
            arr = sorted(arr)
            q = lambda x: arr[min(len(arr) - 1, int(x * len(arr)))]
            print(f"ML score {name:6s}: median {q(.5):.2f}  p75 {q(.75):.2f}  p90 {q(.9):.2f}  "
                  f">=0.5: {pct(sum(a >= .5 for a in arr), total)}")
    print(f"\n{'normal':>7} {'phish':>7}  avg-w  evidence")
    for k in keys:
        a = sl.get(k, [0, 0])
        b = sp.get(k, [0, 0])
        w = (a[1] + b[1]) / max(1, a[0] + b[0])
        print(f"{pct(a[0], nl):>7} {pct(b[0], np_):>7}  {w:5.0f}  {k}")
    print("=================================================================")


if __name__ == "__main__":
    main()
