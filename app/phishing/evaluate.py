"""Evaluate the whole phishing engine (all layers) on a folder of real .eml letters.

    python -m app.phishing.evaluate --eml-dir "..\\phishing_pot-main\\phishing_pot-main\\email" --limit 2000

Every letter in the folder is treated as malicious (Phishing Pot contains only
phishing/spam/malware). The result — how many were flagged — is saved into
app/phishing/model_data/config.json under evaluation.phishing_pot_engine and
shown on the phishing page.
"""
import argparse
import collections
import json
import os
import random
import time

from .message import from_eml
from .scanner import analyze
from .textmodel import CONFIG


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--eml-dir", required=True)
    parser.add_argument("--limit", type=int, default=1000, help="random sample size (0 = all)")
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args()

    files = sorted(f for f in os.listdir(args.eml_dir) if f.lower().endswith(".eml"))
    if args.limit and len(files) > args.limit:
        random.Random(args.seed).shuffle(files)
        files = files[: args.limit]

    verdicts = collections.Counter()
    top_evidence = collections.Counter()
    errors = 0
    started = time.time()
    for i, name in enumerate(files, 1):
        try:
            with open(os.path.join(args.eml_dir, name), "rb") as fh:
                result = analyze(from_eml(fh.read()))
        except Exception:
            errors += 1
            continue
        verdicts[result["verdict"]] += 1
        for item in result["evidence"]:
            if item["weight"] > 0:
                top_evidence[item["title"]] += 1
        if i % 200 == 0:
            print(f"  {i}/{len(files)}")

    total = sum(verdicts.values())
    flagged = total - verdicts.get("safe", 0)
    report = {
        "n": total,
        "errors": errors,
        "verdicts": dict(verdicts),
        "recall": round(flagged / total, 4) if total else 0.0,
        "recall_phishing_or_malware": round((verdicts.get("phishing", 0) + verdicts.get("malware", 0)) / total, 4) if total else 0.0,
        "top_evidence": top_evidence.most_common(10),
        "seconds_per_letter": round((time.time() - started) / max(total, 1), 4),
    }

    config = {}
    if os.path.exists(CONFIG):
        with open(CONFIG, encoding="utf-8") as fh:
            config = json.load(fh)
    config.setdefault("evaluation", {})["phishing_pot_engine"] = report
    with open(CONFIG, "w", encoding="utf-8") as fh:
        json.dump(config, fh, ensure_ascii=False, indent=2)

    print(f"\nLetters: {total} (errors {errors})")
    print(f"Flagged (suspicious or worse): {flagged} = {report['recall']:.1%}")
    print(f"Verdicts: {dict(verdicts)}")
    print("Most common evidence:")
    for title, count in report["top_evidence"]:
        print(f"  {count:5d}  {title}")


if __name__ == "__main__":
    main()
