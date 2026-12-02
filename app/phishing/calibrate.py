"""Learn the evidence weights from real mail instead of picking them by hand.

    python -m app.phishing.calibrate --eml-legit data\\train\\legit --eml-phish ..\\phishing_pot-main\\phishing_pot-main\\email

1. Runs the engine (with the hand-picked weights) on your normal letters and on
   Phishing Pot letters and records which checks fired and the ML score.
2. Splits the letters: 70% to learn, 30% to test. Normal letters are split by
   sender domain, so a sender is never in both parts.
3. Fits the weights of the noisy-OR score (the same formula the engine uses)
   by maximum likelihood, pulled towards the hand-picked weights so that
   checks seen only a few times stay close to them.
4. Reports false alarms / detection on the 30% test BEFORE and AFTER, plus
   guards: Russian/Kazakh hand-written test and the 8 demo letters.
5. Saves app/phishing/model_data/evidence_weights.json (rule names and numbers
   only — nothing from your letters). Delete that file to go back.
"""
import argparse
import json
import os
import random
import sys
from datetime import datetime, timezone

import numpy as np

from . import learned_weights
from .evidence import PHISHING_FROM, SUSPICIOUS_FROM
from .message import from_eml, from_form
from .scanner import analyze

ML_BOUNDS = [0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.98, 0.99]
MIN_COUNT = 5
SAMPLES_DIR = os.path.join("samples", "emails")
RU_KZ_TEST = os.path.join("datasets", "phishing", "ru_kz_test.csv")


def _files(folder, limit, seed=7):
    names = sorted(f for f in os.listdir(folder) if f.lower().endswith(".eml"))
    if limit and len(names) > limit:
        random.Random(seed).shuffle(names)
        names = names[:limit]
    return [os.path.join(folder, n) for n in names]


def _record(result: dict, group: str, y: int) -> dict:
    pos, trust, critical = {}, 1.0, False
    ml_score, halved, auth = None, False, False
    for e in result["evidence"]:
        w = e.get("weight", 0)
        if e.get("critical"):
            critical = True
        if w < 0:
            trust *= 1 - min(-w, 90) / 100
            continue
        if w <= 0:
            continue
        if e["layer"] == "ml":
            halved = "halved" in (e.get("tags") or [])
            auth = "auth_sender" in (e.get("tags") or [])
            continue
        k = f"{e['layer']}: {e['title']}"
        pos.setdefault(k, []).append(w)
    if result.get("ml"):
        ml_score = float(result["ml"].get("score", 0))
    return {"pos": pos, "trust": trust, "critical": critical, "ml": ml_score, "halved": halved, "auth": auth,
            "group": group, "y": y, "verdict": result["verdict"], "score": result["score"]}


def collect(paths, y, progress):
    from .domains import registered_domain
    rows = []
    for i, path in enumerate(paths, 1):
        try:
            with open(path, "rb") as fh:
                msg = from_eml(fh.read())
            r = analyze(msg)
        except Exception:
            continue
        dom = (msg.from_addr or "").rsplit("@", 1)[-1].lower()
        group = registered_domain(dom) if (y == 0 and dom) else path
        rows.append(_record(r, group, y))
        if i % 200 == 0:
            print(f"    {progress} {i}/{len(paths)}")
    return rows


def split(rows, test_share, seed):
    groups = sorted({r["group"] for r in rows})
    random.Random(seed).shuffle(groups)
    test_groups, n = set(), 0
    for g in groups:
        if n >= test_share * len(rows):
            break
        test_groups.add(g)
        n += sum(1 for r in rows if r["group"] == g)
    return [r for r in rows if r["group"] not in test_groups], [r for r in rows if r["group"] in test_groups]


def ml_index(score):
    if score is None or score < ML_BOUNDS[0]:
        return None
    idx = 0
    for i, b in enumerate(ML_BOUNDS):
        if score >= b:
            idx = i
    return idx


class Problem:
    def __init__(self, rows, keys, defaults):
        self.keys = keys
        K, B, N = len(keys), len(ML_BOUNDS), len(rows)
        self.C = np.zeros((N, K))            # how many times each check fired
        self.D = np.zeros(N)                  # log-remaining from checks not being learned
        self.MB = np.zeros((N, B))            # ML bin one-hot (full weight)
        self.MH = np.zeros((N, B))            # ML bin one-hot (halved weight)
        self.MBa = np.zeros((N, B))           # same, sender authenticated
        self.MHa = np.zeros((N, B))
        self.T = np.array([r["trust"] for r in rows])
        self.y = np.array([r["y"] for r in rows], dtype=float)
        self.crit = np.array([r["critical"] for r in rows])
        index = {k: i for i, k in enumerate(keys)}
        for n, r in enumerate(rows):
            for k, ws in r["pos"].items():
                if k in index:
                    self.C[n, index[k]] += len(ws)
                else:
                    for w in ws:
                        self.D[n] += np.log(1 - min(w, 95) / 100)
            b = ml_index(r["ml"])
            if b is not None:
                if r.get("auth"):
                    (self.MHa if r["halved"] else self.MBa)[n, b] = 1
                else:
                    (self.MH if r["halved"] else self.MB)[n, b] = 1
        pos = self.y.sum()
        neg = N - pos
        self.sw = np.where(self.y == 1, N / (2 * max(pos, 1)), N / (2 * max(neg, 1)))
        self.defaults = defaults

    def proba(self, theta):
        K, B = len(self.keys), len(ML_BOUNDS)
        w, b, ba = theta[:K], theta[K:K + B], theta[K + B:K + 2 * B]
        logrem = (self.D + self.C @ np.log(1 - w) + self.MB @ np.log(1 - b) + self.MH @ np.log(1 - b / 2)
                  + self.MBa @ np.log(1 - ba) + self.MHa @ np.log(1 - ba / 2))
        p = (1 - np.exp(logrem)) * self.T
        return np.where(self.crit, np.maximum(p, 0.9), p)

    def loss(self, theta, prior, lam):
        p = np.clip(self.proba(theta), 1e-4, 1 - 1e-4)
        ll = -(self.sw * (self.y * np.log(p) + (1 - self.y) * np.log(1 - p))).sum()
        return ll + lam * (((theta - prior) / 0.15) ** 2).sum()


def verdict_counts(scores, crit):
    out = {"safe": 0, "suspicious": 0, "phishing": 0, "malware": 0}
    for s, c in zip(scores, crit):
        if c:
            out["malware"] += 1
        elif s >= PHISHING_FROM:
            out["phishing"] += 1
        elif s >= SUSPICIOUS_FROM:
            out["suspicious"] += 1
        else:
            out["safe"] += 1
    return out


def summary(name, rows, scores):
    legit = [(s, r["critical"]) for s, r in zip(scores, rows) if r["y"] == 0]
    phish = [(s, r["critical"]) for s, r in zip(scores, rows) if r["y"] == 1]
    vl = verdict_counts(*zip(*legit)) if legit else {}
    vp = verdict_counts(*zip(*phish)) if phish else {}
    fl = len(legit) - vl.get("safe", 0)
    fp = len(phish) - vp.get("safe", 0)
    return {"name": name,
            "normal_n": len(legit), "normal_flagged": fl, "normal_flagged_rate": round(fl / max(1, len(legit)), 4),
            "normal_phishing": vl.get("phishing", 0) + vl.get("malware", 0),
            "phish_n": len(phish), "phish_caught": fp, "phish_caught_rate": round(fp / max(1, len(phish)), 4),
            "phish_as_phishing": vp.get("phishing", 0) + vp.get("malware", 0),
            "normal_verdicts": vl, "phish_verdicts": vp}


def guards() -> dict:
    """Engine verdicts on the demo letters and the RU/KZ hand-written test."""
    import csv
    out = {}
    if os.path.isdir(SAMPLES_DIR):
        demo = {}
        for name in sorted(os.listdir(SAMPLES_DIR)):
            if name.endswith(".eml"):
                with open(os.path.join(SAMPLES_DIR, name), "rb") as fh:
                    r = analyze(from_eml(fh.read()))
                demo[name] = f"{r['verdict']} {r['score']}"
        out["demo"] = demo
    if os.path.exists(RU_KZ_TEST):
        with open(RU_KZ_TEST, encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        caught = fa = n1 = n0 = 0
        for row in rows:
            v = analyze(from_form(body=row["text"]))["verdict"]
            if int(row["label"]) == 1:
                n1 += 1
                caught += v != "safe"
            else:
                n0 += 1
                fa += v != "safe"
        out["ru_kz"] = {"phish_n": n1, "phish_caught": caught, "normal_n": n0, "normal_flagged": fa}
    return out


def text_model_holdout(args):
    """Letters the TEXT MODEL never saw. train.py splits normal letters by sender
    (70/30) and Phishing Pot letters at random with seed 42; repeat exactly that
    split and keep only its test part, so the ML scores here are honest."""
    from .textmodel import TextModel
    from .train import load_eml_dir, own_mailbox_words, split_by_group
    cfg = TextModel().config
    if not cfg.get("word_ngrams"):  # old model: it never saw these letters
        return _files(args.eml_legit, args.legit_limit), _files(args.eml_phish, args.phish_limit)
    print("Finding the letters the text model did NOT see in training (same split as train.py)...")
    words = own_mailbox_words() | {w.strip().lower() for w in args.mask_words.split(",") if len(w.strip()) >= 3}
    legit = load_eml_dir(args.eml_legit, extra_words=words)
    _, _, lg_te = split_by_group(legit, seed=42, parts=(0.7, 0.0))
    phish = load_eml_dir(args.eml_phish, limit=int(cfg.get("phish_limit", 6000)), extra_words=words)
    for it in phish:
        it["group"] = it["name"]
    _, _, ph_te = split_by_group(phish, seed=42, parts=(0.7, 0.0))
    ph_names = [i["name"] for i in ph_te]
    random.Random(7).shuffle(ph_names)
    ph_names = ph_names[:args.phish_limit]
    print(f"  unseen by the model: {len(lg_te)} normal ({len({i['group'] for i in lg_te})} senders), "
          f"{len(ph_te)} phishing (using {len(ph_names)})")
    return ([os.path.join(args.eml_legit, i["name"]) for i in lg_te],
            [os.path.join(args.eml_phish, n) for n in ph_names])


def main():
    from scipy.optimize import minimize

    ap = argparse.ArgumentParser()
    ap.add_argument("--eml-legit", required=True)
    ap.add_argument("--eml-phish", required=True)
    ap.add_argument("--legit-limit", type=int, default=2000)
    ap.add_argument("--phish-limit", type=int, default=2000)
    ap.add_argument("--test-share", type=float, default=0.3)
    ap.add_argument("--lam", type=float, default=3.0, help="pull towards hand-picked weights")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--mask-words", default="", help="the same --mask-words that were given to train")
    ap.add_argument("--all-letters", action="store_true",
                    help="use all letters, also those the text model was trained on (numbers too optimistic)")
    args = ap.parse_args()

    learned_weights.learned.disabled = True  # measure the hand-picked weights
    print("Guards with the CURRENT weights...")
    guards_before = guards()
    legit_paths = _files(args.eml_legit, args.legit_limit)
    phish_paths = _files(args.eml_phish, args.phish_limit)
    if not args.all_letters:
        legit_paths, phish_paths = text_model_holdout(args)
    print(f"Running the engine on {len(legit_paths)} normal letters...")
    legit = collect(legit_paths, 0, "normal")
    print(f"Running the engine on {len(phish_paths)} phishing letters...")
    phish = collect(phish_paths, 1, "phish")
    if len(legit) < 60 or len(phish) < 100:
        print("Мало писем для калибровки (нужно хотя бы 60 обычных и 100 фишинговых).")
        sys.exit(1)

    lg_tr, lg_te = split(legit, args.test_share, args.seed)
    ph_tr, ph_te = split(phish, args.test_share, args.seed)
    train, test = lg_tr + ph_tr, lg_te + ph_te
    print(f"  learn: {len(lg_tr)} normal + {len(ph_tr)} phishing; test: {len(lg_te)} normal "
          f"({len({r['group'] for r in lg_te})} senders) + {len(ph_te)} phishing")

    counts, defaults = {}, {}
    for r in train:
        for k, ws in r["pos"].items():
            counts[k] = counts.get(k, 0) + 1
            defaults.setdefault(k, []).extend(ws)
    keys = sorted(k for k, c in counts.items()
                  if c >= MIN_COUNT and not k.startswith(tuple(f"{l}:" for l in learned_weights.FIXED_LAYERS)))
    default_w = {k: float(np.median(defaults[k])) / 100 for k in keys}
    # hand-picked ML weight curve: 20 + 40*(score-0.5)/0.5 at the middle of each bin
    nxt = ML_BOUNDS[1:] + [1.0]
    mids = [(b + n) / 2 for b, n in zip(ML_BOUNDS, nxt)]
    ml_default = [(20 + 40 * (m - 0.5) / 0.5) / 100 for m in mids]

    prior = np.array([default_w[k] for k in keys] + ml_default + ml_default)
    prob = Problem(train, keys, default_w)
    bounds = [(0.0, 0.95)] * len(prior)
    res = minimize(prob.loss, prior.copy(), args=(prior, args.lam), method="L-BFGS-B", bounds=bounds)
    theta = res.x
    # ML bins must not decrease with the score
    K, B = len(keys), len(ML_BOUNDS)
    for start in (K, K + B):
        for i in range(start + 1, start + B):
            theta[i] = max(theta[i], theta[i - 1])

    weights = {k: round(100 * theta[i], 1) for i, k in enumerate(keys)}
    ml_bins = [[b, round(100 * theta[K + i], 1)] for i, b in enumerate(ML_BOUNDS)]
    ml_bins_auth = [[b, round(100 * theta[K + B + i], 1)] for i, b in enumerate(ML_BOUNDS)]
    auth_counts = {"normal": sum(1 for r in train if r["y"] == 0 and r.get("auth")),
                   "phish": sum(1 for r in train if r["y"] == 1 and r.get("auth"))}

    test_prob = Problem(test, keys, default_w)
    before = summary("before (hand-picked)", test, [r["score"] for r in test])
    after = summary("after (learned)", test, list(np.round(100 * test_prob.proba(theta))))

    report = {
        "learned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "letters": {"learn_normal": len(lg_tr), "learn_phish": len(ph_tr),
                    "test_normal": len(lg_te), "test_phish": len(ph_te),
                    "normal_senders": len({r["group"] for r in legit})},
        "test_before": before, "test_after": after,
    }
    report["ml_auth_letters_learn"] = auth_counts
    data = {"weights": weights, "ml_bins": ml_bins, "ml_bins_auth": ml_bins_auth, **report}
    os.makedirs(os.path.dirname(learned_weights.PATH), exist_ok=True)
    with open(learned_weights.PATH, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)

    learned_weights.learned.disabled = False
    learned_weights.learned.mtime = None
    print("Guards with the NEW weights...")
    guards_after = guards()
    data["guards_before"], data["guards_after"] = guards_before, guards_after
    with open(learned_weights.PATH, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)

    print("\n================ ИТОГ КАЛИБРОВКИ (пришли весь блок) ================")
    print("letters: " + ("ALL (text model saw some of them)" if args.all_letters else "only letters the text model never saw")
          + f"; test senders: {len({r['group'] for r in lg_te})}")
    for s in (before, after):
        print(f"{s['name']:22s} normal: {s['normal_flagged']}/{s['normal_n']} помечено "
              f"({s['normal_flagged_rate']:.1%}, фишинг {s['normal_phishing']}) | "
              f"phishing: {s['phish_caught']}/{s['phish_n']} поймано ({s['phish_caught_rate']:.1%}, "
              f"как фишинг {s['phish_as_phishing']})")
    for name, g in (("guards before", guards_before), ("guards after ", guards_after)):
        rk = g.get("ru_kz", {})
        print(f"{name}: RU/KZ фишинг {rk.get('phish_caught')}/{rk.get('phish_n')}, "
              f"ложных {rk.get('normal_flagged')}/{rk.get('normal_n')}; demo: "
              + ", ".join(f"{k[:2]}={v}" for k, v in g.get("demo", {}).items()))
    print("weights (было -> стало):")
    for k in sorted(weights, key=lambda k: -abs(weights[k] - 100 * default_w[k])):
        print(f"  {100 * default_w[k]:5.0f} -> {weights[k]:5.1f}  {k}")
    print("  ML bins:", ", ".join(f">={b}: {w}" for b, w in ml_bins))
    print("  ML bins (sender authenticated):", ", ".join(f">={b}: {w}" for b, w in ml_bins_auth),
          f"  [ML fired with authenticated sender: normal {auth_counts['normal']}, phish {auth_counts['phish']}]")
    print("=====================================================================")
    print(f"Saved {learned_weights.PATH}. Перезапустите Phantom (run.bat). Откат: удалить этот файл.")


if __name__ == "__main__":
    main()
